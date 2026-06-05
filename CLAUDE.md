# CLAUDE.md — OTVP SDK

## What This Repo Does

The reference implementation of the Open Transparency Verification Platform. Contains autonomous Python agents that audit cloud infrastructure against security control criteria mapped to SOC 2 Trust Services Common Criteria, producing trust envelopes as JSON output. There are **24 control agents**: 11 for AWS infrastructure and 13 for Supabase projects.

## Repository Structure

```
otvp-sdk/
├── otvp_agent/                    # Core agent package
│   ├── __init__.py                # Package init / public exports
│   ├── core.py                    # Core agent logic
│   ├── cli.py                     # Shared runner CLI (DEFAULT_REGION, build_parser, run_cli)
│   ├── envelope.py                # Trust envelope data structure and generation
│   ├── claims.py                  # Claim definitions for envelope contents
│   ├── domains.py                 # Domain definitions
│   ├── agents/                    # Agent implementations (per-control logic)
│   │   └── supabase/              # Shared Supabase collection/connection helpers
│   ├── crypto/                    # Cryptographic signing/verification for envelopes
│   ├── evidence/                  # Evidence collection and formatting
│   └── query/                     # AWS query helpers
├── run_agent.py                   # Encryption at Rest agent (the original)
├── run_*_agent.py                 # 10 more AWS control runners (see table below)
├── run_supabase_*_agent.py        # 13 Supabase control runners (see table below)
├── tests/                         # Pytest suite for the core (crypto/merkle/envelope/cli)
├── trust_envelope_*.json          # Output envelopes (posture snapshots)
├── pyproject.toml                 # Packaging + ruff + pytest config (canonical)
├── requirements.txt               # Legacy dependency list; pyproject is canonical
├── .github/workflows/ci.yml       # CI: ruff + pytest on Python 3.9/3.11/3.12
├── README.md
├── otvp-env/                      # Python virtual environment (do not commit)
└── CLAUDE.md
```

### Naming Conventions
- **AWS agent runners:** `run_<control>_agent.py` at repo root (exception: `run_agent.py` is Encryption at Rest, the first agent built)
- **Supabase agent runners:** `run_supabase_<control>_agent.py` at repo root
- **Envelope outputs:** `trust_envelope_<control>_killswitch-advisory.json` at repo root
- **Core package:** `otvp_agent/` contains all shared logic imported by runners
- **Shared runner CLI:** every AWS runner's `main()` is one line — `run_cli(AgentClass, "description")` from `otvp_agent.cli`, which provides the standard `--region`/`--subject`/`--relying-party`/`--environment` flags and the `DEFAULT_REGION` constant

### Package Architecture
- `core.py` — base agent class and execution logic
- `envelope.py` — trust envelope schema, serialization, output
- `claims.py` — defines what claims an envelope can make about a control
- `domains.py` — defines which AWS domains/services each control covers
- `agents/` — per-control agent implementations (the "what to check" logic)
- `crypto/` — envelope signing and verification
- `evidence/` — evidence collection, formatting, and attachment to envelopes
- `query/` — AWS API query helpers shared across agents

## The 11 AWS Control Agents

| # | Control | Runner File | SOC 2 Mapping |
|---|---------|-------------|---------------|
| 1 | Encryption at Rest | `run_agent.py` | CC6.1, CC6.7 |
| 2 | IAM MFA Enforcement | `run_mfa_agent.py` | CC6.1 |
| 3 | KMS Key Management | `run_kms_agent.py` | CC6.1, CC6.7 |
| 4 | Network Segmentation | `run_network_agent.py` | CC6.1, CC6.6 |
| 5 | Audit Logging | `run_logging_agent.py` | CC7.1, CC7.2 |
| 6 | Account Lifecycle | `run_lifecycle_agent.py` | CC6.2, CC6.5 |
| 7 | Encryption in Transit | `run_transit_agent.py` | CC6.1, CC6.7 |
| 8 | Ingress Controls | `run_ingress_agent.py` | CC6.6 |
| 9 | Least Privilege | `run_privilege_agent.py` | CC6.3 |
| 10 | Vulnerability Management | `run_vuln_agent.py` | CC7.1 |
| 11 | Backup & Recovery | `run_backup_agent.py` | CC7.5, CC9.1 |

## The 13 Supabase Control Agents

These audit a Supabase project (Management API + direct Postgres) rather than AWS.
They require the `supabase` extra (`psycopg2-binary`) and Supabase credentials.

| Control | Runner File |
|---------|-------------|
| Row Level Security | `run_supabase_rls_agent.py` |
| RLS Policy Quality | `run_supabase_rls_quality_agent.py` |
| Auth Configuration | `run_supabase_auth_config_agent.py` |
| MFA Enrollment | `run_supabase_mfa_agent.py` |
| API Key Hygiene | `run_supabase_api_key_agent.py` |
| Data API Hardening | `run_supabase_data_api_agent.py` |
| PostgREST Exposure | `run_supabase_postgrest_agent.py` |
| Storage Bucket Policy | `run_supabase_storage_agent.py` |
| Edge Function Security | `run_supabase_edge_functions_agent.py` |
| Network Restrictions | `run_supabase_network_agent.py` |
| Database Role Privileges | `run_supabase_db_roles_agent.py` |
| Audit Logging | `run_supabase_audit_log_agent.py` |
| Realtime Channel Security | `run_supabase_realtime_agent.py` |

## Key Concepts

### Trust Envelopes
A **trust envelope** is a point-in-time posture snapshot for a specific control. Each agent run produces a JSON file (`trust_envelope_<control>_killswitch-advisory.json`) containing:
- Control identifier and SOC 2 mapping
- Pass/fail/warning status per resource
- Evidence collected
- Timestamp and scope
- Organization identifier (killswitch-advisory)

### Agents
Each `run_*_agent.py` script:
1. Imports shared logic from `otvp_agent/`
2. Authenticates to AWS (read-only IAM permissions)
3. Queries relevant AWS services
4. Evaluates findings against defined criteria
5. Writes a trust envelope JSON file to the repo root

**Critical:** Agents are **read-only**. They observe and report. They never modify infrastructure.

## Development Setup

```bash
cd ~/otvp-projects/otvp-sdk
python3 -m venv otvp-env
source otvp-env/bin/activate

# Editable install with dev + supabase extras (canonical, uses pyproject.toml)
pip install -e ".[dev,supabase]"
```

## Running Agents

```bash
source otvp-env/bin/activate
python run_mfa_agent.py
python run_network_agent.py
# etc.

# Every AWS runner shares the same flags:
python run_agent.py --region us-east-1 --environment production --subject killswitch-advisory
```

## Tests & Linting

The `tests/` suite covers the crypto/Merkle/envelope/CLI core and is fully
deterministic — no AWS calls. CI runs both on every PR.

```bash
pytest -q          # run the test suite
ruff check .       # lint
```

## Development Rules

- **Read-only AWS access** — agents must never use write permissions
- **No credentials in code** — AWS auth via environment variables, profiles, or IAM roles
- **Deterministic output** — same infrastructure state should produce the same envelope
- **Error handling** — if an agent can't access a resource, report "unable to assess" not "pass"
- **Envelope files ARE committed** — they're output artifacts and should be versioned
- **Do not commit:** `otvp-env/`, `.env`, `*.log`, `__pycache__/`

## AWS Permissions Model

Agents need read-only access to: IAM, EC2, S3, RDS, CloudTrail, KMS, ELBv2, ACM, WAFv2, SSM, Inspector, AWS Backup, VPC.

Recommended: dedicated IAM role with `ReadOnlyAccess`, scoped down per-agent as the project matures.

## Relationship to Other Repos

- **otvp** defines the spec that this SDK implements
- **otvp-app** consumes this SDK to run agents and display envelopes
- **otvp-dashboard** is deprecated static UI
- See `~/otvp-projects/CLAUDE.md` for full system overview

## Owner Context

Bil Harmer — CISO at Supabase. Returning to coding after 20+ years. Be explicit about commands, file paths, and Python conventions. Don't assume familiarity with modern toolchains.
