# OTVP Agent SDK — AWS Encryption Agent (Live)

## Quick Start

```bash
# 1. Create virtual environment
python3 -m venv otvp-env
source otvp-env/bin/activate

# 2. Install the package (canonical: uses pyproject.toml)
pip install -e .
# ...or with dev tooling (pytest, ruff) and Supabase support:
# pip install -e ".[dev,supabase]"

# 3. Configure AWS credentials
export AWS_PROFILE=otvp-test
export AWS_DEFAULT_REGION=us-east-1

# 4. Run the agent
python run_agent.py
```

### CLI options

| Flag | Default | Description |
|------|---------|-------------|
| `--region` | `$AWS_DEFAULT_REGION` or `us-east-2` | AWS region to scan |
| `--subject` | `killswitch-advisory` | Subject organization name |
| `--relying-party` | `None` | Relying party organization name |
| `--environment` | `$OTVP_ENVIRONMENT` or `production` | Environment scope recorded on the claim |

## What It Does

Scans your AWS account for RDS instances, S3 buckets, and EBS volumes.
Evaluates encryption status. Produces a cryptographically signed Trust Envelope.

## Encryption Criteria

A resource is **compliant** if it has encryption at rest enabled, using any
algorithm:

- **RDS** — `StorageEncrypted = true`
- **EBS** — `Encrypted = true`
- **S3** — any default server-side encryption (SSE-S3/`AES256` **or**
  SSE-KMS/`aws:kms`). The KMS-vs-SSE-S3 distinction is preserved in the
  evidence metadata (`is_kms`) for relying parties that require KMS, but it
  does not affect the compliance result.

The claim is `SATISFIED` only when **all** scanned resources are encrypted;
otherwise it is `PARTIAL`, and the non-compliant resources are listed in the
claim caveats.

## Output

Writes `trust_envelope_<subject>.json` to the repo root — a signed,
point-in-time posture snapshot containing the claim result, confidence,
per-resource evidence (with a Merkle root), and a composite level
(`VERIFIED` when the claim is satisfied).

## Architecture

```
Collect (boto3) → Sign (Ed25519) → Store (Merkle) → Evaluate → Claim → Envelope
```

Only two runtime dependencies: `cryptography` + `boto3`.

## The Agent Suite

This runner (`run_agent.py`) is one of **24 control agents** — 11 for AWS and 13
for Supabase. All AWS runners share the same flags via `otvp_agent.cli.run_cli`
and emit the same trust-envelope format. See [CLAUDE.md](CLAUDE.md) for the full
control-to-runner inventory and SOC 2 mappings.

## Tests

The core (crypto, Merkle proofs, claims, envelopes, CLI) has a deterministic,
AWS-free test suite. CI runs lint + tests on Python 3.9/3.11/3.12.

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```
