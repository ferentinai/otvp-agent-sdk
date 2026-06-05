"""Tests for the shared runner CLI scaffolding (otvp_agent.cli)."""
from otvp_agent.cli import DEFAULT_REGION, build_parser


def _parse(argv, monkeypatch, env=None):
    for k in ("AWS_DEFAULT_REGION", "OTVP_ENVIRONMENT"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    return build_parser("test").parse_args(argv)


def test_defaults(monkeypatch):
    args = _parse([], monkeypatch)
    assert args.region == DEFAULT_REGION
    assert args.subject == "killswitch-advisory"
    assert args.relying_party is None
    # The bug we fixed: environment must default to production, never "test".
    assert args.environment == "production"


def test_environment_flag_overrides(monkeypatch):
    args = _parse(["--environment", "staging"], monkeypatch)
    assert args.environment == "staging"


def test_environment_env_var(monkeypatch):
    args = _parse([], monkeypatch, env={"OTVP_ENVIRONMENT": "sandbox"})
    assert args.environment == "sandbox"


def test_region_env_var(monkeypatch):
    args = _parse([], monkeypatch, env={"AWS_DEFAULT_REGION": "eu-west-1"})
    assert args.region == "eu-west-1"


def test_flag_beats_env_var(monkeypatch):
    args = _parse(["--region", "ap-south-1"], monkeypatch,
                  env={"AWS_DEFAULT_REGION": "eu-west-1"})
    assert args.region == "ap-south-1"
