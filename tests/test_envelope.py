"""Tests for claims, trust envelopes, scoring, and end-to-end verification."""
import json

from otvp_agent import Agent
from otvp_agent.claims import ClaimResult, ClaimScope
from otvp_agent.envelope import TrustLevel


def _claim(agent: Agent, result=ClaimResult.SATISFIED, confidence=1.0):
    return agent.create_claim(
        domain="data_protection.encryption.at_rest",
        assertion="All production storage resources are encrypted at rest",
        result=result,
        confidence=confidence,
        scope=ClaimScope(environment="production", services=["S3"], regions=["us-east-1"]),
    )


def test_create_and_verify_claim(agent: Agent):
    claim = _claim(agent)
    assert agent.verify_claim(claim) is True
    assert claim.signature


def test_verify_claim_rejects_tamper(agent: Agent):
    claim = _claim(agent, confidence=1.0)
    claim.confidence = 0.1  # tamper post-signing
    assert agent.verify_claim(claim) is False


def test_build_and_verify_envelope(agent: Agent):
    env = agent.build_envelope(claims=[_claim(agent)], subject="killswitch-advisory")
    assert agent.verify_envelope(env) is True
    assert env.signer_id == agent.agent_id


def test_envelope_json_roundtrips_and_is_valid_json(agent: Agent):
    env = agent.build_envelope(claims=[_claim(agent)], subject="killswitch-advisory")
    payload = json.loads(env.to_json())
    assert payload["subject"]["organization"] == "killswitch-advisory"
    assert payload["claims"][0]["result"] == "SATISFIED"
    assert payload["signature"]


def test_satisfied_claim_scores_verified(agent: Agent):
    env = agent.build_envelope(claims=[_claim(agent, ClaimResult.SATISFIED, 1.0)],
                               subject="killswitch-advisory")
    assert env.composite_level == TrustLevel.VERIFIED


def test_indeterminate_claim_scores_critical(agent: Agent):
    env = agent.build_envelope(claims=[_claim(agent, ClaimResult.INDETERMINATE, 0.0)],
                               subject="killswitch-advisory")
    assert env.composite_level == TrustLevel.CRITICAL


def test_trust_level_from_score_thresholds():
    assert TrustLevel.from_score(1.0) == TrustLevel.VERIFIED
    assert TrustLevel.from_score(0.95) == TrustLevel.VERIFIED
    assert TrustLevel.from_score(0.80) == TrustLevel.HIGH
    assert TrustLevel.from_score(0.60) == TrustLevel.MEDIUM
    assert TrustLevel.from_score(0.40) == TrustLevel.LOW
    assert TrustLevel.from_score(0.0) == TrustLevel.CRITICAL


def test_claim_result_enum_values():
    assert ClaimResult.SATISFIED.value == "SATISFIED"
    assert ClaimResult.PARTIAL.value == "PARTIAL"
    assert ClaimResult.INDETERMINATE.value == "INDETERMINATE"
