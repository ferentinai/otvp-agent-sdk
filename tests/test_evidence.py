"""Tests for evidence signing and the Merkle-backed evidence store."""
from otvp_agent import Agent, Evidence, EvidenceType


def _make_evidence(value: bool = True) -> Evidence:
    return Evidence(
        evidence_type=EvidenceType.OBSERVATION,
        domain="data_protection.encryption.at_rest",
        source={"type": "cloud_api", "provider": "aws"},
        observation={
            "resource": "arn:aws:rds:us-east-1:123:db/x",
            "property": "StorageEncrypted",
            "value": value,
        },
    )


def test_sign_and_verify_evidence(agent: Agent):
    signed = agent.sign_evidence(_make_evidence())
    assert agent.verify_evidence(signed) is True
    assert signed.agent_id == agent.agent_id
    assert signed.signature


def test_verify_evidence_rejects_tampered_observation(agent: Agent):
    signed = agent.sign_evidence(_make_evidence(value=True))
    signed.observation["value"] = False  # tamper after signing
    assert agent.verify_evidence(signed) is False


def test_store_grows_and_exposes_root(agent: Agent):
    store = agent.evidence_store
    start = store.size
    agent.sign_evidence(_make_evidence())
    agent.sign_evidence(_make_evidence(value=False))
    assert store.size == start + 2
    assert store.root_hash is not None


def test_store_proofs_verify(agent: Agent):
    agent.sign_evidence(_make_evidence())
    agent.sign_evidence(_make_evidence(value=False))
    for i in range(agent.evidence_store.size):
        assert agent.evidence_store.get_proof(i).verify() is True


def test_store_lookup_by_id(agent: Agent):
    signed = agent.sign_evidence(_make_evidence())
    assert agent.evidence_store.get(signed.evidence_id).evidence_id == signed.evidence_id
