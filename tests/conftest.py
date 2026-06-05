"""Shared fixtures for the OTVP SDK test suite.

All tests here are pure-Python and deterministic — they never touch AWS, boto3,
or the network.
"""
import pytest

from otvp_agent import Agent, AgentConfig, Domain, KeyPair


@pytest.fixture
def keypair() -> KeyPair:
    return KeyPair.generate()


@pytest.fixture
def agent(keypair: KeyPair) -> Agent:
    config = AgentConfig(
        agent_id="test-agent-v1",
        vendor="OTVP Test Suite",
        version="0.0.1",
        key_pair=keypair,
        domains=[Domain.ENCRYPTION_AT_REST],
    )
    return Agent(config)
