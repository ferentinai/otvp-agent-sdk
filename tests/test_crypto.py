"""Tests for Ed25519 keypair signing/verification (otvp_agent.crypto.keys)."""
from otvp_agent import KeyPair


def test_sign_verify_roundtrip(keypair: KeyPair):
    data = b"trust envelope payload"
    sig = keypair.sign(data)
    assert isinstance(sig, str)  # base64 string
    assert keypair.verify(sig, data) is True


def test_verify_rejects_tampered_data(keypair: KeyPair):
    sig = keypair.sign(b"original")
    assert keypair.verify(sig, b"tampered") is False


def test_verify_rejects_wrong_key(keypair: KeyPair):
    other = KeyPair.generate()
    data = b"payload"
    sig = keypair.sign(data)
    assert other.verify(sig, data) is False


def test_verify_rejects_garbage_signature(keypair: KeyPair):
    # A malformed signature must return False, not raise.
    assert keypair.verify("not-base64-!!", b"payload") is False


def test_sign_json_is_order_independent(keypair: KeyPair):
    # Canonical JSON means key order in the dict must not change the signature.
    a = {"b": 2, "a": 1, "nested": {"y": 9, "x": 8}}
    b = {"a": 1, "nested": {"x": 8, "y": 9}, "b": 2}
    assert keypair.sign_json(a) == keypair.sign_json(b)
    assert keypair.verify_json(keypair.sign_json(a), b) is True


def test_sign_json_detects_value_change(keypair: KeyPair):
    obj = {"result": "SATISFIED", "confidence": 1.0}
    sig = keypair.sign_json(obj)
    obj["confidence"] = 0.5
    assert keypair.verify_json(sig, obj) is False


def test_public_key_b64_is_stable(keypair: KeyPair):
    assert keypair.public_key_b64() == keypair.public_key_b64()


def test_two_keypairs_differ():
    assert KeyPair.generate().public_key_b64() != KeyPair.generate().public_key_b64()


def test_private_pem_roundtrip(keypair: KeyPair):
    pem = keypair.export_private_pem()
    restored = KeyPair.from_private_pem(pem)
    # A signature from the restored key must verify, and match the original's
    # public key — proving the same private key was reconstructed.
    assert restored.public_key_b64() == keypair.public_key_b64()
    data = b"cross-instance"
    assert keypair.verify(restored.sign(data), data) is True


def test_fingerprint_is_deterministic_and_distinct(keypair: KeyPair):
    assert keypair.public_key_fingerprint() == keypair.public_key_fingerprint()
    assert keypair.public_key_fingerprint() != KeyPair.generate().public_key_fingerprint()


def test_dns_txt_record_contains_kid(keypair: KeyPair):
    record = keypair.dns_txt_record(kid="key-2026")
    assert "key-2026" in record
