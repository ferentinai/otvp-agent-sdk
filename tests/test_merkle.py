"""Tests for the Merkle tree and inclusion proofs (otvp_agent.crypto.merkle)."""
import pytest

from otvp_agent.crypto.merkle import MerkleTree, hash_leaf, hash_pair


def test_empty_tree():
    tree = MerkleTree()
    assert tree.size == 0
    assert tree.root_hash is None


def test_append_grows_and_returns_leaf_hash():
    tree = MerkleTree()
    h = tree.append(b"item-0")
    assert tree.size == 1
    assert isinstance(h, str) and len(h) == 64  # sha256 hex
    assert tree.root_hash is not None


def test_single_leaf_root_equals_leaf():
    tree = MerkleTree()
    leaf = tree.append(b"only")
    assert tree.root_hash == leaf


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 9])
def test_all_proofs_verify(n: int):
    tree = MerkleTree()
    for i in range(n):
        tree.append(f"item-{i}".encode())
    for i in range(n):
        assert tree.get_proof(i).verify() is True
        assert tree.verify_leaf(i, f"item-{i}".encode()) is True


def test_verify_leaf_rejects_wrong_data():
    tree = MerkleTree()
    tree.append(b"a")
    tree.append(b"b")
    assert tree.verify_leaf(0, b"not-a") is False


def test_root_changes_when_data_changes():
    t1 = MerkleTree()
    t1.append(b"a")
    t1.append(b"b")
    t2 = MerkleTree()
    t2.append(b"a")
    t2.append(b"c")
    assert t1.root_hash != t2.root_hash


def test_root_is_deterministic_for_same_input():
    def build():
        t = MerkleTree()
        for i in range(6):
            t.append(f"x{i}".encode())
        return t.root_hash

    assert build() == build()


def test_tampered_proof_fails_verification():
    tree = MerkleTree()
    for i in range(4):
        tree.append(f"item-{i}".encode())
    proof = tree.get_proof(2)
    assert proof.verify() is True
    proof.root_hash = "0" * 64  # corrupt the expected root
    assert proof.verify() is False


# ── Hardening: domain separation + order sensitivity ───────────────────

def test_leaf_and_node_hashing_are_domain_separated():
    # A leaf hash must never collide with an internal-node hash of the same
    # material (RFC 6962-style 0x00/0x01 prefixing) — defeats second-preimage.
    data = b"x"
    leaf = hash_leaf(data)
    # An internal node combining two copies of that leaf must differ from it.
    assert hash_pair(leaf, leaf) != leaf


def test_order_matters_no_sorting():
    # With sorted-pair hashing removed, sibling order is bound into the root.
    t1 = MerkleTree()
    t1.append(b"a")
    t1.append(b"b")
    t2 = MerkleTree()
    t2.append(b"b")
    t2.append(b"a")
    assert t1.root_hash != t2.root_hash


def test_proof_direction_is_honored():
    # A proof whose sibling direction is flipped must fail (it previously passed
    # because hash_pair sorted its inputs and ignored direction).
    tree = MerkleTree()
    for i in range(4):
        tree.append(f"item-{i}".encode())
    proof = tree.get_proof(1)
    assert proof.verify() is True
    flipped = [(h, "left" if d == "right" else "right") for h, d in proof.proof_hashes]
    proof.proof_hashes = flipped
    assert proof.verify() is False
