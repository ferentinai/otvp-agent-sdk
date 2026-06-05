"""Tests for the Merkle tree and inclusion proofs (otvp_agent.crypto.merkle)."""
import pytest

from otvp_agent.crypto.merkle import MerkleTree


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
