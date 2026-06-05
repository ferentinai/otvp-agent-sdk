"""Ed25519 key management for OTVP agents."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat,
    load_pem_private_key, load_pem_public_key,
)


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_signature(public_key_b64: str, signature_b64: str, data: bytes) -> bool:
    """Verify a signature using only a base64 raw Ed25519 public key.

    This is the third-party verification primitive: a relying party can check an
    envelope's signature from the public key embedded in it (and anchored via the
    DNS TXT record) without ever holding the private key.
    """
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        pub.verify(base64.b64decode(signature_b64), data)
        return True
    except Exception:
        return False


def verify_json(public_key_b64: str, signature_b64: str, obj: dict) -> bool:
    """Canonical-JSON variant of :func:`verify_signature`."""
    return verify_signature(public_key_b64, signature_b64, canonical_json(obj))


@dataclass(frozen=True)
class PublicKeyRef:
    key_id: str
    public_key_b64: str
    entity_id: str
    entity_type: str
    certification_ref: str | None = None
    def to_dict(self) -> dict:
        d = {"key_id": self.key_id, "public_key_b64": self.public_key_b64,
             "entity_id": self.entity_id, "entity_type": self.entity_type}
        if self.certification_ref: d["certification_ref"] = self.certification_ref
        return d


@dataclass(frozen=True)
class KeyPair:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def generate(cls) -> KeyPair:
        pk = Ed25519PrivateKey.generate()
        return cls(private_key=pk, public_key=pk.public_key())

    @classmethod
    def load_or_generate(cls, private_path: str | Path, public_path: str | Path) -> KeyPair:
        """Load a persisted keypair, generating and saving it on first use.

        Persistence is what makes envelopes verifiable across runs and by third
        parties — a fresh key each run would make every signature unverifiable.
        The private key file is created with 0600 permissions.
        """
        private_path, public_path = Path(private_path), Path(public_path)
        if private_path.exists():
            kp = cls.from_private_pem(private_path.read_bytes())
            if not public_path.exists():
                public_path.write_bytes(kp.export_public_pem())
            return kp
        private_path.parent.mkdir(parents=True, exist_ok=True)
        kp = cls.generate()
        kp.save(private_path, public_path)
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass
        return kp

    @classmethod
    def default(cls) -> KeyPair:
        """The persistent agent signing key.

        Location: ``$OTVP_KEY_DIR`` (default ``~/.otvp``), files
        ``signing_key.pem`` (private) and ``signing_key.pub.pem`` (public).
        """
        key_dir = Path(os.environ.get("OTVP_KEY_DIR", Path.home() / ".otvp")).expanduser()
        return cls.load_or_generate(key_dir / "signing_key.pem", key_dir / "signing_key.pub.pem")

    @classmethod
    def from_pem_files(cls, private_path: str | Path, public_path: str | Path) -> KeyPair:
        priv = load_pem_private_key(Path(private_path).read_bytes(), password=None)
        pub = load_pem_public_key(Path(public_path).read_bytes())
        assert isinstance(priv, Ed25519PrivateKey) and isinstance(pub, Ed25519PublicKey)
        return cls(private_key=priv, public_key=pub)

    @classmethod
    def from_private_pem(cls, pem_data: bytes) -> KeyPair:
        priv = load_pem_private_key(pem_data, password=None)
        assert isinstance(priv, Ed25519PrivateKey)
        return cls(private_key=priv, public_key=priv.public_key())

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self.private_key.sign(data)).decode("ascii")

    def verify(self, signature_b64: str, data: bytes) -> bool:
        try:
            self.public_key.verify(base64.b64decode(signature_b64), data)
            return True
        except Exception:
            return False

    def sign_json(self, obj: dict) -> str:
        return self.sign(canonical_json(obj))

    def verify_json(self, signature_b64: str, obj: dict) -> bool:
        return self.verify(signature_b64, canonical_json(obj))

    def public_key_b64(self) -> str:
        raw = self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw).decode("ascii")

    def export_private_pem(self) -> bytes:
        return self.private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

    def export_public_pem(self) -> bytes:
        return self.public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def public_key_fingerprint(self) -> str:
        """SHA-256 hex digest of the raw Ed25519 public key bytes."""
        raw = self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return hashlib.sha256(raw).hexdigest()

    def key_id(self) -> str:
        """Short, stable key identifier (first 16 hex of the fingerprint)."""
        return self.public_key_fingerprint()[:16]

    def dns_txt_record(self, kid: str, org_id: str | None = None) -> str:
        """Generate the DNS TXT record value for OTVP domain verification.

        Returns the value for a TXT record at _otvp.{domain}:
          v=otvp1; fp={sha256-hex}; kid={key_id}; org={otvp_id}
        """
        record = f"v=otvp1; fp={self.public_key_fingerprint()}; kid={kid}"
        if org_id:
            record += f"; org={org_id}"
        return record

    def save(self, private_path: str | Path, public_path: str | Path) -> None:
        Path(private_path).write_bytes(self.export_private_pem())
        Path(public_path).write_bytes(self.export_public_pem())
