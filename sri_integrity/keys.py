"""Ed25519 signing keys and signature verification.

Only the issuing side (the party that records decisions) holds a private key.
Approvers sign on their own devices; this package only ever sees their public
keys. A retired key keeps public information only and cannot sign.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .hashutil import canonical_bytes, is_hex, sha256_hex

SIGNED_FIELDS = (
    "commit_id",
    "gate_version",
    "decision",
    "reason",
    "authority_hash",
    "request_hash",
    "pre_state_hash",
    "principal_id",
    "actor_id",
    "action_type",
    "resource_id",
    "amount",
    "destination",
    "payment_identity",
    "nonce",
    "committed_at",
    "revocation_version",
)


def signed_payload(obj) -> bytes:
    """Canonical bytes of the commit fields covered by the issuer signature."""
    d = obj if isinstance(obj, dict) else {k: getattr(obj, k, None) for k in SIGNED_FIELDS}
    body = {k: d.get(k) for k in SIGNED_FIELDS}
    return canonical_bytes(body)


def public_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def fingerprint_of(pub: Ed25519PublicKey) -> str:
    return sha256_hex(bytes.fromhex(public_hex(pub)))


class RetiredKey:
    """Public record of a superseded signing key. Holds no private key and cannot sign."""

    __slots__ = ("key_id", "fingerprint", "generation")

    def __init__(self, key_id: str, fingerprint: str, generation: int) -> None:
        self.key_id = key_id
        self.fingerprint = fingerprint
        self.generation = generation

    def to_dict(self) -> dict:
        return {"key_id": self.key_id, "fingerprint": self.fingerprint, "generation": self.generation}

    def __repr__(self) -> str:
        return f"RetiredKey(key_id={self.key_id!r}, fingerprint={self.fingerprint!r}, generation={self.generation})"


class Issuer:
    """Holds one Ed25519 private key used to sign commits and audit events."""

    def __init__(self, key_id: str, priv: Ed25519PrivateKey, pub: Ed25519PublicKey | None = None):
        self.key_id = key_id
        self.generation = 0
        self._priv = priv
        self.pub = pub if pub is not None else priv.public_key()
        self.fingerprint = fingerprint_of(self.pub)

    @classmethod
    def generate(cls, key_id: str) -> "Issuer":
        return cls(key_id, Ed25519PrivateKey.generate())

    def sign(self, payload: bytes) -> str:
        if self._priv is None:
            raise RuntimeError("issuer has no private key")
        return self._priv.sign(bytes(payload)).hex()

    def sign_commit(self, commit) -> str:
        return self.sign(signed_payload(commit))

    def rotate_key(self, key_revocation_list=None) -> RetiredKey:
        """Move to a new key generation.

        Returns a RetiredKey holding public information only. If a key
        revocation list is given, the retired fingerprint is revoked in it.
        """
        retired = RetiredKey(self.key_id, self.fingerprint, self.generation)
        self.generation += 1
        self._priv = Ed25519PrivateKey.generate()
        self.pub = self._priv.public_key()
        self.fingerprint = fingerprint_of(self.pub)
        if key_revocation_list is not None:
            key_revocation_list.revoke(retired.fingerprint)
        return retired


def verify_signature(pub, payload: bytes, sig_hex) -> bool:
    """True only if sig_hex is a valid Ed25519 signature by pub over payload."""
    if pub is None or not isinstance(payload, (bytes, bytearray)):
        return False
    if not is_hex(sig_hex, 128):
        return False
    try:
        pub.verify(bytes.fromhex(sig_hex), bytes(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def public_from_hex(hexkey) -> Ed25519PublicKey:
    if not is_hex(hexkey, 64):
        raise ValueError("public key must be 32 bytes of hex")
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hexkey))
