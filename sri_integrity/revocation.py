"""Revocation bookkeeping and the key revocation list.

Revocation is one-way: bump() and sensor_trigger() move an item to REVOKED and
advance its version. Nothing here moves a revoked item back to live.
"""
from __future__ import annotations

from .hashutil import is_hex


class RevocationStatus:
    LIVE = "LIVE"
    REVOKED = "REVOKED"
    ACTIVE = "ACTIVE"  # legacy alias of not-revoked, accepted only when reading

    _NOT_REVOKED = frozenset({"LIVE", "ACTIVE"})

    def __init__(self, version: str = "0", status: str = "LIVE"):
        self.version = str(version)
        self.status = status

    @property
    def revocation_version(self) -> str:
        return self.version

    def revoked(self) -> bool:
        # Anything that is not an explicit not-revoked state counts as revoked.
        return self.status not in self._NOT_REVOKED

    def bump(self) -> int:
        try:
            self.version = str(int(self.version) + 1)
        except (TypeError, ValueError):
            self.version = "1"
        self.status = self.REVOKED
        return int(self.version)

    def sensor_trigger(self, alert: dict | None = None) -> int:
        """A sensor alert revokes the current state and bumps the version."""
        return self.bump()

    def as_dict(self) -> dict:
        return {"revocation_version": self.version, "revocation_status": self.status}

    @classmethod
    def from_dict(cls, d) -> "RevocationStatus":
        if not isinstance(d, dict):
            raise ValueError("revocation must be an object")
        return cls(d.get("revocation_version", "0"), d.get("revocation_status", "REVOKED"))


class KeyRevocationList:
    """Set of revoked key fingerprints (sha256 of the raw Ed25519 public key)."""

    def __init__(self, revoked_fingerprints=None) -> None:
        self._revoked: set[str] = set()
        for fp in revoked_fingerprints or []:
            self.revoke(fp)

    def revoke(self, fingerprint: str) -> None:
        if not is_hex(fingerprint, 64):
            raise ValueError("fingerprint must be 32 bytes of hex")
        self._revoked.add(fingerprint.lower())

    def is_revoked(self, fingerprint) -> bool:
        if not isinstance(fingerprint, str):
            return True
        return fingerprint.lower() in self._revoked

    def to_dict(self) -> dict:
        return {"revoked_key_fingerprints": sorted(self._revoked)}

    @classmethod
    def from_dict(cls, d) -> "KeyRevocationList":
        if not isinstance(d, dict) or not isinstance(d.get("revoked_key_fingerprints"), list):
            raise ValueError("key revocation list must contain revoked_key_fingerprints")
        return cls(d["revoked_key_fingerprints"])
