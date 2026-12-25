"""Real N-of-M multi-party approval and full-history approval chains.

ApprovalPolicy holds approver PUBLIC keys only. It has no sign method and never
holds an approver private key. Approvals arrive from outside as
{approver_id: signature_hex}; each approver signs on their own device.
"""
from __future__ import annotations

from types import MappingProxyType

from .hashutil import canonical_bytes
from .keys import fingerprint_of, public_from_hex, verify_signature
from .revocation import KeyRevocationList

APPROVAL_FIELDS = (
    "commit_id",
    "action_type",
    "resource_id",
    "amount",
    "destination",
    "revocation_version",
    "policy_id",
)


def _get(obj, name):
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def approval_payload(commit, policy_id: str) -> bytes:
    """Bytes each approver signs. Binds the approval to one exact action."""
    body = {k: _get(commit, k) for k in APPROVAL_FIELDS if k != "policy_id"}
    body["policy_id"] = policy_id
    return canonical_bytes(body)


class ApprovalPolicy:
    def __init__(self, policy_id: str, approver_public_keys: dict, threshold: int,
                 key_revocation_list: KeyRevocationList | None = None) -> None:
        if not isinstance(policy_id, str) or not policy_id:
            raise ValueError("policy_id is required")
        keys = {}
        for approver_id, pub in dict(approver_public_keys or {}).items():
            if not isinstance(approver_id, str) or not approver_id:
                raise ValueError("approver ids must be non-empty strings")
            keys[approver_id] = public_from_hex(pub) if isinstance(pub, str) else pub
        if not keys:
            raise ValueError("at least one approver public key is required")
        if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= len(keys):
            raise ValueError("threshold must be an integer in [1, number of approvers]")
        self.policy_id = policy_id
        self._keys = MappingProxyType(keys)
        self.threshold = threshold
        self.krl = key_revocation_list if key_revocation_list is not None else KeyRevocationList()

    @property
    def approver_ids(self) -> list[str]:
        return sorted(self._keys)

    def payload_for(self, commit) -> bytes:
        return approval_payload(commit, self.policy_id)

    def verify(self, commit, approvals) -> tuple[bool, str]:
        """Count distinct registered, unrevoked approvers with a valid signature."""
        try:
            if not isinstance(approvals, dict):
                return False, "INSUFFICIENT_APPROVALS"
            payload = self.payload_for(commit)
            valid: set[str] = set()
            for approver_id, sig in approvals.items():
                if not isinstance(approver_id, str) or approver_id not in self._keys:
                    return False, "UNKNOWN_APPROVER"
                pub = self._keys[approver_id]
                if self.krl.is_revoked(fingerprint_of(pub)):
                    return False, "APPROVER_KEY_REVOKED"
                if not verify_signature(pub, payload, sig):
                    return False, "BAD_APPROVAL_SIGNATURE"
                valid.add(approver_id)
            if len(valid) < self.threshold:
                return False, "INSUFFICIENT_APPROVALS"
            return True, "APPROVALS_OK"
        except Exception:
            return False, "INSUFFICIENT_APPROVALS"

    def to_public_dict(self) -> dict:
        from .keys import public_hex
        return {
            "policy_id": self.policy_id,
            "threshold": self.threshold,
            "approver_public_keys": {k: public_hex(v) for k, v in sorted(self._keys.items())},
        }

    @classmethod
    def from_public_dict(cls, d, key_revocation_list=None) -> "ApprovalPolicy":
        if not isinstance(d, dict):
            raise ValueError("policy must be an object")
        return cls(d.get("policy_id"), d.get("approver_public_keys"), d.get("threshold"),
                   key_revocation_list)


def verify_approvals(policy, commit, approvals) -> tuple[bool, str]:
    if not isinstance(policy, ApprovalPolicy):
        return False, "INSUFFICIENT_APPROVALS"
    return policy.verify(commit, approvals)


def approval_set_fingerprint(approvals: dict) -> str:
    """Display-only fingerprint of an approval set. NOT a signature and never proof."""
    from .hashutil import sha256_hex
    return sha256_hex(canonical_bytes(approvals))


# ---------------------------------------------------------------------------
# Approval chain: append-only history whose revocation check scans every record
# ---------------------------------------------------------------------------
CLEAN = "CLEARED"
CHALLENGED = "CHALLENGED"
REVOKED = "REVOKED"
RESOLUTION = "RESOLUTION"
_BLOCKING = frozenset({CHALLENGED, REVOKED})
_KNOWN = frozenset({CLEAN, CHALLENGED, REVOKED, RESOLUTION})


class ApprovalChainError(Exception):
    pass


class ApprovalChain:
    """Append-only history for one resource.

    revoked() is True if ANY record in history is CHALLENGED or REVOKED and no
    later RESOLUTION record, signed by the resolution authority, names it.
    Records are immutable once appended and versions cannot be reused.
    """

    def __init__(self, resource_id: str, resolution_public_key=None) -> None:
        self.resource_id = resource_id
        if isinstance(resolution_public_key, str):
            resolution_public_key = public_from_hex(resolution_public_key)
        self._resolution_pub = resolution_public_key
        self._records: list[MappingProxyType] = []
        self._versions: set[str] = set()

    def __len__(self) -> int:
        return len(self._records)

    def current(self):
        return dict(self._records[-1]) if self._records else None

    def records(self) -> list[dict]:
        return [dict(r) for r in self._records]

    @staticmethod
    def resolution_payload(resource_id: str, record: dict) -> bytes:
        body = {k: v for k, v in record.items() if k != "signature"}
        body["resource_id"] = resource_id
        return canonical_bytes(body)

    def _check_new(self, record: dict) -> dict:
        if not isinstance(record, dict):
            raise ApprovalChainError("record must be an object")
        version = record.get("version")
        if not isinstance(version, str) or not version:
            raise ApprovalChainError("record version is required")
        if version in self._versions:
            raise ApprovalChainError(f"version already exists: {version}")
        status = record.get("status")
        if status not in _KNOWN:
            raise ApprovalChainError(f"unknown record status: {status!r}")
        rec = dict(record)
        if status == RESOLUTION:
            resolves = rec.get("resolves")
            if not isinstance(resolves, list) or not resolves:
                raise ApprovalChainError("resolution must name the versions it resolves")
            if self._resolution_pub is None or not verify_signature(
                    self._resolution_pub, self.resolution_payload(self.resource_id, rec),
                    rec.get("signature")):
                raise ApprovalChainError("resolution is not signed by the resolution authority")
        return rec

    def append(self, record: dict) -> dict:
        rec = self._check_new(record)
        self._records.append(MappingProxyType(rec))
        self._versions.add(rec["version"])
        return dict(rec)

    def bump(self, record: dict) -> dict:
        """Challenge the current record, then append the new record."""
        rec = self._check_new(record)
        if self._records:
            cur = dict(self._records[-1])
            if cur.get("status") != RESOLUTION:
                cur["status"] = CHALLENGED
                self._records[-1] = MappingProxyType(cur)
        self._records.append(MappingProxyType(rec))
        self._versions.add(rec["version"])
        return dict(rec)

    def revoked(self) -> bool:
        open_blocks: set[str] = set()
        for rec in self._records:
            status = rec.get("status")
            if status in _BLOCKING:
                open_blocks.add(rec["version"])
            elif status == RESOLUTION:
                for v in rec.get("resolves", []):
                    open_blocks.discard(v)
        return bool(open_blocks)

    def as_dict(self) -> dict:
        return {"resource_id": self.resource_id, "records": self.records()}
