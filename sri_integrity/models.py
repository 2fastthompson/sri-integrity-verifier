"""Data shapes that flow through acceptance: Commit, Spec, DenialReceipt, ExecutionEvidence."""
from __future__ import annotations

from .hashutil import canonical_bytes, sha256_hex


class Commit:
    def __init__(self, commit_id, gate_version="vGate-integrity-1", decision="", reason="",
                 authority_hash=None, request_hash=None, pre_state_hash=None,
                 principal_id="", actor_id="", action_type="", resource_id="",
                 amount=0, destination="", payment_identity="", nonce="",
                 committed_at="", revocation_version=""):
        self.commit_id = commit_id
        self.gate_version = gate_version
        self.decision = decision
        self.reason = reason
        self.authority_hash = authority_hash
        self.request_hash = request_hash
        self.pre_state_hash = pre_state_hash
        self.principal_id = principal_id
        self.actor_id = actor_id
        self.action_type = action_type
        self.resource_id = resource_id
        self.amount = amount
        self.destination = destination
        self.payment_identity = payment_identity
        self.nonce = nonce
        self.committed_at = committed_at
        self.revocation_version = revocation_version

    @property
    def absent(self) -> bool:
        return not isinstance(self.commit_id, str) or not self.commit_id

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in (
            "commit_id", "gate_version", "decision", "reason", "authority_hash",
            "request_hash", "pre_state_hash", "principal_id", "actor_id", "action_type",
            "resource_id", "amount", "destination", "payment_identity", "nonce",
            "committed_at", "revocation_version")}

    @classmethod
    def from_dict(cls, d: dict) -> "Commit":
        if not isinstance(d, dict):
            raise ValueError("commit must be an object")
        return cls(**{k: d.get(k) for k in (
            "commit_id", "gate_version", "decision", "reason", "authority_hash",
            "request_hash", "pre_state_hash", "principal_id", "actor_id", "action_type",
            "resource_id", "amount", "destination", "payment_identity", "nonce",
            "committed_at", "revocation_version")})


class Spec:
    """The authority a commit must match: who authorized it, the ceiling, destination, expiry."""

    def __init__(self, authority_id=None, authorized_amount_or_ceiling=None,
                 authorized_destination=None, authorized_payment_identity=None,
                 spec_expires_at=None):
        self.authority_id = authority_id
        self.authorized_amount_or_ceiling = authorized_amount_or_ceiling
        self.authorized_destination = authorized_destination
        self.authorized_payment_identity = authorized_payment_identity
        self.spec_expires_at = spec_expires_at

    @property
    def absent(self) -> bool:
        return (self.authority_id is None and self.authorized_amount_or_ceiling is None
                and self.authorized_destination is None and self.authorized_payment_identity is None
                and self.spec_expires_at is None)

    def authority_hash(self) -> str:
        """Hash a commit's authority_hash must equal to be bound to this spec."""
        return sha256_hex(canonical_bytes({"authority_id": self.authority_id}))

    def to_dict(self) -> dict:
        return {
            "authority_id": self.authority_id,
            "authorized_amount_or_ceiling": self.authorized_amount_or_ceiling,
            "authorized_destination": self.authorized_destination,
            "authorized_payment_identity": self.authorized_payment_identity,
            "spec_expires_at": self.spec_expires_at,
        }

    @classmethod
    def from_dict(cls, d) -> "Spec":
        if d is None:
            return cls()
        if not isinstance(d, dict):
            raise ValueError("spec must be an object")
        return cls(d.get("authority_id"), d.get("authorized_amount_or_ceiling"),
                   d.get("authorized_destination"), d.get("authorized_payment_identity"),
                   d.get("spec_expires_at"))


class DenialReceipt:
    """Denial receipt. A denial never carries an executed amount, destination, or payment identity."""

    def __init__(self, executed_amount=None, destination=None, payment_identity=None,
                 commit_signature=None, issuer_key_id=None, commit_id=None, reason=None):
        self.executed_amount = executed_amount
        self.destination = destination
        self.payment_identity = payment_identity
        self.commit_signature = commit_signature
        self.issuer_key_id = issuer_key_id
        self.commit_id = commit_id
        self.reason = reason

    def to_dict(self) -> dict:
        return {
            "executed_amount": self.executed_amount,
            "destination": self.destination,
            "payment_identity": self.payment_identity,
            "commit_signature": self.commit_signature,
            "issuer_key_id": self.issuer_key_id,
            "commit_id": self.commit_id,
            "reason": self.reason,
        }


class ExecutionEvidence:
    def __init__(self, spec=None, commit=None, receipt=None, event=None):
        self.spec = spec
        self.commit = commit
        self.receipt = receipt
        self.event = event

    def to_dict(self) -> dict:
        return {
            "spec": self.spec.to_dict() if self.spec is not None else None,
            "commit": self.commit.to_dict() if self.commit is not None else None,
            "receipt": self.receipt.to_dict() if self.receipt is not None else None,
            "event": self.event,
        }


def absent_commit(commit) -> bool:
    if commit is None:
        return True
    if isinstance(commit, dict):
        cid = commit.get("commit_id")
        return not isinstance(cid, str) or not cid
    return bool(getattr(commit, "absent", True))


def denial_receipt_valid(receipt, commit=None, spec=None) -> bool:
    if receipt is None:
        return False
    if receipt.executed_amount is not None or receipt.destination is not None \
            or receipt.payment_identity is not None:
        return False
    if not absent_commit(commit):
        if receipt.commit_signature is None or receipt.issuer_key_id is None:
            return False
    return True
