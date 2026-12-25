"""Signed decision events."""
from __future__ import annotations

from .hashutil import canonical_bytes, sha256_hex
from .keys import verify_signature

EVENT_FIELDS = (
    "commit_id",
    "commit_envelope_hash",
    "decision",
    "reason",
    "executed",
    "principal_id",
    "actor_id",
    "action_type",
    "resource_id",
    "amount",
    "destination",
    "payment_identity",
    "nonce",
    "execution_ts",
    "revocation_status",
    "revocation_version",
    "pre_state_hash",
    "post_state_hash",
    "authority_hash",
    "request_hash",
    "gate_version",
    "issuer_key_fingerprint",
    "commit_signature",
    "approvals",
    "policy_id",
)


def event_payload(d: dict) -> bytes:
    body = {k: d.get(k) for k in EVENT_FIELDS}
    return canonical_bytes(body)


def sign_event(issuer, d: dict) -> dict:
    out = dict(d)
    out["event_issuer_key_id"] = issuer.key_id
    out["event_signature"] = issuer.sign(event_payload(out))
    out["event_hash"] = sha256_hex(event_payload(out))
    return out


def verify_event(issuer_pub, event) -> bool:
    """Recompute the event payload, check event_hash, verify the Ed25519 signature."""
    if not isinstance(event, dict) or issuer_pub is None:
        return False
    payload = event_payload(event)
    if event.get("event_hash") != sha256_hex(payload):
        return False
    return verify_signature(issuer_pub, payload, event.get("event_signature"))
