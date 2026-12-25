"""Authorize and record an action.

Runs the commit through the coordinated executor with the deny-by-default
predicate built for the caller's gate version, then returns a signed decision
event. Both EXECUTED and DENIED decisions are signed and can be appended to the
audit log. A denied commit is never consumed.
"""
from __future__ import annotations

import time

from .events import sign_event
from .gate import build_predicate
from .hashutil import sha256_hex, canonical_bytes
from .keys import fingerprint_of, signed_payload
from .models import absent_commit


def _get(obj, name, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def authorize_action(
    executor,
    commit,
    *,
    issuer,
    commit_signature,
    issuer_pub=None,
    spec=None,
    revocation=None,
    approvals=None,
    policy=None,
    key_revocation_list=None,
    gate_version: str | None = None,
    clock=None,
    audit_log=None,
    high_risk_action_types=None,
):
    """Returns (executed: bool, reason: str, signed_event: dict | None)."""
    if gate_version is None:
        gate_version = _get(commit, "gate_version", "vGate-integrity-1")
    if issuer_pub is None:
        issuer_pub = getattr(issuer, "pub", None)
    kwargs = {}
    if high_risk_action_types is not None:
        kwargs["high_risk_action_types"] = high_risk_action_types
    now = clock.now() if clock is not None else time.time()
    predicate = build_predicate(
        gate_version,
        commit=commit,
        commit_signature=commit_signature,
        issuer_pub=issuer_pub,
        spec=spec,
        revocation=revocation,
        approvals=approvals,
        policy=policy,
        key_revocation_list=key_revocation_list,
        now=now,
        **kwargs,
    )
    commit_id = _get(commit, "commit_id", "")
    if executor is None:
        executed, reason = False, "MISSING_COORDINATOR"
    else:
        executed, reason = executor.execute(commit_id if isinstance(commit_id, str) else "", predicate)

    if absent_commit(commit) and not executed:
        # Nothing to bind a record to.
        return False, reason, None

    ledger = getattr(executor, "ledger", None)

    def _state_hash():
        if ledger is None:
            return ""
        try:
            return sha256_hex(canonical_bytes({"consumed_commit_ids": ledger.snapshot()}))
        except Exception:
            return ""

    pre_state = _get(commit, "pre_state_hash") or _state_hash()
    rev_status = _get(revocation, "status", None)
    if rev_status is None and revocation is not None and callable(getattr(revocation, "revoked", None)):
        rev_status = "REVOKED" if revocation.revoked() else "LIVE"
    event = {
        "commit_id": commit_id,
        "commit_envelope_hash": sha256_hex(signed_payload(commit)),
        "decision": "EXECUTED" if executed else "DENIED",
        "reason": reason,
        "executed": bool(executed),
        "principal_id": _get(commit, "principal_id", ""),
        "actor_id": _get(commit, "actor_id", ""),
        "action_type": _get(commit, "action_type", ""),
        "resource_id": _get(commit, "resource_id", ""),
        "amount": _get(commit, "amount", 0),
        "destination": _get(commit, "destination", ""),
        "payment_identity": _get(commit, "payment_identity", ""),
        "nonce": _get(commit, "nonce", ""),
        "execution_ts": now,
        "revocation_status": rev_status if rev_status is not None else "",
        "revocation_version": str(_get(revocation, "revocation_version", _get(commit, "revocation_version", ""))),
        "pre_state_hash": pre_state,
        "post_state_hash": "",
        "authority_hash": _get(commit, "authority_hash", ""),
        "request_hash": _get(commit, "request_hash", ""),
        "gate_version": gate_version,
        "issuer_key_fingerprint": fingerprint_of(issuer_pub) if issuer_pub is not None else "",
        "commit_signature": commit_signature if isinstance(commit_signature, str) else "",
        "approvals": dict(approvals) if isinstance(approvals, dict) else {},
        "policy_id": _get(policy, "policy_id", "") or "",
    }
    post_state = _state_hash()
    event["post_state_hash"] = post_state
    signed = sign_event(issuer, event)
    if audit_log is not None:
        ok, why, _ = audit_log.append(signed)
        if not ok:
            return executed, f"{reason};AUDIT_APPEND_FAILED:{why}", signed
    return executed, reason, signed
