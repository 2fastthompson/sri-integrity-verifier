"""Deny-by-default acceptance predicate.

The returned predicate is what ExecutionLedger.try_consume invokes under the
coordinator lock. It closes over the commit and its context and checks, in order:

  1. gate version supported                      else UNSUPPORTED_GATE_VERSION
  2. commit present                              else ABSENT_COMMIT
  3. commit signature verifies (Ed25519)         else BAD_COMMIT_SIGNATURE
  4. issuer key not revoked                      else ISSUER_KEY_REVOKED
  5. authority matches the spec                  else AUTHORITY_MISMATCH / SPEC_EXPIRED
  6. amount within the ceiling                   else AMOUNT_EXCEEDS_CEILING
  7. resource not revoked, version current       else REVOKED / STALE_REVOCATION_VERSION
  8. high-risk actions: N-of-M approvals         else INSUFFICIENT_APPROVALS (or approval reason)
  9. only then                                   (True, "ALLOW")

Any exception inside the predicate becomes a deny.
"""
from __future__ import annotations

import math
import time
from typing import Callable

from .approval import ApprovalPolicy
from .keys import fingerprint_of, signed_payload, verify_signature
from .models import Spec, absent_commit
from .revocation import KeyRevocationList

GATE_VERSION = "vGate-integrity-1"
_SUPPORTED_GATES = frozenset({GATE_VERSION})

DEFAULT_HIGH_RISK_ACTION_TYPES = frozenset({"high_risk"})


def supported(gate_version: str) -> bool:
    return gate_version in _SUPPORTED_GATES


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _decide(gate_version, commit, commit_signature, issuer_pub, spec, revocation,
            approvals, policy, key_revocation_list, high_risk_action_types, now) -> tuple[bool, str]:
    if not supported(gate_version):
        return False, "UNSUPPORTED_GATE_VERSION"
    if absent_commit(commit):
        return False, "ABSENT_COMMIT"
    commit_gv = commit.get("gate_version") if isinstance(commit, dict) else getattr(commit, "gate_version", None)
    if commit_gv != gate_version:
        return False, "GATE_VERSION_MISMATCH"
    if issuer_pub is None or not verify_signature(issuer_pub, signed_payload(commit), commit_signature):
        return False, "BAD_COMMIT_SIGNATURE"
    if not isinstance(key_revocation_list, KeyRevocationList):
        return False, "DENY_BY_DEFAULT"
    if key_revocation_list.is_revoked(fingerprint_of(issuer_pub)):
        return False, "ISSUER_KEY_REVOKED"

    if not isinstance(spec, Spec) or spec.absent or spec.authority_id is None:
        return False, "AUTHORITY_MISMATCH"
    authority_hash = commit.get("authority_hash") if isinstance(commit, dict) else commit.authority_hash
    if authority_hash != spec.authority_hash():
        return False, "AUTHORITY_MISMATCH"
    get = (lambda k: commit.get(k)) if isinstance(commit, dict) else (lambda k: getattr(commit, k, None))
    if spec.authorized_destination is not None and get("destination") != spec.authorized_destination:
        return False, "AUTHORITY_MISMATCH"
    if spec.authorized_payment_identity is not None and \
            get("payment_identity") != spec.authorized_payment_identity:
        return False, "AUTHORITY_MISMATCH"
    if spec.spec_expires_at is not None:
        if not _num(spec.spec_expires_at):
            return False, "SPEC_EXPIRED"
        t = now if now is not None else time.time()
        if not _num(t) or t > spec.spec_expires_at:
            return False, "SPEC_EXPIRED"

    amount = get("amount")
    ceiling = spec.authorized_amount_or_ceiling
    if not _num(amount) or not _num(ceiling) or amount < 0:
        return False, "AMOUNT_EXCEEDS_CEILING"
    if amount > ceiling:
        return False, "AMOUNT_EXCEEDS_CEILING"

    if revocation is None or not callable(getattr(revocation, "revoked", None)):
        return False, "DENY_BY_DEFAULT"
    if revocation.revoked():
        return False, "REVOKED"
    rv = getattr(revocation, "revocation_version", None)
    if rv is None or str(get("revocation_version")) != str(rv):
        return False, "STALE_REVOCATION_VERSION"

    action_type = get("action_type")
    if action_type in high_risk_action_types or policy is not None or approvals is not None:
        if not isinstance(policy, ApprovalPolicy):
            return False, "INSUFFICIENT_APPROVALS"
        ok, reason = policy.verify(commit, approvals)
        if not ok:
            return False, reason
    return True, "ALLOW"


def build_predicate(
    gate_version: str = GATE_VERSION,
    *,
    commit=None,
    commit_signature=None,
    issuer_pub=None,
    spec=None,
    revocation=None,
    approvals=None,
    policy=None,
    key_revocation_list=None,
    high_risk_action_types=DEFAULT_HIGH_RISK_ACTION_TYPES,
    now=None,
) -> Callable[[], tuple[bool, str]]:
    high_risk = frozenset(high_risk_action_types or ())

    def predicate() -> tuple[bool, str]:
        try:
            ok, reason = _decide(gate_version, commit, commit_signature, issuer_pub, spec,
                                 revocation, approvals, policy, key_revocation_list, high_risk, now)
        except Exception:
            return False, "PREDICATE_ERROR"
        if ok is True:
            return True, "ALLOW"
        return False, reason

    return predicate
