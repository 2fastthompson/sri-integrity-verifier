"""Piece 2: revocation, retired keys, N-of-M external approvals, full-history chain."""
import pytest

from helpers import World
from sri_integrity.approval import ApprovalChain, ApprovalChainError, ApprovalPolicy, approval_payload
from sri_integrity.keys import Issuer, RetiredKey, fingerprint_of
from sri_integrity.revocation import KeyRevocationList, RevocationStatus


# --- 3. revoked key / revoked item ------------------------------------------
def test_bump_sets_revoked():
    r = RevocationStatus()
    assert not r.revoked()
    r.bump()
    assert r.revoked() and r.status == "REVOKED" and r.revocation_version == "1"


def test_sensor_trigger_sets_revoked():
    r = RevocationStatus()
    r.sensor_trigger({"alert": "x"})
    assert r.revoked()


def test_revoked_resource_denied_by_gate():
    w = World()
    w.revocation.bump()
    c = w.commit("rv-1", revocation_version="1")
    assert w.run(c) == (False, "REVOKED")
    assert not w.ledger.contains("rv-1")


def test_stale_revocation_version_denied():
    w = World()
    w.revocation.version = "3"
    assert w.run(w.commit("rv-2", revocation_version="0")) == (False, "STALE_REVOCATION_VERSION")


def test_unknown_status_counts_as_revoked():
    assert RevocationStatus(status="SOMETHING").revoked()
    assert not RevocationStatus(status="ACTIVE").revoked()


def test_retired_key_has_no_private_material_and_cannot_sign():
    iss = Issuer.generate("k")
    old_fp = iss.fingerprint
    krl = KeyRevocationList()
    retired = iss.rotate_key(krl)
    assert isinstance(retired, RetiredKey)
    assert not hasattr(retired, "sign")
    assert not hasattr(retired, "_priv")
    assert set(RetiredKey.__slots__) == {"key_id", "fingerprint", "generation"}
    assert retired.fingerprint == old_fp
    assert krl.is_revoked(old_fp)
    assert not krl.is_revoked(iss.fingerprint)


def test_revoked_issuer_key_denied():
    w = World()
    w.krl.revoke(fingerprint_of(w.issuer.pub))
    assert w.run(w.commit("rk-1")) == (False, "ISSUER_KEY_REVOKED")


def test_signature_from_retired_key_denied_after_rotation():
    w = World()
    c = w.commit("rk-2")
    sig = w.issuer.sign_commit(c)
    old_pub = w.issuer.pub
    w.issuer.rotate_key(w.krl)
    # old key signed it, and the old key is revoked
    assert w.run(c, sig, issuer_pub=old_pub) == (False, "ISSUER_KEY_REVOKED")
    # new key did not sign it
    assert w.run(c, sig, issuer_pub=w.issuer.pub) == (False, "BAD_COMMIT_SIGNATURE")


# --- 4. insufficient approvals ----------------------------------------------
def _high(w, cid="hr-1"):
    return w.commit(cid, action="high_risk", amount=500)


def test_two_of_three_external_approvals_pass():
    w = World()
    c = _high(w)
    ap = w.approvals(c, ["approver-a", "approver-b"])
    assert w.run(c, approvals=ap, policy=w.policy) == (True, "ALLOW")


def test_one_of_three_fails():
    w = World()
    c = _high(w, "hr-2")
    assert w.run(c, approvals=w.approvals(c, ["approver-a"]), policy=w.policy) == (False, "INSUFFICIENT_APPROVALS")
    assert not w.ledger.contains("hr-2")


def test_high_risk_without_policy_or_approvals_fails():
    w = World()
    assert w.run(_high(w, "hr-3")) == (False, "INSUFFICIENT_APPROVALS")


def test_same_approver_cannot_be_counted_twice():
    w = World()
    c = _high(w, "hr-4")
    ap = w.approvals(c, ["approver-a"])
    # dict keys are unique; a list form with duplicates is rejected outright
    assert w.policy.verify(c, [("approver-a", ap["approver-a"]), ("approver-a", ap["approver-a"])]) == \
        (False, "INSUFFICIENT_APPROVALS")
    assert w.run(c, approvals=ap, policy=w.policy) == (False, "INSUFFICIENT_APPROVALS")


def test_approval_for_different_commit_fails():
    w = World()
    c1 = _high(w, "hr-5")
    c2 = _high(w, "hr-6")
    stolen = w.approvals(c1, ["approver-a", "approver-b"])
    assert w.run(c2, approvals=stolen, policy=w.policy) == (False, "BAD_APPROVAL_SIGNATURE")


def test_unknown_approver_fails():
    w = World()
    c = _high(w, "hr-7")
    ap = w.approvals(c, ["approver-a", "approver-b"])
    ap["stranger"] = ap["approver-a"]
    assert w.run(c, approvals=ap, policy=w.policy) == (False, "UNKNOWN_APPROVER")


def test_approval_by_revoked_approver_fails():
    w = World()
    c = _high(w, "hr-8")
    ap = w.approvals(c, ["approver-a", "approver-b"])
    w.krl.revoke(fingerprint_of(w.approvers["approver-b"].pub))
    assert w.run(c, approvals=ap, policy=w.policy) == (False, "APPROVER_KEY_REVOKED")


def test_policy_holds_no_private_keys_and_cannot_sign():
    w = World()
    assert not hasattr(w.policy, "sign")
    for v in vars(w.policy).values():
        assert not hasattr(v, "sign") or isinstance(v, KeyRevocationList)


def test_policy_rejects_bad_threshold():
    w = World()
    with pytest.raises(ValueError):
        ApprovalPolicy("p", {k: v.pub for k, v in w.approvers.items()}, 0)
    with pytest.raises(ValueError):
        ApprovalPolicy("p", {k: v.pub for k, v in w.approvers.items()}, 4)


def test_all_n_approvals_retained_in_event_and_removal_fails():
    from sri_integrity.actions import authorize_action
    w = World()
    c = _high(w, "hr-9")
    ap = w.approvals(c, ["approver-a", "approver-b", "approver-c"])
    ok, why, ev = authorize_action(w.executor, c, issuer=w.issuer, commit_signature=w.issuer.sign_commit(c),
                                   spec=w.spec, revocation=w.revocation, key_revocation_list=w.krl,
                                   approvals=ap, policy=w.policy, clock=w.clock)
    assert ok
    assert ev["approvals"] == ap and len(ev["approvals"]) == 3
    reduced = dict(ap)
    reduced.pop("approver-a")
    reduced.pop("approver-b")
    assert w.policy.verify(c, reduced) == (False, "INSUFFICIENT_APPROVALS")


def test_no_hash_shortcut_counts_as_approval():
    from sri_integrity import keys
    from sri_integrity.approval import approval_set_fingerprint
    assert not hasattr(keys, "aggregate_dual_signature")
    assert not hasattr(keys, "verify_dual_signature")
    w = World()
    c = _high(w, "hr-10")
    fp = approval_set_fingerprint(w.approvals(c, ["approver-a", "approver-b"]))
    assert w.policy.verify(c, {"approver-a": fp})[0] is False


# --- full-history approval chain --------------------------------------------
def _rec(v, status):
    return {"version": v, "status": status, "commit_id": "c-" + v}


def test_chain_challenge_hidden_by_later_clean_record_still_revoked():
    ch = ApprovalChain("res-1")
    ch.append(_rec("1", "CLEARED"))
    ch.bump(_rec("2", "CLEARED"))  # marks v1 CHALLENGED, appends clean v2
    assert ch.current()["status"] == "CLEARED"
    assert ch.revoked()


def test_chain_signed_resolution_clears_challenge():
    authority = Issuer.generate("resolver")
    ch = ApprovalChain("res-2", authority.pub)
    ch.append(_rec("1", "CLEARED"))
    ch.bump(_rec("2", "CLEARED"))
    res = {"version": "3", "status": "RESOLUTION", "resolves": ["1"]}
    res["signature"] = authority.sign(ApprovalChain.resolution_payload("res-2", res))
    ch.append(res)
    assert not ch.revoked()


def test_chain_unsigned_or_forged_resolution_rejected():
    authority = Issuer.generate("resolver")
    other = Issuer.generate("other")
    ch = ApprovalChain("res-3", authority.pub)
    ch.append(_rec("1", "REVOKED"))
    res = {"version": "2", "status": "RESOLUTION", "resolves": ["1"]}
    with pytest.raises(ApprovalChainError):
        ch.append(dict(res))
    bad = dict(res, signature=other.sign(ApprovalChain.resolution_payload("res-3", res)))
    with pytest.raises(ApprovalChainError):
        ch.append(bad)
    assert ch.revoked()


def test_chain_duplicate_version_refused_and_records_immutable():
    ch = ApprovalChain("res-4")
    ch.append(_rec("1", "CLEARED"))
    with pytest.raises(ApprovalChainError):
        ch.append(_rec("1", "CLEARED"))
    with pytest.raises(ApprovalChainError):
        ch.bump(_rec("1", "REVOKED"))
    snapshot = ch.records()
    snapshot[0]["status"] = "REVOKED"
    assert ch.records()[0]["status"] == "CLEARED"
    assert len(ch) == 1


def test_chain_revoked_denies_gate():
    w = World()
    ch = ApprovalChain("r-1")
    ch.append(_rec("1", "CLEARED"))
    ch.bump(_rec("2", "CLEARED"))
    assert w.run(w.commit("chr-1"), revocation=ch) == (False, "REVOKED")
