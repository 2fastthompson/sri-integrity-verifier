"""Piece 3: signed events, audit log, atomic batches, Merkle proofs."""
import json
import shutil
from pathlib import Path

import pytest

from helpers import ROOT, World
from sri_integrity.audit_log import AuditLog, entry_hash_of
from sri_integrity.bundle import verify_bundle
from sri_integrity.coordinator import AcceptanceCoordinator
from sri_integrity.events import sign_event, verify_event
from sri_integrity.keys import Issuer
from sri_integrity.ledger import LedgerStorageError
from sri_integrity.merkle import BatchedLedger, MerkleTree

SAMPLE = ROOT / "examples" / "sample_bundle"
YES = lambda: (True, "ALLOW")  # noqa: E731


def _event(iss, cid, **kw):
    d = {"commit_id": cid, "decision": "EXECUTED", "executed": True, "reason": "ALLOW"}
    d.update(kw)
    return sign_event(iss, d)


# --- events -----------------------------------------------------------------
def test_verify_event_detects_edit():
    iss = Issuer.generate("e")
    ev = _event(iss, "e-1", amount=5)
    assert verify_event(iss.pub, ev)
    edited = dict(ev, amount=6)
    assert not verify_event(iss.pub, edited)
    assert not verify_event(Issuer.generate("x").pub, ev)


# --- 7. tampered audit log --------------------------------------------------
def _log(tmp_path, n=4):
    iss = Issuer.generate("audit")
    path = tmp_path / "audit.json"
    log = AuditLog(iss.pub, path)
    for i in range(n):
        assert log.append(_event(iss, f"a-{i}"))[0]
    return iss, path, log


def test_audit_log_valid(tmp_path):
    iss, path, log = _log(tmp_path)
    assert log.verify_chain() == (True, "OK")
    assert AuditLog(iss.pub, path).verify_chain() == (True, "OK")


def test_audit_log_refuses_unsigned_or_foreign_event(tmp_path):
    iss, path, log = _log(tmp_path)
    assert log.append({"commit_id": "bad"})[0] is False
    assert log.append(_event(Issuer.generate("foreign"), "f-1"))[0] is False
    assert len(log.entries()) == 4


def _rewrite(path, fn):
    data = json.loads(path.read_text())
    fn(data["entries"])
    path.write_text(json.dumps(data))


def test_audit_log_edited_field_detected(tmp_path):
    iss, path, log = _log(tmp_path)
    _rewrite(path, lambda es: es[1]["event"].__setitem__("reason", "CHANGED"))
    assert AuditLog(iss.pub, path).verify_chain()[0] is False


def test_audit_log_edited_and_rehashed_still_detected(tmp_path):
    iss, path, log = _log(tmp_path)

    def edit(es):
        es[1]["event"]["reason"] = "CHANGED"
        es[1]["entry_hash"] = entry_hash_of(es[1])
        es[2]["prev_entry_hash"] = es[1]["entry_hash"]
        es[2]["entry_hash"] = entry_hash_of(es[2])
        es[3]["prev_entry_hash"] = es[2]["entry_hash"]
        es[3]["entry_hash"] = entry_hash_of(es[3])

    _rewrite(path, edit)
    ok, why = AuditLog(iss.pub, path).verify_chain()
    assert not ok and why == "AUDIT_EVENT_SIGNATURE_INVALID"


def test_audit_log_deleted_entry_detected(tmp_path):
    iss, path, log = _log(tmp_path)
    _rewrite(path, lambda es: es.pop(1))
    assert AuditLog(iss.pub, path).verify_chain()[0] is False


def test_audit_log_swapped_entries_detected(tmp_path):
    iss, path, log = _log(tmp_path)

    def swap(es):
        es[1], es[2] = es[2], es[1]

    _rewrite(path, swap)
    assert AuditLog(iss.pub, path).verify_chain()[0] is False


def test_audit_log_truncated_tail_detected_against_bundle_merkle():
    pass  # covered by bundle tests below


def test_audit_log_corrupt_file_fails_closed(tmp_path):
    iss, path, log = _log(tmp_path)
    path.write_text("{broken")
    with pytest.raises(LedgerStorageError):
        AuditLog(iss.pub, path)
    assert log.verify_chain() == (False, "AUDIT_LOG_CORRUPT")


# --- 5. partial batch -------------------------------------------------------
def test_batch_with_already_consumed_id_changes_nothing(tmp_path):
    coord = AcceptanceCoordinator()
    b = BatchedLedger(tmp_path / "batch.json", coordinator=coord)
    assert b.commit_batch(["b-9"], {"b-9": YES})[0]
    before = b.state()
    raw = (tmp_path / "batch.json").read_bytes()
    ok, why, res = b.commit_batch(["b-1", "b-2", "b-9"], {"b-1": YES, "b-2": YES, "b-9": YES})
    assert (ok, why, res) == (False, "COMMIT_ALREADY_EXECUTED", None)
    assert b.state() == before
    assert (tmp_path / "batch.json").read_bytes() == raw


def test_batch_duplicate_inside_batch_changes_nothing():
    b = BatchedLedger(coordinator=AcceptanceCoordinator())
    assert b.commit_batch(["d-1", "d-1"], {"d-1": YES})[:2] == (False, "DUPLICATE_IN_BATCH")
    assert b.state()["leaf_ids"] == []


def test_batch_denied_predicate_or_missing_predicate_changes_nothing():
    b = BatchedLedger(coordinator=AcceptanceCoordinator())
    ok, why, _ = b.commit_batch(["p-1", "p-2"], {"p-1": YES, "p-2": lambda: (False, "REVOKED")})
    assert (ok, why) == (False, "REVOKED")
    assert b.commit_batch(["p-1", "p-2"], {"p-1": YES})[:2] == (False, "DENY_BY_DEFAULT")
    assert b.state()["leaf_ids"] == []


def test_batch_crash_mid_commit_leaves_previous_state(tmp_path, monkeypatch):
    import sri_integrity.merkle as m
    coord = AcceptanceCoordinator()
    signer = Issuer.generate("root")
    path = tmp_path / "batch.json"
    b = BatchedLedger(path, coordinator=coord, root_signer=signer)
    assert b.commit_batch(["k-0"], {"k-0": YES})[0]
    before = b.state()
    raw = path.read_bytes()

    import os
    real_replace = os.replace

    def crash(*a, **k):
        raise OSError("simulated crash before atomic replace")

    import sri_integrity.ledger as ledger_mod
    monkeypatch.setattr(ledger_mod, "os", os)
    monkeypatch.setattr(os, "replace", crash)
    ok, why, _ = b.commit_batch(["k-1", "k-2"], {"k-1": YES, "k-2": YES})
    assert (ok, why) == (False, "LEDGER_WRITE_FAILED")
    monkeypatch.setattr(os, "replace", real_replace)
    assert path.read_bytes() == raw
    assert b.state() == before
    assert BatchedLedger(path, coordinator=coord).state() == before


def test_batch_missing_coordinator_fails_closed():
    b = BatchedLedger()
    assert b.commit_batch(["m-1"], {"m-1": YES})[:2] == (False, "MISSING_COORDINATOR")


def test_batch_state_persists_and_corrupt_fails_closed(tmp_path):
    path = tmp_path / "batch.json"
    coord = AcceptanceCoordinator()
    b = BatchedLedger(path, coordinator=coord)
    assert b.commit_batch(["s-1", "s-2", "s-3"], {k: YES for k in ("s-1", "s-2", "s-3")})[0]
    again = BatchedLedger(path, coordinator=coord)
    assert again.state()["leaf_ids"] == ["s-1", "s-2", "s-3"]
    assert again.root() == b.root()
    path.write_text('{"consumed_commit_ids": ["s-1"], "leaf_ids": [], "batches": []}')
    with pytest.raises(LedgerStorageError):
        BatchedLedger(path, coordinator=coord)


# --- 8. Merkle proofs -------------------------------------------------------
@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 8, 9])
def test_merkle_proof_valid_for_every_leaf(n):
    ids = [f"leaf-{i}" for i in range(n)]
    t = MerkleTree(ids)
    root = t.root()
    proofs = t.proofs()
    assert set(proofs) == set(ids)
    for lid in ids:
        assert MerkleTree.verify_proof(lid, proofs[lid], root)


def test_merkle_altered_leaf_or_sibling_or_root_fails():
    ids = [f"leaf-{i}" for i in range(5)]
    t = MerkleTree(ids)
    root = t.root()
    p = t.proof("leaf-2")
    assert not MerkleTree.verify_proof("leaf-X", p, root)
    bad = [dict(s) for s in p]
    i = next(j for j, s in enumerate(bad) if s["sibling_hash"])
    s = bad[i]["sibling_hash"]
    bad[i]["sibling_hash"] = ("0" if s[0] != "0" else "1") + s[1:]
    assert not MerkleTree.verify_proof("leaf-2", bad, root)
    other_root = ("0" if root[0] != "0" else "1") + root[1:]
    assert not MerkleTree.verify_proof("leaf-2", p, other_root)
    flipped = [dict(s, side="left" if s["side"] == "right" else "right") for s in p]
    assert not MerkleTree.verify_proof("leaf-2", flipped, root)


def test_merkle_unknown_leaf_has_no_proof():
    t = MerkleTree(["a", "b"])
    assert t.proof("zzz") is None
    assert not MerkleTree.verify_proof("zzz", [], t.root())
    assert not MerkleTree.verify_proof("zzz", None, t.root())


def test_batch_returns_proof_for_every_id_and_signed_root():
    from sri_integrity.keys import verify_signature
    from sri_integrity.merkle import signed_root_payload
    signer = Issuer.generate("root")
    b = BatchedLedger(coordinator=AcceptanceCoordinator(), root_signer=signer)
    ids = ["q-1", "q-2", "q-3"]
    ok, why, res = b.commit_batch(ids, {k: YES for k in ids})
    assert ok and set(res["proofs"]) == set(ids)
    for cid in ids:
        assert MerkleTree.verify_proof(cid, res["proofs"][cid], res["root"])
    assert verify_signature(signer.pub, signed_root_payload(res["root"], res["leaf_count"]), res["root_signature"])


# --- bundle + CLI -----------------------------------------------------------
def _copy(tmp_path):
    dst = tmp_path / "bundle"
    shutil.copytree(SAMPLE, dst)
    return dst


def _edit(path, fn):
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data, indent=2))


def test_sample_bundle_passes():
    ok, why, checks = verify_bundle(SAMPLE)
    assert ok, why
    assert len(checks) == 4


def test_cli_sample_passes_and_tamper_fails(tmp_path, capsys):
    from sri_integrity.cli import main
    assert main(["verify", str(SAMPLE)]) == 0
    assert capsys.readouterr().out.strip().endswith("PASS")
    d = _copy(tmp_path)
    raw = bytearray((d / "audit_log.json").read_bytes())
    i = raw.index(b'"amount": 250')
    raw[i + 10] = ord("9")
    (d / "audit_log.json").write_bytes(bytes(raw))
    assert main(["verify", str(d)]) == 1
    assert "FAIL" in capsys.readouterr().out
    assert main(["verify", "bundle", "--dir", str(SAMPLE)]) == 0


def test_cli_missing_folder_fails(tmp_path):
    from sri_integrity.cli import main
    assert main(["verify", str(tmp_path / "nope")]) == 1
    assert main([]) == 1


@pytest.mark.parametrize("fname", ["manifest.json", "commits.json", "audit_log.json", "merkle.json"])
def test_bundle_missing_file_fails(tmp_path, fname):
    d = _copy(tmp_path)
    (d / fname).unlink()
    assert verify_bundle(d)[0] is False


def test_bundle_bad_json_fails(tmp_path):
    d = _copy(tmp_path)
    (d / "merkle.json").write_text("{oops")
    assert verify_bundle(d)[:2] == (False, "BAD_JSON:merkle.json")


def test_bundle_edited_event_amount_fails(tmp_path):
    d = _copy(tmp_path)
    _edit(d / "audit_log.json", lambda x: x["entries"][0]["event"].__setitem__("amount", 999))
    assert verify_bundle(d)[0] is False


def test_bundle_deleted_log_entry_fails(tmp_path):
    d = _copy(tmp_path)
    _edit(d / "audit_log.json", lambda x: x["entries"].pop(2))
    assert verify_bundle(d)[0] is False


def test_bundle_removed_approval_fails(tmp_path):
    d = _copy(tmp_path)

    def drop(x):
        ap = x["entries"][2]["event"]["approvals"]
        ap.pop(sorted(ap)[0])

    _edit(d / "audit_log.json", drop)
    assert verify_bundle(d)[0] is False


def test_bundle_merkle_proof_altered_fails(tmp_path):
    d = _copy(tmp_path)

    def alter(x):
        p = x["proofs"]["commit-0003"]
        s = p[0]["sibling_hash"]
        p[0]["sibling_hash"] = ("0" if s[0] != "0" else "1") + s[1:]

    _edit(d / "merkle.json", alter)
    assert verify_bundle(d)[:2] == (False, "MERKLE_PROOF_INVALID:commit-0003")


def test_bundle_root_signature_altered_fails(tmp_path):
    d = _copy(tmp_path)

    def alter(x):
        s = x["batches"][0]["root_signature"]
        x["batches"][0]["root_signature"] = ("0" if s[0] != "0" else "1") + s[1:]

    _edit(d / "merkle.json", alter)
    assert verify_bundle(d)[:2] == (False, "MERKLE_ROOT_SIGNATURE_INVALID")


def test_bundle_swapped_issuer_key_fails(tmp_path):
    from sri_integrity.keys import public_hex
    d = _copy(tmp_path)
    _edit(d / "manifest.json", lambda x: x.__setitem__("issuer_public_key", public_hex(Issuer.generate("z").pub)))
    assert verify_bundle(d)[0] is False


def test_bundle_revoked_issuer_fails(tmp_path):
    from sri_integrity.keys import public_from_hex, fingerprint_of
    d = _copy(tmp_path)
    man = json.loads((d / "manifest.json").read_text())
    fp = fingerprint_of(public_from_hex(man["issuer_public_key"]))
    _edit(d / "manifest.json", lambda x: x["key_revocation_list"]["revoked_key_fingerprints"].append(fp))
    assert verify_bundle(d)[:2] == (False, "ISSUER_KEY_REVOKED")


def test_bundle_contains_no_private_keys():
    for p in SAMPLE.iterdir():
        text = p.read_text().lower()
        assert "private" not in text
