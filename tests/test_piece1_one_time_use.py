"""Piece 1: one-time use, forged signatures, corrupt ledger, deny by default, coordinator."""
import json
import threading

import pytest

from helpers import World
from sri_integrity.coordinator import AcceptanceCoordinator, CoordinatorStore
from sri_integrity.executor import Executor
from sri_integrity.factory import build_runtime
from sri_integrity.gate import build_predicate
from sri_integrity.keys import Issuer
from sri_integrity.ledger import ExecutionLedger, LedgerStorageError
from sri_integrity.models import Spec


# --- valid path -------------------------------------------------------------
def test_valid_commit_executes_through_build_runtime():
    w = World()
    rt = build_runtime(coordinator=AcceptanceCoordinator())  # no registry/store supplied
    w.runtime = rt
    assert w.run(w.commit("ok-1")) == (True, "ALLOW")
    assert w.ledger.contains("ok-1")


def test_recorded_gate_version_and_binding_hashes_filled():
    from sri_integrity.actions import authorize_action
    from sri_integrity.events import verify_event
    w = World()
    c = w.commit("evt-1")
    ok, why, ev = authorize_action(w.executor, c, issuer=w.issuer, commit_signature=w.issuer.sign_commit(c),
                                   spec=w.spec, revocation=w.revocation, key_revocation_list=w.krl, clock=w.clock)
    assert (ok, why) == (True, "ALLOW")
    assert ev["gate_version"] == "vGate-integrity-1"
    for f in ("commit_envelope_hash", "authority_hash", "request_hash", "pre_state_hash", "post_state_hash", "nonce"):
        assert ev[f], f
    assert ev["revocation_status"] == "LIVE"
    assert verify_event(w.issuer.pub, ev)


def test_unsupported_gate_version_denied_and_recorded():
    from sri_integrity.actions import authorize_action
    w = World()
    c = w.commit("gv-1")
    ok, why, ev = authorize_action(w.executor, c, issuer=w.issuer, commit_signature=w.issuer.sign_commit(c),
                                   spec=w.spec, revocation=w.revocation, key_revocation_list=w.krl,
                                   gate_version="v9.9", clock=w.clock)
    assert (ok, why) == (False, "UNSUPPORTED_GATE_VERSION")
    assert ev["gate_version"] == "v9.9"
    assert not w.ledger.contains("gv-1")


# --- 1. replay --------------------------------------------------------------
def test_replay_denied():
    w = World()
    c = w.commit("replay-1")
    assert w.run(c) == (True, "ALLOW")
    assert w.run(c) == (False, "COMMIT_ALREADY_EXECUTED")


def test_replay_concurrent_threads_exactly_one_wins():
    w = World()
    c = w.commit("race-1")
    results = []
    barrier = threading.Barrier(8)

    def attempt():
        barrier.wait()
        results.append(w.run(c))

    ts = [threading.Thread(target=attempt) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(1 for ok, _ in results if ok) == 1
    assert all(r == "COMMIT_ALREADY_EXECUTED" for ok, r in results if not ok)


def test_replay_across_processes_file_ledger(tmp_path):
    import multiprocessing as mp
    path = tmp_path / "ledger.json"
    ExecutionLedger(path)  # create nothing yet; file appears on first win
    ctx = mp.get_context("fork")
    q = ctx.Queue()

    def worker(q):
        led = ExecutionLedger(path)
        q.put(led.try_consume("proc-1", lambda: (True, "ALLOW")))

    ps = [ctx.Process(target=worker, args=(q,)) for _ in range(4)]
    for p in ps:
        p.start()
    out = [q.get(timeout=30) for _ in ps]
    for p in ps:
        p.join(30)
    assert sum(1 for ok, _ in out if ok) == 1
    assert ExecutionLedger(path).snapshot() == ["proc-1"]


def test_replay_persists_across_restart(tmp_path):
    path = tmp_path / "ledger.json"
    led = ExecutionLedger(path)
    assert led.try_consume("persist-1", lambda: (True, "ALLOW")) == (True, "ALLOW")
    assert ExecutionLedger(path).try_consume("persist-1", lambda: (True, "ALLOW")) == (False, "COMMIT_ALREADY_EXECUTED")


# --- 2. forged signature ----------------------------------------------------
def test_forged_signature_one_byte_changed():
    w = World()
    c = w.commit("forge-1")
    sig = w.issuer.sign_commit(c)
    bad = ("0" if sig[0] != "0" else "1") + sig[1:]
    assert w.run(c, bad) == (False, "BAD_COMMIT_SIGNATURE")
    assert not w.ledger.contains("forge-1")


def test_signature_from_unregistered_key():
    w = World()
    c = w.commit("forge-2")
    other = Issuer.generate("other")
    assert w.run(c, other.sign_commit(c)) == (False, "BAD_COMMIT_SIGNATURE")
    assert not w.ledger.contains("forge-2")


def test_amount_changed_after_signing():
    w = World()
    c = w.commit("forge-3", amount=100)
    sig = w.issuer.sign_commit(c)
    c.amount = 900
    assert w.run(c, sig) == (False, "BAD_COMMIT_SIGNATURE")


@pytest.mark.parametrize("sig", ["", "zz", "ab" * 10, None, 123])
def test_malformed_signature(sig):
    w = World()
    c = w.commit("forge-4")
    assert w.executor.execute(c.commit_id, w.predicate(c, sig=sig) if sig is not None else
                              build_predicate(commit=c, commit_signature=None, issuer_pub=w.issuer.pub,
                                              spec=w.spec, revocation=w.revocation,
                                              key_revocation_list=w.krl))[0] is False


# --- authority / amount -----------------------------------------------------
def test_wrong_authority_denied():
    w = World()
    c = w.commit("auth-1", authority_hash="00" * 32)
    assert w.run(c) == (False, "AUTHORITY_MISMATCH")


def test_wrong_destination_denied():
    w = World()
    c = w.commit("auth-2", destination="somewhere-else")
    assert w.run(c) == (False, "AUTHORITY_MISMATCH")


def test_missing_spec_denied():
    w = World()
    assert w.run(w.commit("auth-3"), spec=None) == (False, "AUTHORITY_MISMATCH")
    assert w.run(w.commit("auth-4"), spec=Spec()) == (False, "AUTHORITY_MISMATCH")


def test_expired_spec_denied():
    w = World()
    w.clock.set(2_000_001.0)
    assert w.run(w.commit("exp-1")) == (False, "SPEC_EXPIRED")


def test_amount_over_ceiling_denied():
    w = World()
    assert w.run(w.commit("amt-1", amount=1001)) == (False, "AMOUNT_EXCEEDS_CEILING")
    assert w.run(w.commit("amt-2", amount=-5)) == (False, "AMOUNT_EXCEEDS_CEILING")


# --- 6. corrupt ledger ------------------------------------------------------
@pytest.mark.parametrize("content", ["", "   ", "{not json", "[]", "{}", '{"consumed_commit_ids": "x"}',
                                     '{"consumed_commit_ids": [1]}', '{"consumed_commit_ids": ["a", "a"]}'])
def test_corrupt_ledger_fails_closed(tmp_path, content):
    path = tmp_path / "ledger.json"
    path.write_text(content)
    with pytest.raises(LedgerStorageError):
        ExecutionLedger(path)
    path2 = tmp_path / "ledger2.json"
    led = ExecutionLedger(path2)
    assert led.try_consume("x-1", lambda: (True, "ALLOW"))[0]
    path2.write_text(content)
    with pytest.raises(LedgerStorageError):
        led.try_consume("x-2", lambda: (True, "ALLOW"))
    assert path2.read_text() == content  # not reset


# --- 9. deny by default -----------------------------------------------------
def test_deny_by_default_no_inputs():
    ok, reason = build_predicate()()
    assert ok is False and reason in ("DENY_BY_DEFAULT", "ABSENT_COMMIT")


def test_deny_by_default_no_predicate_in_ledger():
    led = ExecutionLedger()
    assert led.try_consume("np-1") == (False, "DENY_BY_DEFAULT")
    assert led.try_consume("np-1", None) == (False, "DENY_BY_DEFAULT")
    assert led.snapshot() == []


def test_deny_by_default_missing_revocation_or_krl():
    w = World()
    assert w.run(w.commit("dd-1"), revocation=None) == (False, "DENY_BY_DEFAULT")
    assert w.run(w.commit("dd-2"), key_revocation_list=None) == (False, "DENY_BY_DEFAULT")


def test_deny_by_default_absent_commit():
    w = World()
    assert w.executor.execute("", w.predicate(None)) == (False, "ABSENT_COMMIT")
    assert w.run(w.commit("")) == (False, "ABSENT_COMMIT")


def test_predicate_exception_is_deny():
    led = ExecutionLedger()

    def boom():
        raise RuntimeError("x")

    assert led.try_consume("boom-1", boom) == (False, "PREDICATE_ERROR")
    assert led.try_consume("boom-2", lambda: True) == (False, "PREDICATE_ERROR")
    assert led.snapshot() == []


def test_truthy_non_true_is_deny():
    led = ExecutionLedger()
    assert led.try_consume("t-1", lambda: (1, "ALLOW"))[0] is False


# --- 10. coordinator missing / mismatched -----------------------------------
def test_missing_coordinator():
    w = World()
    c = w.commit("co-1")
    ex = Executor(coordinator=None, ledger=w.ledger,
                  registry=CoordinatorStore(w.coordinator), store=CoordinatorStore(w.coordinator))
    assert ex.execute(c.commit_id, w.predicate(c)) == (False, "MISSING_COORDINATOR")
    assert not w.ledger.contains("co-1")
    with pytest.raises(ValueError):
        build_runtime(coordinator=None)


def test_mismatched_coordinator():
    w = World()
    other = AcceptanceCoordinator()
    c = w.commit("co-2")
    ex = Executor(coordinator=w.coordinator, ledger=w.ledger,
                  registry=CoordinatorStore(other), store=CoordinatorStore(w.coordinator))
    assert ex.execute(c.commit_id, w.predicate(c)) == (False, "MISMATCHED_COORDINATOR")
    ex2 = Executor(coordinator=w.coordinator, ledger=w.ledger,
                   registry=CoordinatorStore(w.coordinator), store=None)
    assert ex2.execute(c.commit_id, w.predicate(c)) == (False, "MISMATCHED_COORDINATOR")
    assert not w.ledger.contains("co-2")
    # still usable once correctly coordinated
    assert w.run(c) == (True, "ALLOW")


def test_missing_ledger():
    w = World()
    ex = Executor(coordinator=w.coordinator, ledger=None,
                  registry=CoordinatorStore(w.coordinator), store=CoordinatorStore(w.coordinator))
    assert ex.execute("ml-1", lambda: (True, "ALLOW")) == (False, "MISSING_LEDGER")
