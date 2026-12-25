"""Shared test helpers. All keys here are generated fresh per test run and are TEST-ONLY."""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sri_integrity.approval import ApprovalPolicy, approval_payload  # noqa: E402
from sri_integrity.clock import Clock  # noqa: E402
from sri_integrity.coordinator import AcceptanceCoordinator  # noqa: E402
from sri_integrity.factory import build_runtime  # noqa: E402
from sri_integrity.gate import build_predicate  # noqa: E402
from sri_integrity.hashutil import sha256_hex  # noqa: E402
from sri_integrity.keys import Issuer  # noqa: E402
from sri_integrity.models import Commit, Spec  # noqa: E402
from sri_integrity.revocation import KeyRevocationList, RevocationStatus  # noqa: E402


class World:
    def __init__(self, ledger_path=None):
        self.issuer = Issuer.generate("test-issuer")
        self.approvers = {f"approver-{c}": Issuer.generate(f"approver-{c}") for c in "abc"}
        self.krl = KeyRevocationList()
        self.policy = ApprovalPolicy("test-policy-2of3", {k: v.pub for k, v in self.approvers.items()}, 2, self.krl)
        self.spec = Spec(authority_id="test-authority", authorized_amount_or_ceiling=1000,
                         authorized_destination="dest-1", authorized_payment_identity="payer-1",
                         spec_expires_at=2_000_000.0)
        self.clock = Clock(1_500_000.0)
        self.coordinator = AcceptanceCoordinator()
        self.runtime = build_runtime(coordinator=self.coordinator, ledger_path_unused=None) \
            if False else build_runtime(coordinator=self.coordinator)
        if ledger_path is not None:
            from sri_integrity.ledger import ExecutionLedger
            self.runtime = build_runtime(coordinator=self.coordinator, ledger=ExecutionLedger(ledger_path))
        self.revocation = RevocationStatus()

    @property
    def executor(self):
        return self.runtime["executor"]

    @property
    def ledger(self):
        return self.runtime["ledger"]

    def commit(self, cid="c-1", action="standard", amount=100, **kw):
        base = dict(gate_version="vGate-integrity-1", decision="ALLOW", reason="authorized",
                    authority_hash=self.spec.authority_hash(), request_hash=sha256_hex(cid.encode()),
                    pre_state_hash="", principal_id="p", actor_id="agent", action_type=action,
                    resource_id="r-1", amount=amount, destination="dest-1", payment_identity="payer-1",
                    nonce="n-" + cid, committed_at="1500000", revocation_version="0")
        base.update(kw)
        return Commit(cid, **base)

    def approvals(self, commit, who):
        payload = approval_payload(commit, self.policy.policy_id)
        return {w: self.approvers[w].sign(payload) for w in who}

    def predicate(self, commit, sig=None, **kw):
        args = dict(commit=commit, commit_signature=sig if sig is not None else self.issuer.sign_commit(commit),
                    issuer_pub=self.issuer.pub, spec=self.spec, revocation=self.revocation,
                    key_revocation_list=self.krl, now=self.clock.now())
        args.update(kw)
        gv = args.pop("gate_version", "vGate-integrity-1")
        return build_predicate(gv, **args)

    def run(self, commit, sig=None, **kw):
        return self.executor.execute(commit.commit_id, self.predicate(commit, sig, **kw))
