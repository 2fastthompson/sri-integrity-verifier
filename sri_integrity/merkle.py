"""Persisted Merkle tree, inclusion proofs, and atomic batch commits.

Leaf hash:   sha256(canonical_json({"leaf_id": id}))
Pair node:   sha256(canonical_json({"left": L, "right": R}))
Odd node:    sha256(canonical_json({"node": L}))   (last node with no sibling)
"""
from __future__ import annotations

from pathlib import Path

from .hashutil import canonical_bytes, is_hex, sha256_hex
from .ledger import (
    ExecutionLedger,
    FileLock,
    LedgerStorageError,
    _validate_payload,
    atomic_write_json,
    read_json_strict,
    run_predicate,
)


def _h(data) -> str:
    return sha256_hex(canonical_bytes(data))


def leaf_hash(leaf_id: str) -> str:
    return _h({"leaf_id": leaf_id})


def root_of(leaves: list[str]) -> str:
    if not leaves:
        return sha256_hex(b"empty")
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else None
            nxt.append(_h({"node": left}) if right is None else _h({"left": left, "right": right}))
        level = nxt
    return level[0]


class MerkleTree:
    def __init__(self, leaf_ids=None) -> None:
        self.leaf_ids: list[str] = list(leaf_ids or [])
        self.leaves: list[str] = [leaf_hash(x) for x in self.leaf_ids]

    def insert(self, leaf_id: str) -> str:
        self.leaf_ids.append(leaf_id)
        self.leaves.append(leaf_hash(leaf_id))
        return self.root()

    def root(self) -> str:
        return root_of(self.leaves)

    def proof(self, leaf_id: str):
        """Inclusion proof for leaf_id, or None if it is not in the tree."""
        if leaf_id not in self.leaf_ids:
            return None
        idx = self.leaf_ids.index(leaf_id)
        proof = []
        level = list(self.leaves)
        while len(level) > 1:
            if idx % 2 == 0:
                sibling = level[idx + 1] if idx + 1 < len(level) else None
                proof.append({"sibling_hash": sibling, "side": "right" if sibling is not None else "odd"})
            else:
                proof.append({"sibling_hash": level[idx - 1], "side": "left"})
            nxt = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else None
                nxt.append(_h({"node": left}) if right is None else _h({"left": left, "right": right}))
            level = nxt
            idx //= 2
        return proof

    def proofs(self) -> dict:
        return {lid: self.proof(lid) for lid in self.leaf_ids}

    @staticmethod
    def verify_proof(leaf_id, proof, root) -> bool:
        if not isinstance(leaf_id, str) or not leaf_id or not isinstance(proof, list) or not is_hex(root, 64):
            return False
        cur = leaf_hash(leaf_id)
        for step in proof:
            if not isinstance(step, dict):
                return False
            side = step.get("side")
            sib = step.get("sibling_hash")
            if side == "odd":
                if sib is not None:
                    return False
                cur = _h({"node": cur})
                continue
            if not is_hex(sib, 64):
                return False
            if side == "left":
                cur = _h({"left": sib, "right": cur})
            elif side == "right":
                cur = _h({"left": cur, "right": sib})
            else:
                return False
        return cur == root


def signed_root_payload(root: str, leaf_count: int) -> bytes:
    return canonical_bytes({"merkle_root": root, "leaf_count": leaf_count})


class BatchedLedger:
    """All-or-nothing batch commits into the one-time-use ledger and a Merkle tree.

    State (consumed IDs, leaf order, signed batch roots) lives in ONE file that is
    replaced atomically, so a crash can never leave IDs consumed without their
    leaves or leaves without their IDs.
    """

    def __init__(self, path=None, coordinator=None, root_signer=None) -> None:
        self.path = Path(path) if path else None
        self.coordinator = coordinator
        self.root_signer = root_signer
        self._lock = FileLock(self.path)
        self._state = self._empty()
        if self.path and self.path.exists():
            with self._lock:
                self._reload_unlocked()

    @staticmethod
    def _empty() -> dict:
        return {"consumed_commit_ids": [], "leaf_ids": [], "batches": []}

    def _reload_unlocked(self) -> None:
        if not self.path or not self.path.exists():
            return
        data = read_json_strict(self.path)
        if not isinstance(data, dict):
            raise LedgerStorageError("batch ledger payload is not an object")
        consumed = _validate_payload(data)
        leaves = data.get("leaf_ids")
        batches = data.get("batches")
        if not isinstance(leaves, list) or any(not isinstance(x, str) or not x for x in leaves):
            raise LedgerStorageError("leaf_ids schema invalid")
        if len(set(leaves)) != len(leaves) or set(leaves) != consumed:
            raise LedgerStorageError("leaf_ids do not match consumed_commit_ids")
        if not isinstance(batches, list):
            raise LedgerStorageError("batches schema invalid")
        self._state = {"consumed_commit_ids": sorted(consumed), "leaf_ids": list(leaves),
                       "batches": list(batches)}

    def _persist_unlocked(self, state: dict) -> None:
        if self.path:
            atomic_write_json(self.path, state)

    def commit_batch(self, commit_ids, predicates=None) -> tuple[bool, str, dict | None]:
        """Commit every ID or none.

        predicates: {commit_id: predicate}. A missing predicate denies.
        Returns (ok, reason, {"root", "root_signature", "proofs": {id: proof}}).
        """
        if self.coordinator is None:
            return False, "MISSING_COORDINATOR", None
        if not isinstance(commit_ids, (list, tuple)) or not commit_ids:
            return False, "EMPTY_BATCH", None
        ids = list(commit_ids)
        if any(not isinstance(x, str) or not x for x in ids):
            return False, "ABSENT_COMMIT", None
        with self.coordinator.lock:
            with self._lock:
                self._reload_unlocked()
                if len(set(ids)) != len(ids):
                    return False, "DUPLICATE_IN_BATCH", None
                consumed = set(self._state["consumed_commit_ids"])
                for cid in ids:
                    if cid in consumed:
                        return False, "COMMIT_ALREADY_EXECUTED", None
                preds = predicates if isinstance(predicates, dict) else {}
                for cid in ids:
                    ok, reason = run_predicate(preds.get(cid))
                    if not ok:
                        return False, reason, None
                new_state = {
                    "consumed_commit_ids": sorted(consumed | set(ids)),
                    "leaf_ids": self._state["leaf_ids"] + ids,
                    "batches": list(self._state["batches"]),
                }
                tree = MerkleTree(new_state["leaf_ids"])
                root = tree.root()
                record = {"root": root, "leaf_count": len(new_state["leaf_ids"]), "commit_ids": ids}
                if self.root_signer is not None:
                    record["root_signature"] = self.root_signer.sign(
                        signed_root_payload(root, record["leaf_count"]))
                new_state["batches"].append(record)
                try:
                    self._persist_unlocked(new_state)
                except Exception:
                    return False, "LEDGER_WRITE_FAILED", None
                self._state = new_state
                return True, "ALLOW", {
                    "root": root,
                    "root_signature": record.get("root_signature"),
                    "leaf_count": record["leaf_count"],
                    "proofs": {cid: tree.proof(cid) for cid in ids},
                }

    def root(self) -> str:
        with self._lock:
            self._reload_unlocked()
            return MerkleTree(self._state["leaf_ids"]).root()

    def proof(self, leaf_id: str):
        with self._lock:
            self._reload_unlocked()
            return MerkleTree(self._state["leaf_ids"]).proof(leaf_id)

    def state(self) -> dict:
        with self._lock:
            self._reload_unlocked()
            return {"consumed_commit_ids": list(self._state["consumed_commit_ids"]),
                    "leaf_ids": list(self._state["leaf_ids"]),
                    "batches": [dict(b) for b in self._state["batches"]]}
