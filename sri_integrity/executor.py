"""Execution boundary.

execute() refuses to proceed unless:
  * a ledger is present                                   -> else MISSING_LEDGER
  * self.coordinator is not None                          -> else MISSING_COORDINATOR
  * the registry's coordinator is self.coordinator        -> else MISMATCHED_COORDINATOR
  * the store's coordinator is self.coordinator           -> else MISMATCHED_COORDINATOR

The check runs before any ledger interaction, so a rejected commit is never consumed.
There is no uncoordinated fallback.
"""
from __future__ import annotations


class Executor:
    def __init__(self, coordinator, ledger, registry=None, store=None):
        self.coordinator = coordinator
        self.ledger = ledger
        self.registry = registry
        self.store = store

    @property
    def _registry_coordinator(self):
        return getattr(self.registry, "coordinator", None) if self.registry is not None else None

    @property
    def _store_coordinator(self):
        return getattr(self.store, "coordinator", None) if self.store is not None else None

    def presence_ok(self) -> bool:
        return self.ledger is not None

    def execute(self, commit_id: str, predicate=None):
        """Returns (executed: bool, decision_reason: str)."""
        if not self.presence_ok():
            return False, "MISSING_LEDGER"
        if self.coordinator is None:
            return False, "MISSING_COORDINATOR"
        if self._registry_coordinator is not self.coordinator:
            return False, "MISMATCHED_COORDINATOR"
        if self._store_coordinator is not self.coordinator:
            return False, "MISMATCHED_COORDINATOR"
        return self.coordinator.accept(self.ledger, commit_id, predicate)

    def commit_id_of(self, commit) -> str:
        cid = getattr(commit, "commit_id", None) if commit is not None else None
        if isinstance(cid, str):
            return cid
        return ""
