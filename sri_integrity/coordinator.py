"""In-process acceptance coordinator.

Lock order: coordinator.lock, then ledger lock (if any).
Acceptance linearization instant: successful try_consume persist returning True.
"""
from __future__ import annotations

import threading
import uuid


class AcceptanceCoordinator:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.id = uuid.uuid4().hex

    def accept(self, ledger, commit_id: str, predicate):
        with self.lock:
            return ledger.try_consume(commit_id, predicate)


class CoordinatorStore:
    """Small holder that binds a registry or store to one coordinator."""

    def __init__(self, coordinator: AcceptanceCoordinator) -> None:
        self.coordinator = coordinator
