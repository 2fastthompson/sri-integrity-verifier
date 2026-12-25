"""Runtime factory.

build_runtime() wires one shared AcceptanceCoordinator across the executor,
ledger, registry and store. If registry or store is not supplied, a
CoordinatorStore bound to that same coordinator is created for it, so a valid
call is not denied as MISMATCHED_COORDINATOR. A missing coordinator raises
ValueError instead of silently denying everything.
"""
from __future__ import annotations

from .coordinator import AcceptanceCoordinator, CoordinatorStore
from .executor import Executor
from .ledger import ExecutionLedger


def require_coordinated(coordinator) -> AcceptanceCoordinator:
    if coordinator is None:
        raise ValueError("coordinator is required: coordination is mandatory")
    if not isinstance(coordinator, AcceptanceCoordinator):
        raise ValueError("coordinator must be an AcceptanceCoordinator")
    return coordinator


def build_runtime(coordinator=None, ledger=None, registry=None, store=None) -> dict:
    coordinator = require_coordinated(coordinator)
    if ledger is None:
        ledger = ExecutionLedger()
    if registry is None:
        registry = CoordinatorStore(coordinator)
    if store is None:
        store = CoordinatorStore(coordinator)
    executor = Executor(coordinator=coordinator, ledger=ledger, registry=registry, store=store)
    return {
        "executor": executor,
        "coordinator": coordinator,
        "ledger": ledger,
        "registry": registry,
        "store": store,
    }
