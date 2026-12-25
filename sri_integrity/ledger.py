"""One-time-use execution ledger.

try_consume() reloads the stored state, checks "already consumed", runs the
predicate, adds the ID and persists, all under one lock (fcntl file lock for a
path-backed ledger, threading lock for an in-memory ledger). A corrupt or empty
existing ledger file raises LedgerStorageError instead of being reset to empty.
A missing predicate denies (deny by default).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None


class LedgerStorageError(Exception):
    pass


class UnsupportedLedgerPlatform(Exception):
    pass


def atomic_write_json(path: Path, data) -> None:
    """Write JSON to a temp file, fsync, then atomically replace the target."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(data, indent=2, sort_keys=True))
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_json_strict(path: Path):
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        raise LedgerStorageError(str(e)) from e
    if not raw.strip():
        raise LedgerStorageError(f"existing file is empty: {Path(path).name}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise LedgerStorageError(f"malformed JSON in {Path(path).name}: {e}") from e


class FileLock:
    """Exclusive lock: fcntl on a separate lock file for paths, threading lock otherwise."""

    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None
        self._mem_lock = threading.RLock()
        self._fh = None
        if self.path is not None and fcntl is None:
            raise UnsupportedLedgerPlatform("path-backed storage requires fcntl")

    @property
    def lock_path(self) -> Path | None:
        if not self.path:
            return None
        return self.path.with_name(self.path.name + ".lock")

    def __enter__(self):
        if self.path is None:
            self._mem_lock.acquire()
            return self
        lp = self.lock_path
        lp.parent.mkdir(parents=True, exist_ok=True)
        lp.touch(exist_ok=True)
        self._fh = lp.open("r+")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if self.path is None:
            self._mem_lock.release()
            return False
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._fh.close()
            self._fh = None
        return False


def _validate_payload(data) -> set[str]:
    if not isinstance(data, dict):
        raise LedgerStorageError("ledger payload is not an object")
    if "consumed_commit_ids" not in data:
        raise LedgerStorageError("missing consumed_commit_ids")
    ids = data["consumed_commit_ids"]
    if not isinstance(ids, list) or any(not isinstance(x, str) or not x for x in ids):
        raise LedgerStorageError("consumed_commit_ids schema invalid")
    if len(set(ids)) != len(ids):
        raise LedgerStorageError("consumed_commit_ids contains duplicates")
    return set(ids)


def run_predicate(predicate) -> tuple[bool, str]:
    """Run a predicate; missing predicate or any error is a deny."""
    if predicate is None:
        return False, "DENY_BY_DEFAULT"
    try:
        result = predicate()
    except Exception:
        return False, "PREDICATE_ERROR"
    if not (isinstance(result, tuple) and len(result) == 2):
        return False, "PREDICATE_ERROR"
    ok, reason = result
    if ok is True:
        return True, str(reason)
    return False, str(reason) if reason else "DENIED"


class ExecutionLedger:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._consumed: set[str] = set()
        self._lock = FileLock(self.path)
        if self.path and self.path.exists():
            self._reload_unlocked()

    @property
    def lock_path(self) -> Path | None:
        return self._lock.lock_path

    def _reload_unlocked(self) -> None:
        if not self.path:
            return
        if not self.path.exists():
            self._consumed = set()
            return
        self._consumed = _validate_payload(read_json_strict(self.path))

    def _persist_unlocked(self) -> None:
        if not self.path:
            return
        try:
            atomic_write_json(self.path, {"consumed_commit_ids": sorted(self._consumed)})
        except OSError as e:
            raise LedgerStorageError(str(e)) from e

    def contains(self, commit_id: str | None) -> bool:
        if not commit_id:
            return False
        with self._lock:
            self._reload_unlocked()
            return commit_id in self._consumed

    def try_consume(self, commit_id: str, predicate=None) -> tuple[bool, str]:
        """Linearization point. predicate() runs under the same lock after reload.

        Returns (won, reason). Persists before returning a win.
        """
        if not isinstance(commit_id, str) or not commit_id:
            return False, "ABSENT_COMMIT"
        with self._lock:
            self._reload_unlocked()
            if commit_id in self._consumed:
                return False, "COMMIT_ALREADY_EXECUTED"
            ok, reason = run_predicate(predicate)
            if not ok:
                return False, reason
            self._consumed.add(commit_id)
            try:
                self._persist_unlocked()
            except LedgerStorageError:
                self._consumed.discard(commit_id)
                raise
            return True, "ALLOW"

    def snapshot(self) -> list[str]:
        with self._lock:
            self._reload_unlocked()
            return sorted(self._consumed)
