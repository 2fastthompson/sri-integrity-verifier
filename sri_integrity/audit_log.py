"""Append-only, signature-verifying audit log.

Each entry: seq, prev_entry_hash, event (a signed decision event), entry_hash.
append() refuses an entry whose event signature or hash fails, whose
prev_entry_hash does not match the last entry, or whose seq is not next.
verify_chain() walks every entry and checks all of that again.
"""
from __future__ import annotations

from pathlib import Path

from .events import verify_event
from .hashutil import canonical_bytes, sha256_hex
from .ledger import FileLock, LedgerStorageError, atomic_write_json, read_json_strict

GENESIS_HASH = "0" * 64


def entry_hash_of(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return sha256_hex(canonical_bytes(body))


def check_entries(entries, issuer_pub) -> tuple[bool, str]:
    if not isinstance(entries, list):
        return False, "AUDIT_LOG_MALFORMED"
    prev = GENESIS_HASH
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            return False, "AUDIT_LOG_MALFORMED"
        if e.get("seq") != i + 1 or isinstance(e.get("seq"), bool):
            return False, "AUDIT_SEQ_BREAK"
        if e.get("prev_entry_hash") != prev:
            return False, "AUDIT_CHAIN_BREAK"
        if e.get("entry_hash") != entry_hash_of(e):
            return False, "AUDIT_ENTRY_HASH_MISMATCH"
        if not verify_event(issuer_pub, e.get("event")):
            return False, "AUDIT_EVENT_SIGNATURE_INVALID"
        prev = e["entry_hash"]
    return True, "OK"


class AuditLog:
    def __init__(self, issuer_pub, path: Path | None = None) -> None:
        if issuer_pub is None:
            raise ValueError("audit log requires the issuer public key")
        self.issuer_pub = issuer_pub
        self.path = Path(path) if path else None
        self._entries: list[dict] = []
        self._lock = FileLock(self.path)
        if self.path and self.path.exists():
            with self._lock:
                self._reload_unlocked()

    def _reload_unlocked(self) -> None:
        if not self.path or not self.path.exists():
            return
        data = read_json_strict(self.path)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise LedgerStorageError("audit log schema invalid")
        self._entries = data["entries"]

    def _persist_unlocked(self) -> None:
        if self.path:
            atomic_write_json(self.path, {"entries": self._entries})

    def append(self, event: dict) -> tuple[bool, str, dict | None]:
        with self._lock:
            self._reload_unlocked()
            ok, reason = check_entries(self._entries, self.issuer_pub)
            if not ok:
                return False, reason, None
            if not verify_event(self.issuer_pub, event):
                return False, "AUDIT_EVENT_SIGNATURE_INVALID", None
            prev = self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH
            entry = {"seq": len(self._entries) + 1, "prev_entry_hash": prev, "event": event}
            entry["entry_hash"] = entry_hash_of(entry)
            self._entries.append(entry)
            try:
                self._persist_unlocked()
            except Exception:
                self._entries.pop()
                raise
            return True, "APPENDED", dict(entry)

    def verify_chain(self) -> tuple[bool, str]:
        with self._lock:
            try:
                self._reload_unlocked()
            except LedgerStorageError:
                return False, "AUDIT_LOG_CORRUPT"
            return check_entries(self._entries, self.issuer_pub)

    def entries(self) -> list[dict]:
        with self._lock:
            self._reload_unlocked()
            return [dict(e) for e in self._entries]
