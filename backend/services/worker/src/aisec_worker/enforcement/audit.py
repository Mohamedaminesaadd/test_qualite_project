"""Tamper-evident audit log of every enforcement decision.

Append-only JSON Lines. Every record carries the SHA-256 of the previous record,
so deleting, reordering or editing a line breaks the chain and ``verify``
reports where. Details are redacted (tokens, passwords, keys) and truncated
before they are written; credentials are never passed to the logger at all.

Each decision is also emitted as a structlog event (``audit.<event>``) for the
operational logs.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import structlog

from aisec_worker.detectors.redaction import redact

log = structlog.get_logger("aisec.audit")
Outcome = Literal["allowed", "denied", "info"]
GENESIS = "0" * 64
_MAX_DETAIL = 500


def _clean(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "<nested>"
    if isinstance(value, str):
        text, _ = redact(value[: _MAX_DETAIL * 2])
        return text[:_MAX_DETAIL]
    if isinstance(value, bool | int | float) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k)[:60]: _clean(v, depth + 1) for k, v in list(value.items())[:30]}
    if isinstance(value, list | tuple | set | frozenset):
        items = sorted(value, key=str) if isinstance(value, set | frozenset) else value
        return [_clean(v, depth + 1) for v in list(items)[:30]]
    return _clean(str(value), depth + 1)


def _digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class AuditLogger:
    """Hash-chained audit trail. ``path=None`` keeps records in memory (tests, dry runs)."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        fsync: bool = False,
    ) -> None:
        self.path = path
        self.clock = clock
        self.fsync = fsync
        self._lock = threading.Lock()
        self.records: list[dict[str, Any]] = []
        self._seq, self._prev = 0, GENESIS
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                last = _last_record(path)
                if last is not None:
                    self._seq, self._prev = int(last["seq"]), str(last["hash"])

    def record(
        self, event: str, *, outcome: Outcome, rule: str | None = None, **details: Any
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            entry: dict[str, Any] = {
                "seq": self._seq,
                "ts": self.clock().isoformat(),
                "event": event,
                "outcome": outcome,
                "rule": rule,
                "details": _clean(details),
                "prev": self._prev,
            }
            entry["hash"] = _digest(entry)
            self._prev = entry["hash"]
            self.records.append(entry)
            if self.path is not None:
                line = json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n"
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    if self.fsync:
                        fh.flush()
                        os.fsync(fh.fileno())
        emit = log.warning if outcome == "denied" else log.info
        emit(f"audit.{event}", outcome=outcome, rule=rule, seq=entry["seq"], **entry["details"])
        return entry

    def denied(self, event: str, rule: str, **details: Any) -> dict[str, Any]:
        return self.record(event, outcome="denied", rule=rule, **details)

    def allowed(self, event: str, **details: Any) -> dict[str, Any]:
        return self.record(event, outcome="allowed", **details)

    def events(
        self, event: str | None = None, outcome: Outcome | None = None
    ) -> list[dict[str, Any]]:
        with self._lock:
            return [
                r
                for r in self.records
                if (event is None or r["event"] == event)
                and (outcome is None or r["outcome"] == outcome)
            ]


def _last_record(path: Path) -> dict[str, Any] | None:
    last = None
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                last = line
    return json.loads(last) if last else None


def verify(path: Path) -> tuple[bool, str]:
    """Check the whole chain. Returns (ok, message)."""
    prev, expected_seq = GENESIS, 1
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {lineno}: not JSON"
            if record.get("seq") != expected_seq:
                return (
                    False,
                    f"line {lineno}: sequence {record.get('seq')} (expected {expected_seq})",
                )
            if record.get("prev") != prev:
                return False, f"line {lineno}: chain broken (previous hash mismatch)"
            if _digest(record) != record.get("hash"):
                return False, f"line {lineno}: record was modified"
            prev, expected_seq = record["hash"], expected_seq + 1
    return True, f"{expected_seq - 1} records, chain intact"
