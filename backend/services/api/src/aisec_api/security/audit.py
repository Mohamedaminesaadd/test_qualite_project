"""Hash-chained audit trail in PostgreSQL.

Every row stores the hash of the previous row; ``verify`` recomputes the chain and
reports the first row that was edited, removed or reordered. Appends are serialised
with a transaction-scoped advisory lock, and the audit row is written in the same
transaction as the change it records (both commit or neither does). Details are
redacted before they are written.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from aisec_api.db.models import AuditLog
from aisec_api.redaction import redact_json

GENESIS = "0" * 64
_LOCK = 0x41495345  # pg_advisory_xact_lock key ("AISE")


def _digest(fields: dict[str, Any]) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _fields(row: AuditLog) -> dict[str, Any]:
    return {
        "created_at": row.created_at.astimezone(UTC).isoformat(),
        "actor": row.actor,
        "actor_role": row.actor_role,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "outcome": row.outcome,
        "details": row.details,
        "client_ip": row.client_ip,
        "request_id": row.request_id,
        "prev_hash": row.prev_hash,
    }


def _new_row(prev: str, **values: Any) -> AuditLog:
    row = AuditLog(
        created_at=datetime.now(UTC),
        actor=values["actor"][:64],
        actor_role=values.get("actor_role"),
        action=values["action"][:64],
        resource_type=values.get("resource_type"),
        resource_id=(values.get("resource_id") or None) and str(values["resource_id"])[:100],
        outcome=values.get("outcome", "success"),
        details=redact_json(values.get("details") or {}, limit=1000),
        client_ip=values.get("client_ip"),
        request_id=values.get("request_id"),
        prev_hash=prev,
    )
    row.hash = _digest(_fields(row))
    return row


async def record(session: AsyncSession, **values: Any) -> AuditLog:
    """Append one audit row inside the caller's transaction (async)."""
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK})
    prev = await session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    row = _new_row(prev or GENESIS, **values)
    session.add(row)
    await session.flush()
    return row


def record_sync(session: Session, **values: Any) -> AuditLog:
    """Append one audit row inside the caller's transaction (worker)."""
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK})
    prev = session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    row = _new_row(prev or GENESIS, **values)
    session.add(row)
    session.flush()
    return row


async def verify(session: AsyncSession) -> tuple[bool, int, str]:
    """(ok, rows checked, message)."""
    prev, count = GENESIS, 0
    result = await session.stream_scalars(select(AuditLog).order_by(AuditLog.id))
    async for row in result:
        count += 1
        if row.prev_hash != prev:
            return False, count, f"audit row {row.id}: chain broken (previous hash mismatch)"
        if _digest(_fields(row)) != row.hash:
            return False, count, f"audit row {row.id}: content was modified"
        prev = row.hash
    return True, count, f"{count} rows, chain intact"
