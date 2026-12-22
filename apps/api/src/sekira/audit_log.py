"""Shared append-only audit hash-chain writer.

The audit feature slice owns listing, verification, and archive export; this
kernel module owns the low-level writer so shared services such as the scope
guard can append audited decisions without importing a feature slice.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.redaction import redact_data

AUDIT_LOCK_KEY = 72240101


def _audit_hash(
    *,
    prev_hash: str,
    created_at: datetime,
    actor_type: str,
    actor_id: str | None,
    action: str,
    subject_type: str | None,
    subject_id: str | None,
    attrs: dict[str, Any],
    ip: str | None,
    engagement_id: uuid.UUID | None,
) -> str:
    """Compute one deterministic hash-chain entry."""

    body = json.dumps(
        {
            "prev_hash": prev_hash,
            "created_at": created_at.astimezone(UTC).isoformat(),
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "subject_type": subject_type,
            "subject_id": subject_id,
            "attrs": attrs,
            "ip": ip,
            "engagement_id": str(engagement_id) if engagement_id else None,
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(body.encode()).hexdigest()


async def write_audit_log(
    db: AsyncSession,
    *,
    action: str,
    actor_type: str = "user",
    actor_id: uuid.UUID | str | None = None,
    engagement_id: uuid.UUID | None = None,
    subject_type: str | None = None,
    subject_id: str | None = None,
    attrs: dict[str, Any] | None = None,
    ip: str | None = None,
) -> int:
    """Append one hash-chained audit row in the caller's transaction."""

    await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})
    prev_hash = (
        await db.execute(text("SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1"))
    ).scalar_one_or_none()
    prev_hash = str(prev_hash or "")
    created_at = datetime.now(UTC)
    actor_id_text = str(actor_id) if actor_id is not None else None
    redacted_attrs = redact_data(attrs or {})
    attrs_value: dict[str, Any] = redacted_attrs if isinstance(redacted_attrs, dict) else {}
    json.dumps(attrs_value, allow_nan=False)
    entry_hash = _audit_hash(
        prev_hash=prev_hash,
        created_at=created_at,
        actor_type=actor_type,
        actor_id=actor_id_text,
        action=action,
        subject_type=subject_type,
        subject_id=subject_id,
        attrs=attrs_value,
        ip=ip,
        engagement_id=engagement_id,
    )
    row_id = int(
        (
            await db.execute(
                text(
                    """
                    INSERT INTO audit_logs (
                        engagement_id, actor_type, actor_id, action, subject_type, subject_id,
                        attrs, ip, created_at, prev_hash, hash
                    )
                    VALUES (
                        :engagement_id, :actor_type, :actor_id, :action, :subject_type,
                        :subject_id, CAST(:attrs AS jsonb), :ip, :created_at, :prev_hash, :hash
                    )
                    RETURNING id
                    """
                ),
                {
                    "engagement_id": engagement_id,
                    "actor_type": actor_type,
                    "actor_id": actor_id_text,
                    "action": action,
                    "subject_type": subject_type,
                    "subject_id": subject_id,
                    "attrs": json.dumps(attrs_value, allow_nan=False),
                    "ip": ip,
                    "created_at": created_at,
                    "prev_hash": prev_hash,
                    "hash": entry_hash,
                },
            )
        ).scalar_one()
    )
    anchor_id = (
        await db.execute(
            text(
                """
                UPDATE audit_chain_state
                SET last_id = :row_id,
                    row_count = row_count + 1,
                    head_hash = :hash,
                    updated_at = now()
                WHERE id = 1
                RETURNING id
                """
            ),
            {"row_id": row_id, "hash": entry_hash},
        )
    ).scalar_one_or_none()
    if anchor_id != 1:
        raise RuntimeError("audit chain anchor is missing")
    return row_id


__all__ = ["AUDIT_LOCK_KEY", "_audit_hash", "write_audit_log"]
