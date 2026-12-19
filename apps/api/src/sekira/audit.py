"""Structured append-only audit logging."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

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
    attrs_value = attrs or {}
    # Validate JSON finite before writing.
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
    row = (
        await db.execute(
            text(
                """
                INSERT INTO audit_logs (
                    engagement_id, actor_type, actor_id, action, subject_type, subject_id,
                    attrs, ip, created_at, prev_hash, hash
                )
                VALUES (
                    :engagement_id, :actor_type, :actor_id, :action, :subject_type, :subject_id,
                    CAST(:attrs AS jsonb), :ip, :created_at, :prev_hash, :hash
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
    return int(row)
