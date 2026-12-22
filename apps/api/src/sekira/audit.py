"""Structured append-only audit logging."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.artifacts import ObjectStore, create_artifact
from sekira.errors import AppError
from sekira.models import Artifact, AuditLog
from sekira.redaction import redact_data

AUDIT_LOCK_KEY = 72240101


@dataclass(frozen=True, slots=True)
class AuditVerification:
    """Result of replaying the audit hash chain."""

    valid: bool
    rows_checked: int
    first_invalid_id: int | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class AuditArchive:
    """Hash-verified engagement audit archive stored as an artifact."""

    artifact: Artifact
    verification: AuditVerification
    rows_exported: int
    exported_at: datetime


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
    # Redact secrets before hashing/inserting so secrets never enter the
    # immutable audit chain.
    redacted_attrs = redact_data(attrs or {})
    attrs_value: dict[str, Any] = redacted_attrs if isinstance(redacted_attrs, dict) else {}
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
    # Advance the external anchor in the same transaction/lock. Incrementing
    # from the existing anchor (instead of recounting audit_logs) preserves
    # tamper evidence if rows or the anchor were wiped before this append.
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


def _row_hash(row: AuditLog) -> str:
    """Recompute one row's chain hash from its stored fields."""

    created_at = row.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    return _audit_hash(
        prev_hash=row.prev_hash,
        created_at=created_at,
        actor_type=row.actor_type,
        actor_id=row.actor_id,
        action=row.action,
        subject_type=row.subject_type,
        subject_id=row.subject_id,
        attrs=row.attrs or {},
        ip=row.ip,
        engagement_id=row.engagement_id,
    )


async def verify_audit_chain(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID | None = None,
) -> AuditVerification:
    """Verify the full hash chain (or an engagement projection).

    The documented chain is global: every row links to the previous row's hash
    regardless of engagement. Filtering by engagement would make the chain
    unverifiable, so the verifier always walks the full table in id order and
    reports the first invalid row. Callers restrict endpoint access by RBAC.
    """

    del engagement_id  # The chain is global; kept for a stable call signature.
    checked = 0
    expected_prev = ""
    last_id = 0
    result = await db.execute(select(AuditLog).order_by(AuditLog.id.asc()))
    for row in result.scalars():
        checked += 1
        last_id = row.id
        if row.prev_hash != expected_prev:
            return AuditVerification(
                valid=False,
                rows_checked=checked,
                first_invalid_id=row.id,
                reason="prev_hash link mismatch",
            )
        expected = _row_hash(row)
        if row.hash != expected:
            return AuditVerification(
                valid=False,
                rows_checked=checked,
                first_invalid_id=row.id,
                reason="row hash mismatch",
            )
        expected_prev = row.hash
    anchor = (
        (
            await db.execute(
                text("SELECT last_id, row_count, head_hash FROM audit_chain_state WHERE id = 1")
            )
        )
        .mappings()
        .first()
    )
    if anchor is None:
        # Migration 0006 always creates the singleton anchor row; its absence
        # means both audit_logs and audit_chain_state were wiped or tampered.
        return AuditVerification(
            valid=False,
            rows_checked=checked,
            first_invalid_id=last_id or None,
            reason="audit chain anchor missing",
        )
    anchored_count = int(anchor["row_count"])
    anchored_last_id = int(anchor["last_id"])
    anchored_hash = str(anchor["head_hash"])
    if checked < anchored_count or (checked == 0 and anchored_count > 0):
        return AuditVerification(
            valid=False,
            rows_checked=checked,
            first_invalid_id=last_id or None,
            reason="audit chain truncated",
        )
    if checked != anchored_count or last_id != anchored_last_id or expected_prev != anchored_hash:
        return AuditVerification(
            valid=False,
            rows_checked=checked,
            first_invalid_id=last_id or None,
            reason="audit chain head mismatch",
        )
    return AuditVerification(valid=True, rows_checked=checked)


async def export_audit_archive(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    store: ObjectStore,
    created_by: uuid.UUID | None = None,
    max_bytes: int = 5_242_880,
) -> AuditArchive:
    """Export engagement audit rows as verified JSONL artifact bytes.

    The same advisory lock used by appends keeps the verified snapshot stable
    while it is serialized. The archive contains the engagement projection of
    the global hash chain with each row's stored ``prev_hash``/``hash`` so an
    operator can independently recompute links. Verification covers the global
    chain, and the export is fail-closed when the chain is invalid.
    """

    # Serialize against audit appends for a consistent verified snapshot.
    await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})
    verification = await verify_audit_chain(db)
    if not verification.valid:
        raise AppError(
            "audit_chain_invalid",
            "audit chain verification failed; archive export aborted",
            status_code=409,
            details={
                "rows_checked": verification.rows_checked,
                "first_invalid_id": verification.first_invalid_id,
                "reason": verification.reason,
            },
        )
    rows = list(
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.engagement_id == engagement_id)
                .order_by(AuditLog.id.asc())
            )
        ).scalars()
    )
    lines = [
        json.dumps(
            {
                "id": row.id,
                "engagement_id": str(row.engagement_id) if row.engagement_id else None,
                "actor_type": row.actor_type,
                "actor_id": row.actor_id,
                "action": row.action,
                "subject_type": row.subject_type,
                "subject_id": row.subject_id,
                "attrs": row.attrs or {},
                "ip": row.ip,
                "created_at": (
                    row.created_at.replace(tzinfo=UTC)
                    if row.created_at.tzinfo is None
                    else row.created_at.astimezone(UTC)
                ).isoformat(),
                "prev_hash": row.prev_hash,
                "hash": row.hash,
            },
            sort_keys=True,
            allow_nan=False,
        )
        for row in rows
    ]
    data = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    exported_at = datetime.now(UTC)
    artifact = await create_artifact(
        db,
        engagement_id=engagement_id,
        filename=f"sekira-audit-{engagement_id}-{exported_at:%Y%m%dT%H%M%SZ}.jsonl",
        content_type="application/x-ndjson",
        data=data,
        store=store,
        created_by=created_by,
        max_bytes=max_bytes,
    )
    return AuditArchive(
        artifact=artifact,
        verification=verification,
        rows_exported=len(rows),
        exported_at=exported_at,
    )


async def list_audit_logs(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    action: str | None = None,
    actor_type: str | None = None,
    from_ts: datetime | None = None,
    to_ts: datetime | None = None,
    cursor: int | None = None,
    limit: int = 100,
) -> tuple[list[AuditLog], int | None]:
    """Return engagement-scoped audit rows in ascending id order with pagination."""

    bounded_limit = max(1, min(limit, 500))
    query = select(AuditLog).where(AuditLog.engagement_id == engagement_id)
    if action:
        query = query.where(AuditLog.action == action)
    if actor_type:
        query = query.where(AuditLog.actor_type == actor_type)
    if from_ts is not None:
        query = query.where(AuditLog.created_at >= from_ts)
    if to_ts is not None:
        query = query.where(AuditLog.created_at <= to_ts)
    if cursor is not None:
        query = query.where(AuditLog.id > cursor)
    query = query.order_by(AuditLog.id.asc()).limit(bounded_limit + 1)
    rows = list((await db.execute(query)).scalars())
    next_cursor = None
    if len(rows) > bounded_limit:
        rows = rows[:bounded_limit]
        next_cursor = rows[-1].id
    return rows, next_cursor


async def run_audit_retention_check(db: AsyncSession, *, retention_days: int) -> dict[str, Any]:
    """Verify the chain and report rows older than the retention horizon.

    ``audit_logs`` is intentionally append-only with triggers rejecting
    DELETE/UPDATE, so retention checks record metadata and chain health
    without mutating the immutable chain. Archival to hash-verified object
    store artifacts is handled by the archive workflow.
    """

    verification = await verify_audit_chain(db)
    cutoff = datetime.now(UTC) - timedelta(days=retention_days)
    expired = (
        await db.execute(select(func.count(AuditLog.id)).where(AuditLog.created_at < cutoff))
    ).scalar_one()
    return {
        "valid": verification.valid,
        "rows_checked": verification.rows_checked,
        "first_invalid_id": verification.first_invalid_id,
        "reason": verification.reason,
        "retention_days": retention_days,
        "retention_cutoff": cutoff.isoformat(),
        "expired_rows": int(expired),
    }
