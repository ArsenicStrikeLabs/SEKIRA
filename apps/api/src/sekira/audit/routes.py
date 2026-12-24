"""Audit log read and chain-verification endpoints (admin/auditor only)."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, status
from sekira_core.roles import Role
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip, require_object_store
from sekira.artifacts.schemas import ArtifactOut
from sekira.audit import (
    export_audit_archive,
    list_audit_logs,
    verify_audit_chain,
    write_audit_log,
)
from sekira.audit.schemas import (
    AuditArchiveOut,
    AuditLogOut,
    AuditLogsPageOut,
    AuditVerificationOut,
)
from sekira.auth import AuthContext, require_roles
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import Engagement
from sekira.validation import normalize_utc_datetime

router = APIRouter(tags=["audit"])


async def _require_engagement(db: AsyncSession, engagement_id: uuid.UUID) -> None:
    if await db.get(Engagement, engagement_id) is None:
        raise AppError("not_found", "engagement not found", status_code=404)


@router.get("/engagements/{engagement_id}/audit-logs", response_model=AuditLogsPageOut)
async def get_audit_logs(
    engagement_id: uuid.UUID,
    action: str | None = Query(default=None, max_length=64),
    actor_type: str | None = Query(default=None, max_length=32),
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    cursor: int | None = Query(default=None, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AuditLogsPageOut:
    require_roles(context, Role.ADMIN, Role.AUDITOR)
    await _require_engagement(db, engagement_id)
    rows, next_cursor = await list_audit_logs(
        db,
        engagement_id=engagement_id,
        action=action,
        actor_type=actor_type,
        from_ts=normalize_utc_datetime(from_ts, "from"),
        to_ts=normalize_utc_datetime(to_ts, "to"),
        cursor=cursor,
        limit=limit,
    )
    return AuditLogsPageOut(
        items=[AuditLogOut.from_row(row) for row in rows],
        next_cursor=next_cursor,
    )


@router.get(
    "/engagements/{engagement_id}/audit-logs/verify",
    response_model=AuditVerificationOut,
)
async def verify_engagement_audit_logs(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AuditVerificationOut:
    require_roles(context, Role.ADMIN, Role.AUDITOR)
    await _require_engagement(db, engagement_id)
    # The hash chain links every row globally; the engagement route exists for
    # scoped navigation but explicitly reports that it verified the global
    # chain. Access is restricted to global admin/auditor roles.
    result = await verify_audit_chain(db, engagement_id=engagement_id)
    return AuditVerificationOut(
        valid=result.valid,
        rows_checked=result.rows_checked,
        first_invalid_id=result.first_invalid_id,
        reason=result.reason,
        chain_scope="global",
    )


@router.post(
    "/engagements/{engagement_id}/audit-logs/archive",
    response_model=AuditArchiveOut,
    status_code=status.HTTP_201_CREATED,
)
async def archive_engagement_audit_logs(
    engagement_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuditArchiveOut:
    """Export a hash-verified engagement audit projection as an artifact.

    Auditors are read-only (list/verify); creating the archive artifact is an
    administrative write operation.
    """

    require_roles(context, Role.ADMIN)
    await _require_engagement(db, engagement_id)
    archive = await export_audit_archive(
        db,
        engagement_id=engagement_id,
        store=require_object_store(request),
        created_by=context.user.id,
        max_bytes=settings.report_max_bytes,
    )
    await write_audit_log(
        db,
        action="audit.archive",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="artifact",
        subject_id=str(archive.artifact.id),
        attrs={
            "rows_exported": archive.rows_exported,
            "sha256": archive.artifact.sha256,
            "size_bytes": archive.artifact.size_bytes,
            "chain_rows_checked": archive.verification.rows_checked,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return AuditArchiveOut(
        engagement_id=engagement_id,
        artifact=ArtifactOut.from_artifact(archive.artifact),
        verification=AuditVerificationOut(
            valid=archive.verification.valid,
            rows_checked=archive.verification.rows_checked,
            first_invalid_id=archive.verification.first_invalid_id,
            reason=archive.verification.reason,
            chain_scope="global",
        ),
        rows_exported=archive.rows_exported,
        exported_at=archive.exported_at,
    )


@router.get("/audit-logs/verify", response_model=AuditVerificationOut)
async def verify_global_audit_logs(
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AuditVerificationOut:
    require_roles(context, Role.ADMIN, Role.AUDITOR)
    result = await verify_audit_chain(db)
    return AuditVerificationOut(
        valid=result.valid,
        rows_checked=result.rows_checked,
        first_invalid_id=result.first_invalid_id,
        reason=result.reason,
        chain_scope="global",
    )
