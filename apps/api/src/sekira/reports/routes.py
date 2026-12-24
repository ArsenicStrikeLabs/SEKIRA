"""Engagement report generation, listing, and audited download."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write, require_operator
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip, require_object_store
from sekira.artifacts import (
    content_disposition_header,
    download_artifact,
    load_artifact,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.reports import create_report, list_reports, load_report
from sekira.reports.schemas import (
    ReportCreateRequest,
    ReportOut,
)

router = APIRouter(tags=["reports"])


@router.get("/engagements/{engagement_id}/reports", response_model=list[ReportOut])
async def get_reports(
    engagement_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ReportOut]:
    await require_engagement_read(db, engagement_id, context)
    reports = await list_reports(db, engagement_id, limit=limit, offset=offset)
    return [ReportOut.from_report(report) for report in reports]


@router.post(
    "/engagements/{engagement_id}/reports",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_report(
    engagement_id: uuid.UUID,
    payload: ReportCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ReportOut:
    # Auditors/viewers are read-only; report generation is an operator action.
    require_operator(context)
    access = await require_engagement_write(db, engagement_id, context)
    report = await create_report(
        db,
        engagement=access.engagement,
        title=payload.title,
        report_format=payload.format.value,
        store=require_object_store(request),
        settings=settings,
        created_by=context.user.id,
        objective_id=payload.objective_id,
        ip=client_ip(request),
    )
    await db.commit()
    return ReportOut.from_report(report)


@router.get("/reports/{report_id}", response_model=ReportOut)
async def get_report(
    report_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ReportOut:
    report = await load_report(db, report_id)
    await require_engagement_read(db, report.engagement_id, context)
    return ReportOut.from_report(report)


@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    report = await load_report(db, report_id)
    await require_engagement_read(db, report.engagement_id, context)
    artifact = await load_artifact(db, report.artifact_id)
    data = await download_artifact(artifact, store=require_object_store(request))
    await write_audit_log(
        db,
        action="report.download",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=report.engagement_id,
        subject_type="report",
        subject_id=str(report.id),
        attrs={
            "format": report.format,
            "artifact_id": str(artifact.id),
            "sha256": artifact.sha256,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return Response(
        content=data,
        media_type=artifact.content_type,
        headers={
            "Content-Disposition": content_disposition_header(artifact.filename),
            "X-Content-SHA256": artifact.sha256,
            "Cache-Control": "no-store",
        },
    )
