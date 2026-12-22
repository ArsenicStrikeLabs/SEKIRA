"""Traffic capture listing, detail, and import endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.models import TrafficRecord
from sekira.traffic import create_traffic_record, list_traffic_records, load_traffic_record
from sekira.traffic.schemas import (
    TrafficRecordCreateRequest,
    TrafficRecordOut,
)

router = APIRouter(tags=["traffic"])


@router.get("/engagements/{engagement_id}/traffic", response_model=list[TrafficRecordOut])
async def get_traffic(
    engagement_id: uuid.UUID,
    run_id: uuid.UUID | None = Query(default=None),
    host: str | None = Query(default=None, max_length=253),
    method: str | None = Query(default=None, max_length=16),
    kind: str | None = Query(default=None, max_length=16),
    c2_session_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[TrafficRecordOut]:
    await require_engagement_read(db, engagement_id, context)
    records = await list_traffic_records(
        db,
        engagement_id=engagement_id,
        run_id=run_id,
        host=host,
        method=method,
        kind=kind,
        c2_session_id=c2_session_id,
        limit=limit,
    )
    return [TrafficRecordOut.from_record(record) for record in records]


@router.post(
    "/engagements/{engagement_id}/traffic",
    response_model=TrafficRecordOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_traffic(
    engagement_id: uuid.UUID,
    payload: TrafficRecordCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TrafficRecordOut:
    """Import already-captured traffic metadata.

    Redaction happens in ``sekira.traffic`` so headers and body previews can
    never be persisted or streamed verbatim.
    """

    await require_engagement_write(db, engagement_id, context)
    record = await create_traffic_record(
        db,
        engagement_id=engagement_id,
        kind=payload.kind,
        method=payload.method,
        host=payload.host,
        path=payload.path,
        status_code=payload.status_code,
        request_size=payload.request_size,
        response_size=payload.response_size,
        duration_ms=payload.duration_ms,
        started_at=payload.started_at,
        request_headers=payload.request_headers,
        response_headers=payload.response_headers,
        request_preview=payload.request_preview,
        response_preview=payload.response_preview,
        run_id=payload.run_id,
        tool_call_id=payload.tool_call_id,
        c2_session_id=payload.c2_session_id,
        finding_id=payload.finding_id,
        req_artifact_id=payload.req_artifact_id,
        resp_artifact_id=payload.resp_artifact_id,
        pcap_artifact_id=payload.pcap_artifact_id,
        metadata=payload.metadata,
        settings=settings,
    )
    await write_audit_log(
        db,
        action="traffic.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="traffic_record",
        subject_id=str(record.id),
        attrs={"kind": record.kind, "host": record.host, "method": record.method},
        ip=client_ip(request),
    )
    await db.commit()
    return TrafficRecordOut.from_record(record)


@router.get("/traffic/{traffic_id}", response_model=TrafficRecordOut)
async def get_traffic_record(
    traffic_id: int,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> TrafficRecordOut:
    record: TrafficRecord = await load_traffic_record(db, traffic_id)
    await require_engagement_read(db, record.engagement_id, context)
    return TrafficRecordOut.from_record(record)
