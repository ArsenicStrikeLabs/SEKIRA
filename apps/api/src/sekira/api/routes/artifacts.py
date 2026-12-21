"""Engagement artifact storage and audited download endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.api.schemas import ArtifactCreateRequest, ArtifactOut
from sekira.artifacts import (
    ObjectStore,
    content_disposition_header,
    create_artifact,
    decode_artifact_content,
    download_artifact,
    list_artifacts,
    load_artifact,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError

router = APIRouter(tags=["artifacts"])


def _get_object_store(request: Request) -> ObjectStore:
    store: ObjectStore | None = getattr(request.app.state, "object_store", None)
    if store is None:
        raise AppError(
            "service_unavailable", "artifact object store is not initialized", status_code=503
        )
    return store


@router.get("/engagements/{engagement_id}/artifacts", response_model=list[ArtifactOut])
async def get_artifacts(
    engagement_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ArtifactOut]:
    await require_engagement_read(db, engagement_id, context)
    artifacts = await list_artifacts(db, engagement_id, limit=limit, offset=offset)
    return [ArtifactOut.from_artifact(artifact) for artifact in artifacts]


@router.post(
    "/engagements/{engagement_id}/artifacts",
    response_model=ArtifactOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_artifact(
    engagement_id: uuid.UUID,
    payload: ArtifactCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ArtifactOut:
    await require_engagement_write(db, engagement_id, context)
    store = _get_object_store(request)
    data = decode_artifact_content(payload.content_base64, max_bytes=settings.artifact_max_bytes)
    artifact = await create_artifact(
        db,
        engagement_id=engagement_id,
        filename=payload.filename,
        content_type=payload.content_type,
        data=data,
        store=store,
        created_by=context.user.id,
        max_bytes=settings.artifact_max_bytes,
    )
    await write_audit_log(
        db,
        action="artifact.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="artifact",
        subject_id=str(artifact.id),
        attrs={
            "filename": artifact.filename,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return ArtifactOut.from_artifact(artifact)


@router.get("/artifacts/{artifact_id}", response_model=ArtifactOut)
async def get_artifact(
    artifact_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ArtifactOut:
    artifact = await load_artifact(db, artifact_id)
    await require_engagement_read(db, artifact.engagement_id, context)
    return ArtifactOut.from_artifact(artifact)


@router.get("/artifacts/{artifact_id}/download")
async def download_artifact_route(
    artifact_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    artifact = await load_artifact(db, artifact_id)
    await require_engagement_read(db, artifact.engagement_id, context)
    store = _get_object_store(request)
    data = await download_artifact(artifact, store=store)
    await write_audit_log(
        db,
        action="artifact.download",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=artifact.engagement_id,
        subject_type="artifact",
        subject_id=str(artifact.id),
        attrs={"filename": artifact.filename, "size_bytes": artifact.size_bytes},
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
