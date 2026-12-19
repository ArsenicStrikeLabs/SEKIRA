"""Engagement-scoped SSE stream (engagement CRUD arrives in Phase 1)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sekira_core.roles import Role
from sqlalchemy import select
from sse_starlette.sse import EventSourceResponse

from sekira.api.deps import get_settings, get_stream_auth
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response
from sekira.models import Engagement, EngagementMember

router = APIRouter(prefix="/engagements", tags=["engagements"])


async def _check_engagement_access(
    database: Database, engagement_id: uuid.UUID, context: AuthContext
) -> None:
    async with database.sessionmaker() as session:
        exists = (
            await session.execute(select(Engagement.id).where(Engagement.id == engagement_id))
        ).scalar_one_or_none()
        if exists is None:
            raise AppError("not_found", "engagement not found", status_code=404)
        member = (
            await session.execute(
                select(EngagementMember.user_id).where(
                    EngagementMember.engagement_id == engagement_id,
                    EngagementMember.user_id == context.user.id,
                )
            )
        ).scalar_one_or_none()
        if member is None and Role.ADMIN not in context.roles:
            raise AppError(
                "forbidden",
                "not a member of this engagement",
                status_code=403,
            )


@router.get("/{engagement_id}/stream", response_model=None)
async def engagement_stream(
    engagement_id: uuid.UUID,
    request: Request,
    types: str | None = Query(default=None),
    context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    database: Database = request.app.state.db
    await _check_engagement_access(database, engagement_id, context)
    async with database.sessionmaker() as session:
        await write_audit_log(
            session,
            action="sse.connect",
            actor_type="user",
            actor_id=context.user.id,
            engagement_id=engagement_id,
            subject_type="engagement",
            subject_id=str(engagement_id),
            attrs={"stream": "engagement"},
            ip=request.client.host if request.client else None,
        )
        await session.commit()
    scope = StreamScope(engagement_id=engagement_id, event_types=parse_types(types))
    broadcaster: EventBroadcaster = request.app.state.broadcaster
    return stream_response(
        request,
        settings=settings,
        db=database,
        broadcaster=broadcaster,
        scope=scope,
        last_event_id=parse_last_event_id(request.headers.get("last-event-id")),
        session_id=context.session.id,
        expected_roles=context.roles,
        user_id=context.user.id,
    )
