"""Current user and global notification stream."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sekira_core.roles import OPERATOR_ROLES
from sqlalchemy import select
from sse_starlette.sse import EventSourceResponse

from sekira.api.deps import get_current_auth, get_settings, get_stream_auth
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.db import Database
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response
from sekira.models import EngagementMember
from sekira.users.schemas import UserOut

router = APIRouter(tags=["me"])


@router.get("/me", response_model=UserOut)
async def get_me(
    response: Response,
    context: AuthContext = Depends(get_current_auth),
) -> UserOut:
    # Caddy copies this header to the SPA request only after forward_auth succeeds.
    response.headers["X-Sekira-Authenticated"] = "1"
    return UserOut.from_user(context.user)


@router.get("/me/stream", response_model=None)
async def me_stream(
    request: Request,
    types: str | None = Query(default=None),
    context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    database: Database = request.app.state.db
    async with database.sessionmaker() as session:
        engagement_ids = frozenset(
            (
                await session.execute(
                    select(EngagementMember.engagement_id).where(
                        EngagementMember.user_id == context.user.id
                    )
                )
            ).scalars()
        )
        await write_audit_log(
            session,
            action="sse.connect",
            actor_type="user",
            actor_id=context.user.id,
            subject_type="stream",
            subject_id="me",
            attrs={"stream": "me"},
            ip=client_ip(request),
        )
        await session.commit()
    scope = StreamScope(
        engagement_id=None,
        event_types=parse_types(types),
        engagement_ids=engagement_ids,
        allow_global_notifications=bool(context.roles & OPERATOR_ROLES),
    )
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
