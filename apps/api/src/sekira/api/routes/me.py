"""Current user and global notification stream."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sse_starlette.sse import EventSourceResponse

from sekira.api.deps import get_current_auth, get_settings, get_stream_auth
from sekira.api.schemas import UserOut
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response

router = APIRouter(tags=["me"])


@router.get("/me", response_model=UserOut)
async def get_me(context: AuthContext = Depends(get_current_auth)) -> UserOut:
    return UserOut.from_user(context.user)


@router.get("/me/stream", response_model=None)
async def me_stream(
    request: Request,
    types: str | None = Query(default=None),
    _context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    scope = StreamScope(engagement_id=None, event_types=parse_types(types))
    broadcaster: EventBroadcaster = request.app.state.broadcaster
    return stream_response(
        request,
        settings=settings,
        db=request.app.state.db,
        broadcaster=broadcaster,
        scope=scope,
        last_event_id=parse_last_event_id(request.headers.get("last-event-id")),
    )
