"""Engagement-scoped SSE stream (engagement CRUD arrives in Phase 1)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sse_starlette.sse import EventSourceResponse

from sekira.api.deps import get_settings, get_stream_auth
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response

router = APIRouter(prefix="/engagements", tags=["engagements"])


@router.get("/{engagement_id}/stream", response_model=None)
async def engagement_stream(
    engagement_id: uuid.UUID,
    request: Request,
    types: str | None = Query(default=None),
    _context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    scope = StreamScope(engagement_id=engagement_id, event_types=parse_types(types))
    broadcaster: EventBroadcaster = request.app.state.broadcaster
    return stream_response(
        request,
        settings=settings,
        db=request.app.state.db,
        broadcaster=broadcaster,
        scope=scope,
        last_event_id=parse_last_event_id(request.headers.get("last-event-id")),
    )
