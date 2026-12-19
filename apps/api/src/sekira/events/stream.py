"""SSE replay, live tail, heartbeat, and resync behavior."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import Request
from sekira_core.events import EventType, ResyncData
from sekira_core.roles import Role
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.event import ServerSentEvent
from sse_starlette.sse import EventSourceResponse

from sekira.auth import session_still_valid
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.broadcaster import EventBroadcaster, OverflowSignal, Subscription
from sekira.events.scope import StreamScope
from sekira.events.service import EventRecord, fetch_replay
from sekira.models import Event

logger = logging.getLogger(__name__)

RESYNC_REPLAY_GAP = "replay_window_exceeded"
RESYNC_SLOW_CLIENT = "slow_client"


@dataclass(frozen=True, slots=True)
class ReplayOutcome:
    records: tuple[EventRecord, ...]
    resync_reason: str | None


async def build_replay(
    db: AsyncSession,
    settings: Settings,
    scope: StreamScope,
    last_event_id: int,
) -> ReplayOutcome:
    """Return events missed by ``last_event_id`` or a resync instruction."""

    conditions = scope.sql_conditions()
    stats = await db.execute(
        select(func.count(Event.id), func.min(Event.created_at)).where(
            Event.id > last_event_id, *conditions
        )
    )
    count, oldest = stats.one()
    if count == 0:
        return ReplayOutcome((), None)
    cutoff = datetime.now(UTC) - timedelta(seconds=settings.sse_replay_window_seconds)
    if oldest is not None and oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=UTC)
    if count > settings.sse_replay_limit or (oldest is not None and oldest < cutoff):
        return ReplayOutcome((), RESYNC_REPLAY_GAP)
    records = await fetch_replay(
        db,
        conditions=conditions,
        last_event_id=last_event_id,
        limit=settings.sse_replay_limit,
    )
    return ReplayOutcome(tuple(records), None)


def parse_last_event_id(raw: str | None) -> int | None:
    if raw is None or raw == "":
        return None
    try:
        value = int(raw)
    except ValueError as exc:
        raise AppError("bad_request", "Last-Event-ID must be an integer", status_code=400) from exc
    if value < 0:
        raise AppError("bad_request", "Last-Event-ID cannot be negative", status_code=400)
    return value


def parse_types(raw: str | None) -> frozenset[EventType] | None:
    if raw is None or not raw.strip():
        return None
    requested = [part.strip() for part in raw.split(",") if part.strip()]
    if not requested:
        return None
    parsed: set[EventType] = set()
    invalid: list[str] = []
    for name in requested:
        try:
            event_type = EventType(name)
        except ValueError:
            invalid.append(name)
            continue
        if event_type is EventType.RESYNC:
            invalid.append(name)
            continue
        parsed.add(event_type)
    if invalid:
        raise AppError(
            "validation_error",
            "unknown event type filter",
            status_code=422,
            details={"invalid_types": invalid},
        )
    return frozenset(parsed) if parsed else None


def _sse(record: EventRecord, settings: Settings) -> ServerSentEvent:
    return ServerSentEvent(
        event=record.type.value,
        id=str(record.id),
        data=record.envelope.model_dump_json(),
        retry=settings.sse_retry_ms,
    )


def _resync(reason: str, settings: Settings) -> ServerSentEvent:
    return ServerSentEvent(
        event=EventType.RESYNC.value,
        data=ResyncData(reason=reason).model_dump_json(),
        retry=settings.sse_retry_ms,
    )


async def _session_valid(
    db: Database,
    settings: Settings,
    session_id: UUID,
    expected_roles: frozenset[Role],
) -> bool:
    async with db.sessionmaker() as session:
        return await session_still_valid(
            session, settings, session_id, expected_roles=expected_roles
        )


async def _event_generator(
    request: Request,
    *,
    settings: Settings,
    db: Database,
    broadcaster: EventBroadcaster,
    subscription: Subscription,
    session_id: UUID,
    expected_roles: frozenset[Role],
    scope: StreamScope,
    last_event_id: int | None,
) -> AsyncIterator[ServerSentEvent]:
    last_sent = last_event_id or 0
    started = time.monotonic()
    try:
        # Flush the SSE response immediately so clients observe ``onopen`` before
        # the first periodic heartbeat interval elapses.
        yield ServerSentEvent(comment="ping")
        if last_event_id is not None:
            async with db.sessionmaker() as session:
                outcome = await build_replay(session, settings, scope, last_event_id)
            if outcome.resync_reason is not None:
                yield _resync(outcome.resync_reason, settings)
            else:
                for record in outcome.records:
                    if await request.is_disconnected():
                        return
                    if not await _session_valid(db, settings, session_id, expected_roles):
                        return
                    if record.id <= last_sent:
                        continue
                    last_sent = record.id
                    yield _sse(record, settings)

        while True:
            remaining = settings.sse_max_seconds - (time.monotonic() - started)
            if remaining <= 0:
                return
            wait_timeout = min(remaining, settings.sse_revalidate_seconds)
            try:
                item = await asyncio.wait_for(subscription.queue.get(), timeout=wait_timeout)
            except TimeoutError:
                if settings.sse_max_seconds - (time.monotonic() - started) <= 0:
                    return
                if not await _session_valid(db, settings, session_id, expected_roles):
                    return
                continue
            if isinstance(item, OverflowSignal):
                yield _resync(RESYNC_SLOW_CLIENT, settings)
                return
            if item is None:
                return
            if not await _session_valid(db, settings, session_id, expected_roles):
                return
            if item.id <= last_sent:
                continue
            last_sent = item.id
            yield _sse(item, settings)
    finally:
        broadcaster.unsubscribe(subscription)
        logger.debug("SSE subscriber removed (engagement=%s)", scope.engagement_id)


def stream_response(
    request: Request,
    *,
    settings: Settings,
    db: Database,
    broadcaster: EventBroadcaster,
    scope: StreamScope,
    last_event_id: int | None,
    session_id: UUID,
    expected_roles: frozenset[Role],
    user_id: UUID,
) -> EventSourceResponse:
    subscription = broadcaster.subscribe(scope, user_id=user_id)
    return EventSourceResponse(
        _event_generator(
            request,
            settings=settings,
            db=db,
            broadcaster=broadcaster,
            subscription=subscription,
            session_id=session_id,
            expected_roles=expected_roles,
            scope=scope,
            last_event_id=last_event_id,
        ),
        ping=settings.sse_heartbeat_seconds,
        ping_message_factory=lambda: ServerSentEvent(comment="ping"),
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


def decode_notification(payload: str) -> int | None:
    """Small helper used by broadcaster tests and future tooling."""

    try:
        parsed: dict[str, Any] = json.loads(payload)
        return int(parsed["id"])
    except (ValueError, KeyError, TypeError):
        return None
