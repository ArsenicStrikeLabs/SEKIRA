"""PostgreSQL LISTEN/NOTIFY fan-out to in-process SSE subscribers."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from dataclasses import dataclass, field, replace
from uuid import UUID

import asyncpg
from sqlalchemy.engine import make_url

from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.scope import StreamScope
from sekira.events.service import (
    NOTIFY_CHANNEL,
    EventRecord,
    fetch_events,
    fetch_events_after,
)

logger = logging.getLogger(__name__)


class OverflowSignal:
    """Sentinel telling a slow subscriber to reconnect and replay."""


OVERFLOW = OverflowSignal()


def _asyncpg_dsn(database_url: str) -> str:
    url = make_url(database_url)
    if not url.drivername.startswith("postgresql"):
        raise ValueError("SEKIRA_DATABASE_URL must be a PostgreSQL URL")
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


@dataclass(eq=False, slots=True)
class Subscription:
    scope: StreamScope
    queue: asyncio.Queue[EventRecord | OverflowSignal | None] = field(init=False)
    user_id: UUID | None = field(default=None)
    _closed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        # The queue is bounded; a slow browser must not grow API memory without
        # limit. On overflow the stream is closed and the client replays from the
        # events table using Last-Event-ID.
        self.queue = asyncio.Queue(maxsize=256)

    def offer(self, record: EventRecord) -> None:
        if self._closed:
            return
        try:
            self.queue.put_nowait(record)
        except asyncio.QueueFull:
            self._closed = True
            # Wake the generator with an overflow signal even when the queue is
            # full by replacing the oldest item.
            with contextlib.suppress(asyncio.QueueEmpty):
                self.queue.get_nowait()
            self.queue.put_nowait(OVERFLOW)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.queue.put_nowait(None)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self.queue.get_nowait()
            self.queue.put_nowait(None)


class EventBroadcaster:
    """One LISTEN connection per API process, fanning events out to subscribers."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        queue_size: int | None = None,
        dispatch_queue_size: int | None = None,
    ) -> None:
        self._db = db
        self._settings = settings
        self._dsn = _asyncpg_dsn(settings.database_url)
        self._queue_size = queue_size or settings.sse_queue_size
        self._dispatch_batch_size = 256
        self._subscriptions: set[Subscription] = set()
        self._dispatch_queue: asyncio.Queue[int] = asyncio.Queue(
            maxsize=dispatch_queue_size or settings.sse_dispatch_queue_size
        )
        self._dispatch_overflow = False
        self._last_dispatched_id = 0
        self._listener_task: asyncio.Task[None] | None = None
        self._dispatch_task: asyncio.Task[None] | None = None
        self._connection: asyncpg.Connection | None = None
        self._stopping = False
        self.connected = False

    def start(self) -> None:
        if self._listener_task is not None:
            return
        self._stopping = False
        self._listener_task = asyncio.create_task(self._listen_loop(), name="sekira-sse-listener")
        self._dispatch_task = asyncio.create_task(self._dispatch_loop(), name="sekira-sse-dispatch")

    async def stop(self) -> None:
        self._stopping = True
        self.connected = False
        for sub in list(self._subscriptions):
            sub.close()
        self._subscriptions.clear()
        tasks = [task for task in (self._listener_task, self._dispatch_task) if task]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._listener_task = None
        self._dispatch_task = None
        connection = self._connection
        self._connection = None
        if connection is not None and not connection.is_closed():
            await connection.close()

    def subscribe(self, scope: StreamScope, *, user_id: UUID | None = None) -> Subscription:
        if len(self._subscriptions) >= self._settings.sse_max_connections_total:
            raise AppError(
                "rate_limited",
                "too many concurrent SSE connections",
                status_code=429,
                details={"limit": "total"},
            )
        if user_id is not None:
            per_user = sum(1 for sub in self._subscriptions if sub.user_id == user_id)
            if per_user >= self._settings.sse_max_connections_per_user:
                raise AppError(
                    "rate_limited",
                    "too many concurrent SSE connections for this user",
                    status_code=429,
                    details={"limit": "per_user"},
                )
        subscription = Subscription(scope=scope, user_id=user_id)
        # Respect the configured connection buffer size rather than the dataclass
        # default, keeping all SSE limits in one place.
        subscription.queue = asyncio.Queue(maxsize=self._queue_size)
        self._subscriptions.add(subscription)
        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        self._subscriptions.discard(subscription)

    def update_user_engagement_membership(
        self,
        user_id: UUID,
        engagement_id: UUID,
        *,
        is_member: bool,
    ) -> None:
        """Keep already-open ``/me/stream`` scopes in sync with membership changes."""

        for subscription in list(self._subscriptions):
            if subscription.user_id != user_id or subscription.scope.engagement_id is not None:
                continue
            current = set(subscription.scope.engagement_ids)
            if is_member:
                current.add(engagement_id)
            else:
                current.discard(engagement_id)
            next_ids = frozenset(current)
            if next_ids != subscription.scope.engagement_ids:
                subscription.scope = replace(subscription.scope, engagement_ids=next_ids)

    async def _listen_loop(self) -> None:
        backoff = 1.0
        while not self._stopping:
            try:
                connection = await asyncpg.connect(self._dsn, timeout=10)
                self._connection = connection
                await connection.add_listener(NOTIFY_CHANNEL, self._on_notify)
                self.connected = True
                backoff = 1.0
                logger.info("SSE broadcaster listening on PostgreSQL channel %s", NOTIFY_CHANNEL)
                closed = asyncio.Event()

                def _mark_closed(*_: object, event: asyncio.Event = closed) -> None:
                    event.set()

                connection.add_termination_listener(_mark_closed)
                # Wait until the connection breaks or the task is cancelled. A
                # periodic query detects half-open connections that never emit a
                # termination callback.
                while not self._stopping:
                    try:
                        await asyncio.wait_for(closed.wait(), timeout=30)
                        break
                    except TimeoutError:
                        await connection.fetchval("SELECT 1")
                raise ConnectionError("PostgreSQL listener connection closed")
            except asyncio.CancelledError:
                raise
            except Exception:
                self.connected = False
                logger.warning(
                    "SSE listener disconnected; retrying in %.1fs", backoff, exc_info=True
                )
                try:
                    await asyncio.sleep(backoff)
                except asyncio.CancelledError:
                    raise
                backoff = min(backoff * 2, 30.0)
            finally:
                self.connected = False
                connection = self._connection
                self._connection = None
                if connection is not None and not connection.is_closed():
                    with contextlib.suppress(Exception):
                        await connection.remove_listener(NOTIFY_CHANNEL, self._on_notify)
                    await connection.close()

    def _on_notify(
        self,
        _connection: asyncpg.Connection | None,
        _pid: int,
        _channel: str,
        payload: str,
    ) -> None:
        try:
            parsed = json.loads(payload)
            event_id = int(parsed["id"])
        except (ValueError, KeyError, TypeError):
            logger.warning("Ignoring malformed PostgreSQL notification: %r", payload)
            return
        try:
            self._dispatch_queue.put_nowait(event_id)
        except asyncio.QueueFull:
            # Remember that notifications were coalesced; the dispatch loop will
            # catch up with bulk queries from the last dispatched event id.
            self._dispatch_overflow = True

    def _fanout(self, records: list[EventRecord]) -> None:
        for record in records:
            if record.id <= self._last_dispatched_id:
                continue
            self._last_dispatched_id = record.id
            for subscription in list(self._subscriptions):
                if subscription.scope.matches(record):
                    subscription.offer(record)

    async def _dispatch_loop(self) -> None:
        while True:
            first_id = await self._dispatch_queue.get()
            batch = [first_id]
            try:
                while len(batch) < self._dispatch_batch_size:
                    batch.append(self._dispatch_queue.get_nowait())
            except asyncio.QueueEmpty:
                pass
            try:
                async with self._db.sessionmaker() as session:
                    records = await fetch_events(session, batch)
                self._fanout(records)
                if self._dispatch_overflow:
                    self._dispatch_overflow = False
                    while True:
                        async with self._db.sessionmaker() as session:
                            missed = await fetch_events_after(
                                session,
                                self._last_dispatched_id,
                                limit=self._dispatch_batch_size,
                            )
                        if not missed:
                            break
                        self._fanout(missed)
                        if len(missed) < self._dispatch_batch_size:
                            break
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Failed to dispatch SSE event batch %s", batch[:5])
            finally:
                for _ in batch:
                    self._dispatch_queue.task_done()
