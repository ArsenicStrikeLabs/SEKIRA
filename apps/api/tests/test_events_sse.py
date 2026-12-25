"""SSE hub tests: auth, replay, filtering, heartbeat, resync, isolation."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable, Coroutine
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import pyotp
import pytest
from sekira_core.events import EventEnvelope, EventType
from sqlalchemy import text

from sekira.config import Settings
from sekira.db import Database
from sekira.events.broadcaster import OVERFLOW, EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.service import EventRecord, publish_event
from sekira.main import create_app
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}


async def wait_broadcaster(app: Any, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if app.state.broadcaster.connected:
            return
        await asyncio.sleep(0.025)
    raise AssertionError("SSE broadcaster did not connect to PostgreSQL")


async def _login(client: httpx.AsyncClient, account: CreatedUser) -> None:
    response = await client.post(
        "/api/v1/auth/login",
        headers={"origin": "http://testserver"},
        json={
            "email": account.user.email,
            "password": "correct-horse-battery",
            "totp_code": pyotp.TOTP(account.totp_secret).now(),
        },
    )
    assert response.status_code == 200


async def _next_sse_frame(
    lines: AsyncIterator[str], timeout: float = 5.0
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (event, data, id, comment) for the next complete SSE frame."""

    async def _read() -> tuple[str | None, str | None, str | None, str | None]:
        event = data = event_id = comment = None
        async for line in lines:
            if line == "":
                if event is not None or data is not None:
                    return event, data, event_id, comment
                # Skip immediate/periodic ping comment frames.
                comment = None
                continue
            if line.startswith(":"):
                comment = line[1:].strip()
            elif line.startswith("event: "):
                event = line[len("event: ") :]
            elif line.startswith("data: "):
                data = line[len("data: ") :]
            elif line.startswith("id: "):
                event_id = line[len("id: ") :]
            elif line.startswith("retry: "):
                pass
        raise AssertionError("stream ended before a complete frame")

    return await asyncio.wait_for(_read(), timeout=timeout)


async def _publish(
    database: Database,
    event_type: EventType,
    data: dict[str, Any],
    *,
    engagement_id: Any = None,
    run_id: Any = None,
) -> EventRecord:
    async with database.sessionmaker() as session:
        record = await publish_event(
            session,
            event_type,
            data,
            engagement_id=engagement_id,
            run_id=run_id,
        )
        await session.commit()
        return record


async def _create_engagement(database: Database, engagement_id: Any) -> None:
    async with database.sessionmaker() as session:
        await session.execute(
            text("INSERT INTO engagements (id, name) VALUES (:id, :name)"),
            {"id": engagement_id, "name": f"engagement-{engagement_id}"},
        )
        await session.commit()


@pytest.mark.asyncio
async def test_sse_requires_authentication_and_valid_filters(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    assert (await api_client.get("/api/v1/me/stream")).status_code == 401
    account = await create_account()
    await _login(api_client, account)
    invalid_types = await api_client.get("/api/v1/me/stream?types=nope")
    assert invalid_types.status_code == 422
    assert invalid_types.json()["error"]["code"] == "validation_error"
    invalid_id = await api_client.get(
        "/api/v1/me/stream", headers={"last-event-id": "not-a-number"}
    )
    assert invalid_id.status_code == 400


@pytest.mark.asyncio
async def test_me_stream_replays_filtered_events(
    live_server: tuple[str, Any],
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    base_url, app = live_server
    await wait_broadcaster(app)
    account = await create_account()

    global_killswitch = await _publish(
        database, EventType.SYSTEM_KILLSWITCH, {"scope": "engagement", "target_id": "x"}
    )
    await _publish(database, EventType.LOG, {"message": "not requested"})
    second = await _publish(
        database, EventType.SYSTEM_KILLSWITCH, {"scope": "run", "target_id": "y"}
    )
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as client:
        await _login(client, account)
        async with client.stream(
            "GET",
            "/api/v1/me/stream?types=system.killswitch",
            headers={"last-event-id": str(global_killswitch.id)},
        ) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            event, data, event_id, _ = await _next_sse_frame(response.aiter_lines())
            assert event == "system.killswitch"
            assert event_id == str(second.id)
            envelope = json.loads(data or "{}")
            assert envelope["v"] == 1
            assert envelope["type"] == "system.killswitch"
            assert envelope["engagement_id"] is None
            assert envelope["data"]["scope"] == "run"
            assert envelope["ts"].endswith("Z")


@pytest.mark.asyncio
async def test_engagement_stream_replay_is_isolated(
    live_server: tuple[str, Any],
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    base_url, app = live_server
    await wait_broadcaster(app)
    account = await create_account()
    engagement_a = uuid4()
    engagement_b = uuid4()

    await _create_engagement(database, engagement_a)
    a1 = await _publish(
        database, EventType.LOG, {"message": "a1", "attrs": {"n": 1}}, engagement_id=engagement_a
    )
    await _publish(database, EventType.LOG, {"message": "b"}, engagement_id=engagement_b)
    a2 = await _publish(
        database,
        EventType.LOG,
        {"message": "a2", "attrs": {"n": 2}},
        engagement_id=engagement_a,
        run_id=uuid4(),
    )
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as client:
        await _login(client, account)
        async with client.stream(
            "GET",
            f"/api/v1/engagements/{engagement_a}/stream",
            headers={"last-event-id": str(a1.id - 1)},
        ) as response:
            assert response.status_code == 200
            lines = response.aiter_lines()
            first = await _next_sse_frame(lines)
            second = await _next_sse_frame(lines)
            assert first[0] == "log" and first[2] == str(a1.id)
            assert second[0] == "log" and second[2] == str(a2.id)
            assert json.loads(second[1] or "{}")["data"]["attrs"]["n"] == 2
            with pytest.raises(TimeoutError):
                await _next_sse_frame(lines, timeout=0.5)


@pytest.mark.asyncio
async def test_live_engagement_fanout_is_isolated(
    live_server: tuple[str, Any],
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    base_url, app = live_server
    await wait_broadcaster(app)
    account = await create_account()
    engagement_a = uuid4()
    engagement_b = uuid4()
    await _create_engagement(database, engagement_a)
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as client:
        await _login(client, account)
        async with client.stream("GET", f"/api/v1/engagements/{engagement_a}/stream") as response:
            assert response.status_code == 200
            lines = response.aiter_lines()
            # Give the server-side generator time to subscribe before publishing.
            await asyncio.sleep(0.25)
            await _publish(database, EventType.LOG, {"message": "b"}, engagement_id=engagement_b)
            a = await _publish(
                database, EventType.LOG, {"message": "a1"}, engagement_id=engagement_a
            )
            event, data, event_id, _ = await _next_sse_frame(lines)
            assert event == "log"
            assert event_id == str(a.id)
            assert json.loads(data or "{}")["engagement_id"] == str(engagement_a)
            a2 = await _publish(
                database, EventType.LOG, {"message": "a2"}, engagement_id=engagement_a
            )
            event2, _data2, event_id2, _ = await _next_sse_frame(lines)
            assert event_id2 == str(a2.id)
            with pytest.raises(TimeoutError):
                await _next_sse_frame(lines, timeout=0.5)


@pytest.mark.asyncio
async def test_replay_window_exceeded_emits_resync(
    settings: Settings,
    database: Database,
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    narrow = settings.model_copy(update={"sse_replay_limit": 2})
    application = create_app(narrow)
    base_url, app = await live_server_factory(application)
    await wait_broadcaster(app)
    account = await create_account()
    engagement_id = uuid4()
    await _create_engagement(database, engagement_id)
    first = await _publish(
        database, EventType.LOG, {"message": "first"}, engagement_id=engagement_id
    )
    for index in range(1, 4):
        await _publish(
            database, EventType.LOG, {"message": f"event {index}"}, engagement_id=engagement_id
        )
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as client:
        await _login(client, account)
        async with client.stream(
            "GET",
            f"/api/v1/engagements/{engagement_id}/stream",
            headers={"last-event-id": str(first.id - 1)},
        ) as response:
            assert response.status_code == 200
            event, data, event_id, _ = await _next_sse_frame(response.aiter_lines())
            assert event == "resync"
            assert event_id is None
            assert json.loads(data or "{}") == {"reason": "replay_window_exceeded"}


@pytest.mark.asyncio
async def test_heartbeat_is_emitted_on_idle_stream(
    settings: Settings,
    database: Database,
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    fast_heartbeat = settings.model_copy(update={"sse_heartbeat_seconds": 1})
    application = create_app(fast_heartbeat)
    base_url, app = await live_server_factory(application)
    await wait_broadcaster(app)
    account = await create_account()
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as client:
        await _login(client, account)
        async with client.stream("GET", "/api/v1/me/stream") as response:
            assert response.status_code == 200
            async for line in response.aiter_lines():
                if line.startswith(":"):
                    assert "ping" in line
                    break
            else:  # pragma: no cover
                raise AssertionError("heartbeat comment not received")


@pytest.mark.asyncio
async def test_mutations_notify_every_authenticated_role(
    live_server: tuple[str, Any],
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    base_url, app = live_server
    await wait_broadcaster(app)
    admin = await create_account(email="admin@example.com", roles=["admin"])
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    async with (
        httpx.AsyncClient(
            base_url=base_url, headers={"origin": "http://testserver"}
        ) as admin_client,
        httpx.AsyncClient(
            base_url=base_url, headers={"origin": "http://testserver"}
        ) as viewer_client,
    ):
        await _login(admin_client, admin)
        await _login(viewer_client, viewer)
        async with viewer_client.stream("GET", "/api/v1/me/stream") as response:
            assert response.status_code == 200
            lines = response.aiter_lines()
            await asyncio.sleep(0.25)
            created = await admin_client.post(
                "/api/v1/engagements", json={"name": "Realtime engagement"}
            )
            assert created.status_code == 201
            event, data, _event_id, _ = await _next_sse_frame(lines)
            assert event == "resource.changed"
            payload = json.loads(data or "{}")
            assert payload["engagement_id"] is None
            assert payload["data"] == {
                "resource": "engagements",
                "action": "create",
                "resource_id": None,
            }


@pytest.mark.asyncio
async def test_resource_changed_is_engagement_scoped_and_anonymized(
    live_server: tuple[str, Any],
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    base_url, app = live_server
    await wait_broadcaster(app)
    admin = await create_account(email="rc-admin@example.com", roles=["admin"])
    operator = await create_account(email="rc-operator@example.com", roles=["operator"])
    viewer = await create_account(email="rc-viewer@example.com", roles=["viewer"])
    async with (
        httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as admin_client,
        httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as operator_client,
        httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as viewer_client,
    ):
        await _login(admin_client, admin)
        await _login(operator_client, operator)
        await _login(viewer_client, viewer)
        created = await admin_client.post(
            "/api/v1/engagements", headers=ORIGIN, json={"name": "ACL Engagement"}
        )
        assert created.status_code == 201, created.text
        engagement_id = created.json()["id"]
        member = await admin_client.post(
            f"/api/v1/engagements/{engagement_id}/members",
            headers=ORIGIN,
            json={"email": operator.user.email, "role": "member"},
        )
        assert member.status_code in {200, 201}, member.text

        async with operator_client.stream("GET", "/api/v1/me/stream") as operator_stream:
            assert operator_stream.status_code == 200
            operator_lines = operator_stream.aiter_lines()
            await asyncio.sleep(0.25)
            company = await admin_client.post(
                f"/api/v1/engagements/{engagement_id}/companies",
                headers=ORIGIN,
                json={"name": "Scoped Company"},
            )
            assert company.status_code == 201, company.text
            payload: dict[str, Any] | None = None
            # Earlier mutations (e.g. adding the member) may still be in flight
            # on the broadcaster; skip them until the companies invalidation.
            for _ in range(5):
                event, data, _, _ = await _next_sse_frame(operator_lines)
                assert event == "resource.changed"
                candidate = json.loads(data or "{}")
                if candidate["data"]["resource"] == "engagements/companies":
                    payload = candidate
                    break
            assert payload is not None
            assert payload["engagement_id"] == engagement_id
            assert payload["data"]["action"] == "create"

            async with viewer_client.stream("GET", "/api/v1/me/stream") as viewer_stream:
                assert viewer_stream.status_code == 200
                viewer_lines = viewer_stream.aiter_lines()
                await asyncio.sleep(0.25)
                # A non-member never receives engagement-scoped invalidations.
                scoped_again = await admin_client.post(
                    f"/api/v1/engagements/{engagement_id}/companies",
                    headers=ORIGIN,
                    json={"name": "Scoped Company Two"},
                )
                assert scoped_again.status_code == 201, scoped_again.text
                created_user = await admin_client.post(
                    "/api/v1/users",
                    headers=ORIGIN,
                    json={
                        "email": "rc-new-viewer@example.com",
                        "nickname": "RCNewViewer",
                        "password": "another-long-password",
                        "roles": ["viewer"],
                    },
                )
                assert created_user.status_code == 201, created_user.text
                viewer_payload: dict[str, Any] | None = None
                for _ in range(5):
                    viewer_event, viewer_data, _, _ = await _next_sse_frame(viewer_lines)
                    assert viewer_event == "resource.changed"
                    candidate = json.loads(viewer_data or "{}")
                    assert candidate["engagement_id"] != engagement_id
                    if candidate["data"]["resource"] == "users":
                        viewer_payload = candidate
                        break
                assert viewer_payload is not None
                assert viewer_payload["engagement_id"] is None
                assert viewer_payload["data"] == {
                    "resource": "users",
                    "action": "create",
                    "resource_id": None,
                }


@pytest.mark.asyncio
async def test_overflow_closes_slow_subscription(database: Database, settings: Settings) -> None:
    broadcaster = EventBroadcaster(database, settings, queue_size=2)
    scope = StreamScope(engagement_id=uuid4())
    subscription = broadcaster.subscribe(scope)
    now = datetime.now(UTC)
    for index in range(3):
        envelope = EventEnvelope(type=EventType.LOG, ts=now, data={"n": index})
        subscription.offer(
            EventRecord(
                id=index + 1,
                engagement_id=scope.engagement_id,
                run_id=None,
                type=EventType.LOG,
                data={"n": index},
                created_at=now,
                envelope=envelope,
            )
        )
    assert subscription.queue.qsize() == 2
    items = [subscription.queue.get_nowait() for _ in range(2)]
    assert OVERFLOW in items
    assert subscription.queue.empty()
