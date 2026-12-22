"""Regression tests for authentication, access, and security hardening."""

from __future__ import annotations

import asyncio
import itertools
import json
from collections.abc import AsyncIterator, Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import asyncpg
import httpx
import pyotp
import pytest
from sekira_core.events import EventType
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from sekira import auth as auth_module
from sekira.auth import _decode_session_token, _encode_session_token
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.service import publish_event
from sekira.main import create_app
from sekira.maintenance import run_event_maintenance
from sekira.security import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    totp_key_id,
)
from sekira.users import CreatedUser, reencrypt_totp_secrets

ORIGIN = {"origin": "http://testserver"}


def _code(secret: str, offset: int = 0) -> str:
    return pyotp.TOTP(secret).at(datetime.now(UTC) + timedelta(seconds=30 * offset))


async def _login(
    client: httpx.AsyncClient,
    account: CreatedUser,
    *,
    password: str = "correct-horse-battery",
    totp_code: str | None = None,
    offset: int = 0,
) -> httpx.Response:
    return await client.post(
        "/api/v1/auth/login",
        headers=ORIGIN,
        json={
            "email": account.user.email,
            "password": password,
            "totp_code": totp_code or _code(account.totp_secret, offset),
        },
    )


async def _login_admin(client: httpx.AsyncClient, account: CreatedUser, *, offset: int = 0) -> None:
    response = await _login(client, account, offset=offset)
    assert response.status_code == 200, response.text


async def _create_engagement(database: Database, engagement_id: Any, member_id: Any = None) -> None:
    async with database.sessionmaker() as session:
        await session.execute(
            text("INSERT INTO engagements (id, name) VALUES (:id, :name)"),
            {"id": engagement_id, "name": f"engagement-{engagement_id}"},
        )
        if member_id is not None:
            await session.execute(
                text("INSERT INTO engagement_members (engagement_id, user_id) VALUES (:eid, :uid)"),
                {"eid": engagement_id, "uid": member_id},
            )
        await session.commit()


async def _publish(
    database: Database,
    event_type: EventType,
    data: dict[str, Any],
    *,
    engagement_id: Any = None,
) -> Any:
    async with database.sessionmaker() as session:
        record = await publish_event(session, event_type, data, engagement_id=engagement_id)
        await session.commit()
        return record


async def _next_sse_frame(
    lines: AsyncIterator[str], timeout: float = 3.0
) -> tuple[str | None, str | None, str | None, str | None]:
    async def _read() -> tuple[str | None, str | None, str | None, str | None]:
        event = data = event_id = comment = None
        async for line in lines:
            if line == "":
                if event is not None or data is not None or comment is not None:
                    return event, data, event_id, comment
                continue
            if line.startswith(":"):
                comment = line[1:].strip()
            elif line.startswith("event: "):
                event = line[len("event: ") :]
            elif line.startswith("data: "):
                data = line[len("data: ") :]
            elif line.startswith("id: "):
                event_id = line[len("id: ") :]
        raise AssertionError("stream ended before complete frame")

    return await asyncio.wait_for(_read(), timeout=timeout)


async def _next_event_frame(
    lines: AsyncIterator[str], timeout: float = 3.0
) -> tuple[str | None, str | None, str | None]:
    while True:
        event, data, event_id, comment = await _next_sse_frame(lines, timeout=timeout)
        if comment is not None and event is None and data is None:
            continue
        return event, data, event_id


@pytest.mark.asyncio
async def test_login_rate_limit_blocks_before_argon_and_recovers(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
) -> None:
    account = await create_account()
    calls = 0
    real_verify = auth_module.verify_password

    def counting_verify(password: str, password_hash: str) -> bool:
        nonlocal calls
        calls += 1
        return real_verify(password, password_hash)

    monkeypatch.setattr(auth_module, "verify_password", counting_verify)
    for _ in range(settings.login_max_failures):
        response = await _login(api_client, account, password="wrong-password-123")
        assert response.status_code == 401
    assert calls == settings.login_max_failures

    limited = await _login(api_client, account, password="wrong-password-123")
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert limited.headers["retry-after"].isdigit()
    assert calls == settings.login_max_failures

    # Even the correct password is throttled until the window clears.
    assert (await _login(api_client, account)).status_code == 429


@pytest.mark.asyncio
async def test_totp_replay_and_malformed_codes_are_rejected(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account()
    code = _code(account.totp_secret)
    assert (await _login(api_client, account, totp_code=code)).status_code == 200
    replay = await _login(api_client, account, totp_code=code)
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "invalid_credentials"

    fullwidth = "".join(chr(code) for code in (0xFF13, 0xFF13, 0xFF10, 0xFF13, 0xFF16, 0xFF13))
    for weird in ["330 363", "  330363  ", "330\t363", "330-363", fullwidth]:
        response = await _login(api_client, account, totp_code=weird)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.asyncio
async def test_parallel_refresh_and_logout_are_atomic(
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    settings: Settings,
    database: Database,
) -> None:
    account = await create_account()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers=ORIGIN,
    ) as client:
        await _login_admin(client, account)
        token = client.cookies.get(settings.session_cookie_name)
    assert token

    async def refresh_once() -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"cookie": f"{settings.session_cookie_name}={token}", **ORIGIN},
        ) as client:
            return (await client.post("/api/v1/auth/refresh")).status_code

    statuses = await asyncio.gather(*(refresh_once() for _ in range(6)))
    assert sorted(statuses) == [200, 401, 401, 401, 401, 401]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"cookie": f"{settings.session_cookie_name}={token}", **ORIGIN},
    ) as client:
        assert (await client.post("/api/v1/auth/logout")).status_code == 204

    for index in range(4):
        fresh = await create_account(email=f"race{index}@example.com")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers=ORIGIN,
        ) as client:
            await _login_admin(client, fresh)
            current = client.cookies.get(settings.session_cookie_name)
        assert current

        async def do_logout(token_value: str = current or "") -> int:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"cookie": f"{settings.session_cookie_name}={token_value}", **ORIGIN},
            ) as c:
                return (await c.post("/api/v1/auth/logout")).status_code

        async def do_refresh(token_value: str = current or "") -> int:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
                headers={"cookie": f"{settings.session_cookie_name}={token_value}", **ORIGIN},
            ) as c:
                return (await c.post("/api/v1/auth/refresh")).status_code

        pair = await asyncio.gather(do_logout(), do_refresh())
        assert 500 not in pair
        assert all(status in {200, 204, 401} for status in pair)
    async with database.sessionmaker() as session:
        assert (await session.execute(text("SELECT count(*) FROM sessions"))).scalar_one() == 0


@pytest.mark.asyncio
async def test_absolute_session_lifetime_is_enforced(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    database: Database,
) -> None:
    account = await create_account()
    await _login_admin(api_client, account)
    async with database.sessionmaker() as session:
        await session.execute(
            text(
                "UPDATE sessions SET created_at = now() - interval '60 days', "
                "expires_at = now() + interval '1 hour'"
            )
        )
        await session.commit()
    assert (await api_client.get("/api/v1/me")).status_code == 401
    assert (await api_client.post("/api/v1/auth/refresh")).status_code == 401


@pytest.mark.asyncio
async def test_origin_guard_requires_allowlisted_origin_and_body_limit(
    app: Any,
    settings: Settings,
) -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        no_origin = await client.post(
            "/api/v1/auth/login",
            json={"email": "a@example.com", "password": "x", "totp_code": "123456"},
        )
        assert no_origin.status_code == 403
        assert no_origin.json()["error"]["code"] == "csrf_origin_denied"

        spoofed = await client.post(
            "/api/v1/auth/login",
            headers={"host": "evil.example", "origin": "https://evil.example"},
            json={"email": "a@example.com", "password": "x", "totp_code": "123456"},
        )
        assert spoofed.status_code == 403

        null_origin = await client.post(
            "/api/v1/auth/login",
            headers={"origin": "null"},
            json={"email": "a@example.com", "password": "x", "totp_code": "123456"},
        )
        assert null_origin.status_code == 403

    small = settings.model_copy(update={"max_request_body_bytes": 64})
    application = create_app(small)
    async with (
        application.router.lifespan_context(application),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://testserver",
            headers=ORIGIN,
        ) as client,
    ):
        big = await client.post(
            "/api/v1/auth/login",
            content=json.dumps(
                {"email": "a@example.com", "password": "x" * 200, "totp_code": "123456"}
            ),
        )
        assert big.status_code == 413
        assert big.json()["error"]["code"] == "payload_too_large"


@pytest.mark.asyncio
async def test_readiness_requires_auth_and_caches_probes(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sekira.api.routes import health as health_routes

    assert (await api_client.get("/api/v1/health/ready")).status_code == 401
    account = await create_account()
    await _login_admin(api_client, account)

    calls = 0

    async def counting_readiness(settings: Settings, database: Database) -> dict[str, str]:
        nonlocal calls
        calls += 1
        return {"database": "ok", "redis": "ok", "minio": "ok", "openbao": "ok"}

    monkeypatch.setattr(health_routes, "collect_readiness", counting_readiness)
    for _ in range(5):
        response = await api_client.get("/api/v1/health/ready")
        assert response.status_code == 200
    assert calls == 1


@pytest.mark.asyncio
async def test_concurrent_admin_demotion_keeps_an_active_admin(
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    settings: Settings,
) -> None:
    admin_a = await create_account(email="admin-a@example.com", roles=["admin"])
    admin_b = await create_account(email="admin-b@example.com", roles=["admin"])
    tokens: dict[str, str] = {}
    for label, account in (("a", admin_a), ("b", admin_b)):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers=ORIGIN,
        ) as client:
            await _login_admin(client, account)
            tokens[label] = client.cookies.get(settings.session_cookie_name) or ""

    async def demote(token: str, target: Any) -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"cookie": f"{settings.session_cookie_name}={token}", **ORIGIN},
        ) as client:
            return (
                await client.patch(f"/api/v1/users/{target.user.id}", json={"roles": ["viewer"]})
            ).status_code

    results = await asyncio.gather(
        demote(tokens["a"], admin_b),
        demote(tokens["b"], admin_a),
    )
    assert sorted(results) == [200, 409]
    async with database.sessionmaker() as session:
        admins = (
            await session.execute(
                text(
                    """
                    SELECT count(DISTINCT u.id) FROM users u
                    JOIN user_roles ur ON ur.user_id = u.id
                    JOIN roles r ON r.id = ur.role_id
                    WHERE u.is_active AND r.name = 'admin'
                    """
                )
            )
        ).scalar_one()
        assert admins == 1
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO users (email, password_hash, totp_secret_enc) "
                    "VALUES ('roleless@example.com', 'x', 'y')"
                )
            )
            await session.commit()
        await session.rollback()


@pytest.mark.asyncio
async def test_engagement_stream_acl_and_me_stream_scope(
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    viewer_2 = await create_account(email="viewer2@example.com", roles=["viewer"])
    engagement = uuid4()
    engagement_other = uuid4()
    await _create_engagement(database, engagement)
    await _create_engagement(database, engagement_other, member_id=viewer_2.user.id)
    application = create_app(
        settings.model_copy(update={"sse_revalidate_seconds": 0.2, "sse_heartbeat_seconds": 30})
    )
    base_url, app = await live_server_factory(application)
    for _ in range(200):
        if app.state.broadcaster.connected:
            break
        await asyncio.sleep(0.025)
    async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as client:
        await _login_admin(client, viewer)
        async with client.stream("GET", f"/api/v1/engagements/{engagement}/stream") as denied:
            assert denied.status_code == 403
        async with client.stream("GET", f"/api/v1/engagements/{uuid4()}/stream") as missing:
            assert missing.status_code == 404

        # Global /me stream: no LOG events, and engagement killswitch only for members.
        async with client.stream("GET", "/api/v1/me/stream") as stream:
            assert stream.status_code == 200
            lines = stream.aiter_lines()
            await asyncio.sleep(0.2)
            await _publish(database, EventType.LOG, {"message": "global log"})
            await _publish(
                database, EventType.SYSTEM_KILLSWITCH, {"scope": "global", "target_id": None}
            )
            await _publish(
                database,
                EventType.SYSTEM_KILLSWITCH,
                {"scope": "engagement", "target_id": str(engagement_other)},
                engagement_id=engagement_other,
            )
            with pytest.raises((TimeoutError, AssertionError)):
                await _next_event_frame(lines, timeout=0.7)

        # A member receives their engagement-scoped killswitch notification.
        async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as member_client:
            await _login_admin(member_client, viewer_2)
            async with member_client.stream("GET", "/api/v1/me/stream") as stream:
                assert stream.status_code == 200
                lines = stream.aiter_lines()
                await asyncio.sleep(0.2)
                record = await _publish(
                    database,
                    EventType.SYSTEM_KILLSWITCH,
                    {"scope": "engagement", "target_id": str(engagement_other)},
                    engagement_id=engagement_other,
                )
                event, data, event_id = await _next_event_frame(lines)
                assert event == "system.killswitch"
                assert event_id == str(record.id)
                assert json.loads(data or "{}")["engagement_id"] == str(engagement_other)


@pytest.mark.asyncio
async def test_sse_closes_after_logout_and_enforces_connection_limit(
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account(email="streamer@example.com", roles=["admin"])
    engagement = uuid4()
    await _create_engagement(database, engagement)
    application = create_app(
        settings.model_copy(
            update={
                "sse_revalidate_seconds": 0.2,
                "sse_heartbeat_seconds": 30,
                "sse_max_connections_per_user": 2,
            }
        )
    )
    base_url, app = await live_server_factory(application)
    for _ in range(200):
        if app.state.broadcaster.connected:
            break
        await asyncio.sleep(0.025)
    async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as client:
        await _login_admin(client, account)
        async with client.stream("GET", f"/api/v1/engagements/{engagement}/stream") as stream:
            assert stream.status_code == 200
            lines = stream.aiter_lines()
            await asyncio.sleep(0.2)
            logout_headers = {
                "cookie": (
                    f"{settings.session_cookie_name}="
                    f"{client.cookies.get(settings.session_cookie_name) or ''}"
                ),
                **ORIGIN,
            }
            async with httpx.AsyncClient(base_url=base_url, headers=logout_headers) as other:
                assert (await other.post("/api/v1/auth/logout")).status_code == 204
            await _publish(
                database, EventType.LOG, {"message": "after logout"}, engagement_id=engagement
            )
            stream_task = asyncio.create_task(_next_event_frame(lines, timeout=2.0))
            with pytest.raises(AssertionError):
                await stream_task
            assert len(app.state.broadcaster._subscriptions) == 0

    # Connection limit: use fresh login (new TOTP step is not needed since previous failed).
    async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as client:
        await _login_admin(client, account, offset=1)
        streams = [client.stream("GET", "/api/v1/me/stream") for _ in range(3)]
        contexts = []
        responses = []
        try:
            for cm in streams[:2]:
                response = await cm.__aenter__()
                contexts.append(cm)
                responses.append(response)
                assert response.status_code == 200
            third = await streams[2].__aenter__()
            contexts.append(streams[2])
            assert third.status_code == 429
            assert (await third.aread()) and third.json()["error"]["code"] == "rate_limited"
        finally:
            for cm in reversed(contexts):
                await cm.__aexit__(None, None, None)


@pytest.mark.asyncio
async def test_publish_serializes_commit_order_and_broadcaster_queue_is_bounded(
    database: Database, settings: Settings
) -> None:
    engagement = uuid4()
    await _create_engagement(database, engagement)
    session_a = database.sessionmaker()
    session_b = database.sessionmaker()
    sa = await session_a.__aenter__()
    sb = await session_b.__aenter__()
    try:
        first = await publish_event(
            sa, EventType.LOG, {"message": "first"}, engagement_id=engagement
        )

        async def publish_second() -> Any:
            record = await publish_event(
                sb, EventType.LOG, {"message": "second"}, engagement_id=engagement
            )
            await sb.commit()
            return record

        task = asyncio.create_task(publish_second())
        await asyncio.sleep(0.2)
        assert not task.done()
        await sa.commit()
        second = await asyncio.wait_for(task, timeout=3)
        assert second.id > first.id
    finally:
        await session_a.__aexit__(None, None, None)
        await session_b.__aexit__(None, None, None)

    broadcaster = EventBroadcaster(database, settings)
    assert broadcaster._dispatch_queue.maxsize > 0
    for index in range(2000):
        broadcaster._on_notify(None, 0, "sekira_events", json.dumps({"id": index + 1}))
    assert broadcaster._dispatch_queue.qsize() <= broadcaster._dispatch_queue.maxsize
    assert broadcaster._dispatch_overflow is True


@pytest.mark.asyncio
async def test_database_security_constraints_and_partition_maintenance(
    database: Database,
    settings: Settings,
) -> None:
    settings = settings.model_copy(update={"event_partition_months_ahead": 12})
    months_ahead, _ = await run_event_maintenance(database, settings)
    assert months_ahead == 12

    async with database.sessionmaker() as session:
        pk = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM pg_constraint
                    WHERE conrelid = 'events'::regclass AND contype = 'p'
                    """
                )
            )
        ).scalar_one()
        checks = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM pg_constraint
                    WHERE conrelid = 'events'::regclass AND contype = 'c'
                    """
                )
            )
        ).scalar_one()
        assert pk == 1
        assert checks >= 2

        future_partition = await session.execute(
            text(
                """
                SELECT to_regclass(
                    'public.events_' || to_char(now() + interval '6 months', 'YYYYMM')
                )
                """
            )
        )
        assert future_partition.scalar_one() is not None
        await session.execute(
            text(
                "INSERT INTO events(type, payload, created_at) VALUES "
                "('log', '{\"message\":\"future\"}'::jsonb, now() + interval '6 months')"
            )
        )
        tableoid = (
            await session.execute(
                text(
                    "SELECT tableoid::regclass::text FROM events "
                    "WHERE created_at > now() + interval '5 months' ORDER BY id DESC LIMIT 1"
                )
            )
        ).scalar_one()
        assert tableoid != "events_default"
        await session.rollback()

        # Old partitions can be dropped; current/future partitions remain.
        await session.execute(
            text(
                "CREATE TABLE events_200001 PARTITION OF events "
                "FOR VALUES FROM ('2000-01-01') TO ('2000-02-01')"
            )
        )
        await session.commit()
    async with database.sessionmaker() as session:
        count = (
            await session.execute(
                text("SELECT sekira_drop_expired_event_partitions(:days)"), {"days": 30}
            )
        ).scalar_one()
        await session.commit()
        assert int(count) >= 1
        remaining = (
            await session.execute(text("SELECT to_regclass('public.events_200001')"))
        ).scalar_one()
        assert remaining is None

    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO events(type, payload) VALUES ('totally.unknown', '[1,2,3]'::jsonb)"
                )
            )
        await session.rollback()
        with pytest.raises(DBAPIError):
            await session.execute(
                text("INSERT INTO events(type, payload) VALUES ('log', '[1,2,3]'::jsonb)")
            )
        await session.rollback()
        with pytest.raises(DBAPIError):
            await session.execute(text("TRUNCATE TABLE events"))
        await session.rollback()

        with pytest.raises(AppError, match="payload failed validation"):
            await publish_event(session, EventType.LOG, {"n": float("nan")})
        with pytest.raises(AppError, match="payload failed validation"):
            await publish_event(session, EventType.LOG, {"arbitrary": "value"})
        await session.rollback()

    # Runtime role cannot truncate, disable triggers, drop triggers or drop tables.
    parsed = make_url(settings.database_url)
    dsn = parsed.set(drivername="postgresql").render_as_string(hide_password=False)
    connection = await asyncpg.connect(dsn)
    try:
        for statement in (
            "TRUNCATE TABLE events",
            "ALTER TABLE events DISABLE TRIGGER events_append_only",
            "DROP TRIGGER events_append_only ON events",
            "DROP TABLE events CASCADE",
        ):
            transaction = connection.transaction()
            await transaction.start()
            await connection.execute("SET LOCAL ROLE sekira_app")
            with pytest.raises(asyncpg.PostgresError):
                await connection.execute(statement)
            await transaction.rollback()
        owners = await connection.fetch(
            "SELECT tablename, tableowner FROM pg_tables "
            "WHERE schemaname='public' AND tablename IN "
            "('events','users','sessions','attack_techniques','audit_logs')"
        )
        assert owners
        assert {row["tableowner"] for row in owners} != {"sekira_app"}
    finally:
        await connection.close()

    # created_at uses clock_timestamp(), not transaction start time.
    async with database.sessionmaker() as session:
        await session.execute(text("SELECT pg_sleep(0.25)"))
        inserted = (
            await session.execute(
                text(
                    "INSERT INTO events(type, payload) VALUES "
                    "('log', '{\"message\":\"clock\"}'::jsonb) "
                    "RETURNING created_at, clock_timestamp() AS inserted_at"
                )
            )
        ).one()
        await session.rollback()
        assert abs((inserted.inserted_at - inserted.created_at).total_seconds()) < 0.1


@pytest.mark.asyncio
async def test_audit_log_records_auth_and_user_actions(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    database: Database,
) -> None:
    admin = await create_account(email="auditor-admin@example.com", roles=["admin"])
    target = await create_account(email="target@example.com", roles=["viewer"])
    await _login_admin(api_client, admin)
    assert (await api_client.post("/api/v1/auth/refresh")).status_code == 200
    assert (
        await api_client.patch(f"/api/v1/users/{target.user.id}", json={"is_active": False})
    ).status_code == 200
    assert (await api_client.post("/api/v1/auth/logout")).status_code == 204

    async with database.sessionmaker() as session:
        rows = list(
            (
                await session.execute(
                    text("SELECT action, prev_hash, hash FROM audit_logs ORDER BY id")
                )
            ).all()
        )
        actions = [row.action for row in rows]
        assert "auth.login" in actions
        assert "auth.refresh" in actions
        assert "users.update" in actions
        assert "auth.logout" in actions
        assert rows[0].prev_hash == ""
        for previous, current in itertools.pairwise(rows):
            assert current.prev_hash == previous.hash
        assert all(len(row.hash) == 64 for row in rows)


@pytest.mark.asyncio
async def test_config_secret_separation_and_key_rotation(
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    settings: Settings,
) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            secret_key="change-me-dev-only-secret-key-0123456789abcdef0123456789abcdef",
            totp_encryption_key="p" * 40,
            session_cookie_secure=True,
            trusted_origins="https://sekira.example",
        )
    with pytest.raises(ValidationError):
        Settings(secret_key="s" * 40, totp_encryption_key="s" * 40)

    token_key = "j" * 40
    totp_key = "t" * 40
    token = _encode_session_token(
        Settings(secret_key=token_key, totp_encryption_key=totp_key),
        user_id=uuid4(),
        session_id=uuid4(),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    assert _decode_session_token(
        Settings(secret_key=token_key, totp_encryption_key=totp_key), token
    )
    assert _decode_session_token(
        Settings(
            secret_key="k" * 40,
            jwt_previous_secret_keys=token_key,
            totp_encryption_key=totp_key,
        ),
        token,
    )

    secret = "JBSWY3DPEHPK3PXP"
    ciphertext = encrypt_totp_secret(secret, totp_key)
    assert decrypt_totp_secret(ciphertext, totp_key) == secret
    with pytest.raises(ValueError):
        decrypt_totp_secret(ciphertext, token_key)

    old_key = settings.totp_encryption_key
    new_key = "n" * 40
    rotated = Settings(
        secret_key=token_key,
        totp_encryption_key=new_key,
        totp_encryption_previous_keys=old_key,
    )
    encrypted_old = encrypt_totp_secret(secret, old_key)
    assert (
        decrypt_totp_secret(
            encrypted_old,
            rotated.totp_encryption_key,
            previous_keys=rotated.totp_keyring[1:],
        )
        == secret
    )
    rotated_account = await create_account(email="rotate@example.com")
    async with database.sessionmaker() as session:
        updated = await reencrypt_totp_secrets(session, rotated)
        await session.commit()
        assert updated >= 1
        stored = (
            await session.execute(
                text("SELECT totp_secret_enc FROM users WHERE email = 'rotate@example.com'")
            )
        ).scalar_one()
        assert stored.startswith(f"v1:{totp_key_id(new_key)}:")
        assert decrypt_totp_secret(stored, new_key) == rotated_account.totp_secret
        with pytest.raises(ValueError):
            decrypt_totp_secret(stored, old_key)


@pytest.mark.asyncio
async def test_api_rate_limit_and_bulk_event_fetch(settings: Settings, database: Database) -> None:
    application = create_app(
        settings.model_copy(
            update={"api_rate_limit_requests": 2, "api_rate_limit_window_seconds": 60}
        )
    )
    async with (
        application.router.lifespan_context(application),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application), base_url="http://testserver"
        ) as client,
    ):
        assert (await client.get("/api/v1/health/live")).status_code == 200
        assert (await client.get("/api/v1/health/live")).status_code == 200
        limited = await client.get("/api/v1/health/live")
        assert limited.status_code == 429
        assert limited.json()["error"]["code"] == "rate_limited"
        assert limited.headers["retry-after"].isdigit()

    engagement = uuid4()
    await _create_engagement(database, engagement)
    first = await _publish(database, EventType.LOG, {"message": "one"}, engagement_id=engagement)
    second = await _publish(database, EventType.LOG, {"message": "two"}, engagement_id=engagement)
    from sekira.events.service import fetch_events

    async with database.sessionmaker() as session:
        records = await fetch_events(session, [second.id, first.id])
    assert [record.id for record in records] == [first.id, second.id]


@pytest.mark.asyncio
async def test_sse_closes_when_roles_change(
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account(email="demoted@example.com", roles=["admin"])
    engagement = uuid4()
    await _create_engagement(database, engagement)
    application = create_app(
        settings.model_copy(update={"sse_revalidate_seconds": 0.2, "sse_heartbeat_seconds": 30})
    )
    base_url, app = await live_server_factory(application)
    for _ in range(200):
        if app.state.broadcaster.connected:
            break
        await asyncio.sleep(0.025)
    async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as client:
        await _login_admin(client, account)
        async with client.stream("GET", f"/api/v1/engagements/{engagement}/stream") as stream:
            assert stream.status_code == 200
            lines = stream.aiter_lines()
            await asyncio.sleep(0.2)
            async with database.sessionmaker() as session:
                await session.execute(
                    text("DELETE FROM user_roles WHERE user_id = :uid"),
                    {"uid": account.user.id},
                )
                await session.execute(
                    text(
                        "INSERT INTO user_roles (user_id, role_id) "
                        "SELECT :uid, id FROM roles WHERE name = 'viewer'"
                    ),
                    {"uid": account.user.id},
                )
                await session.commit()
            await _publish(
                database, EventType.LOG, {"message": "after role change"}, engagement_id=engagement
            )
            with pytest.raises(AssertionError):
                await _next_event_frame(lines, timeout=2.0)


@pytest.mark.asyncio
async def test_audit_log_records_sse_connections(
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account(email="sse-audit@example.com", roles=["viewer"])
    application = create_app(settings)
    base_url, app = await live_server_factory(application)
    for _ in range(200):
        if app.state.broadcaster.connected:
            break
        await asyncio.sleep(0.025)
    async with httpx.AsyncClient(base_url=base_url, headers=ORIGIN) as client:
        await _login_admin(client, account)
        async with client.stream("GET", "/api/v1/me/stream") as stream:
            assert stream.status_code == 200
            await asyncio.sleep(0.1)
    async with database.sessionmaker() as session:
        count = (
            await session.execute(
                text("SELECT count(*) FROM audit_logs WHERE action = 'sse.connect'")
            )
        ).scalar_one()
        assert int(count) >= 1


@pytest.mark.asyncio
async def test_chunked_body_limit_and_oversized_audit_subject(
    app: Any,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    from sekira.body_limit import BodyLimitMiddleware

    limited = BodyLimitMiddleware(
        app,
        max_body_size=settings.model_copy(
            update={"max_request_body_bytes": 64}
        ).max_request_body_bytes,
    )
    received_messages = [
        {"type": "http.request", "body": b"x" * 50, "more_body": True},
        {"type": "http.request", "body": b"x" * 50, "more_body": False},
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if received_messages:
            return received_messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "raw_path": b"/api/v1/auth/login",
        "query_string": b"",
        "headers": [
            (b"origin", b"http://testserver"),
            (b"transfer-encoding", b"chunked"),
            (b"content-type", b"application/json"),
        ],
        "scheme": "http",
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 1234),
        "http_version": "1.1",
    }
    await limited(scope, receive, send)
    assert sent[0]["status"] == 413
    assert b"payload_too_large" in sent[1]["body"]

    long_email = f"{'a' * 64}@{'b' * 60}.example"
    account = await create_account(email="short@example.com")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers=ORIGIN,
    ) as client:
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "email": long_email,
                "password": "wrong-password-123",
                "totp_code": "123456",
            },
        )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_credentials"
    assert account.user.email == "short@example.com"


@pytest.mark.asyncio
async def test_runtime_role_bootstrap_works_on_upgraded_volume(
    settings: Settings,
) -> None:
    from sekira.role_bootstrap import ensure_runtime_role

    password = "runtime-role-bootstrap-password"
    await ensure_runtime_role(settings.database_url, password)
    parsed = make_url(settings.database_url)
    app_url = parsed.set(
        drivername="postgresql", username="sekira_app", password=password
    ).render_as_string(hide_password=False)
    connection = await asyncpg.connect(app_url)
    try:
        assert await connection.fetchval("SELECT 1") == 1
    finally:
        await connection.close()
