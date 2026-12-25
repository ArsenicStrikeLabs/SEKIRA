"""Shared fixtures for API integration tests (real PostgreSQL 16)."""

from __future__ import annotations

import os

# Ensure the test environment is configured even when this directory is the
# pytest root (e.g. ``pytest apps/api/tests`` from the repository root).
os.environ.setdefault("SEKIRA_ENV", "test")
os.environ["SEKIRA_SECRET_KEY"] = "test-secret-key-0123456789abcdef0123456789abcdef"
os.environ["SEKIRA_TOTP_ENCRYPTION_KEY"] = "test-totp-key-0123456789abcdef0123456789abcdef0123"
os.environ.setdefault(
    "SEKIRA_DATABASE_URL",
    os.environ.get(
        "SEKIRA_TEST_DATABASE_URL",
        "postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test",
    ),
)
os.environ["SEKIRA_REDIS_URL"] = "redis://127.0.0.1:56379/0"
os.environ["SEKIRA_MINIO_ENDPOINT"] = "http://127.0.0.1:59000"
os.environ["SEKIRA_OPENBAO_ADDR"] = "http://127.0.0.1:58200"
os.environ["SEKIRA_SESSION_COOKIE_SECURE"] = "false"
os.environ["SEKIRA_SSE_HEARTBEAT_SECONDS"] = "1"
os.environ["SEKIRA_AGENT_EXECUTION_MODE"] = "inline"
os.environ["SEKIRA_SANDBOX_BACKEND"] = "simulated"
os.environ["SEKIRA_ARTIFACT_STORE_BACKEND"] = "memory"
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
os.environ["LITELLM_TELEMETRY"] = "False"
os.environ["SEKIRA_LOG_LEVEL"] = "WARNING"
os.environ["SEKIRA_TRUSTED_ORIGINS"] = (
    "http://testserver,http://localhost:5173,http://127.0.0.1:5173"
)
# Keep deterministic single-candidate executor behavior in existing tests;
# ADR-0008 tests override Settings explicitly when exercising Best-of-N.
os.environ.setdefault("SEKIRA_AGENT_AST_BON_CANDIDATES", "1")

import asyncio
import socket
from collections.abc import AsyncIterator, Callable, Coroutine
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest
import uvicorn
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sse_starlette.sse import AppStatus

from sekira.config import Settings, get_settings
from sekira.db import Database, create_database
from sekira.main import create_app
from sekira.users import CreatedUser, create_user

API_ROOT = Path(__file__).resolve().parents[1]


def _asyncpg_url(url: str, database: str | None = None) -> str:
    parsed = make_url(url)
    if database is not None:
        parsed = parsed.set(database=database)
    return parsed.set(drivername="postgresql").render_as_string(hide_password=False)


async def _ensure_database(url: str) -> None:
    target = make_url(url).database
    assert target is not None
    admin = await asyncpg.connect(_asyncpg_url(url, database="postgres"))
    try:
        exists = await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", target)
        if exists:
            await admin.execute(f'DROP DATABASE "{target}" WITH (FORCE)')
        await admin.execute(f'CREATE DATABASE "{target}"')
    finally:
        await admin.close()


@pytest.fixture(scope="session", autouse=True)
def migrated_database() -> None:
    """Recreate the test database and run Alembic migrations once per session."""

    settings = get_settings()
    asyncio.run(_ensure_database(settings.database_url))
    config = AlembicConfig(str(API_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(API_ROOT / "migrations"))
    alembic_command.upgrade(config, "head")


@pytest.fixture
def settings() -> Settings:
    return get_settings()


@pytest.fixture
async def database(settings: Settings) -> AsyncIterator[Database]:
    db = create_database(settings)
    try:
        yield db
    finally:
        await db.dispose()


@pytest.fixture(autouse=True)
async def clean_database(database: Database) -> AsyncIterator[None]:
    async with database.sessionmaker() as session:
        await session.execute(text("ALTER TABLE events DISABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE logs DISABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE graph_snapshots DISABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE killchain_events DISABLE TRIGGER ALL"))
        # traffic_records is append-only; its DELETE trigger would
        # otherwise block TRUNCATE ... CASCADE cleanup between tests. Like the
        # events/logs triggers above, triggers are re-enabled right after reset.
        await session.execute(
            text(
                """
                DO $$
                DECLARE
                    part REGCLASS;
                BEGIN
                    FOR part IN
                        SELECT relid FROM pg_partition_tree('traffic_records'::regclass)
                    LOOP
                        EXECUTE format('ALTER TABLE %s DISABLE TRIGGER ALL', part);
                    END LOOP;
                END $$
                """
            )
        )
        await session.execute(
            text(
                "TRUNCATE TABLE events, logs, sessions, users, user_roles, secret_refs, "
                "login_attempts, audit_logs, engagements, engagement_members, companies, "
                "target_assets, scope_rules, objectives, objective_tasks, agent_decisions, "
                "llm_profiles, llm_calls, "
                "agent_runs, agent_messages, tool_calls, metrics_daily, "
                "mcp_servers, mcp_tool_permissions, shell_sessions, command_logs, "
                "c2_sessions, c2_events, agent_threads, agent_chat_messages, approvals, "
                "skills, skill_versions, playbooks, playbook_runs, playbook_steps, "
                "findings, reports, artifacts, traffic_records, graph_nodes, graph_edges, "
                "graph_snapshots, killchain_events "
                "RESTART IDENTITY CASCADE"
            )
        )
        # Keep the singleton audit anchor row (tamper detection requires it) but
        # reset it to match the cleaned audit_logs table.
        await session.execute(
            text(
                "UPDATE audit_chain_state SET last_id = 0, row_count = 0, "
                "head_hash = '', updated_at = now() WHERE id = 1"
            )
        )
        await session.execute(text("ALTER TABLE events ENABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE logs ENABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE graph_snapshots ENABLE TRIGGER ALL"))
        await session.execute(text("ALTER TABLE killchain_events ENABLE TRIGGER ALL"))
        await session.execute(
            text(
                """
                DO $$
                DECLARE
                    part REGCLASS;
                BEGIN
                    FOR part IN
                        SELECT relid FROM pg_partition_tree('traffic_records'::regclass)
                    LOOP
                        EXECUTE format('ALTER TABLE %s ENABLE TRIGGER ALL', part);
                    END LOOP;
                END $$
                """
            )
        )
        await session.commit()
    yield


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[Any]:
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def api_client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        headers={"origin": "http://testserver"},
    ) as client:
        yield client


@pytest.fixture
def create_account(
    database: Database, settings: Settings
) -> Callable[..., Coroutine[Any, Any, CreatedUser]]:
    async def _create(
        email: str = "admin@example.com",
        password: str = "correct-horse-battery",
        roles: list[str] | None = None,
        nickname: str | None = None,
    ) -> CreatedUser:
        local_part = email.split("@", 1)[0]
        resolved_nickname = nickname or local_part
        async with database.sessionmaker() as session:
            created = await create_user(
                session,
                settings,
                email=email,
                nickname=resolved_nickname,
                password=password,
                roles=roles or ["admin"],
            )
            await session.commit()
            return created

    return _create


@pytest.fixture
async def live_server_factory(
    settings: Settings,
) -> AsyncIterator[Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]]]:
    running: list[tuple[uvicorn.Server, asyncio.Task[None]]] = []

    async def _start(application: Any | None = None) -> tuple[str, Any]:
        resolved_app = application or create_app(settings)
        # sse-starlette keeps a process-wide shutdown Event; rebind it to this
        # test's event loop so each uvicorn test server starts cleanly.
        AppStatus.should_exit_event = asyncio.Event()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = uvicorn.Config(
            resolved_app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            lifespan="on",
        )
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.025)
        if not server.started:
            raise RuntimeError("uvicorn test server failed to start")
        running.append((server, task))
        return f"http://127.0.0.1:{port}", resolved_app

    try:
        yield _start
    finally:
        for server, _task in running:
            server.should_exit = True
        for _server, task in running:
            await asyncio.gather(task, return_exceptions=True)


@pytest.fixture
async def live_server(
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
) -> tuple[str, Any]:
    return await live_server_factory()


async def wait_broadcaster(app: Any, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if app.state.broadcaster.connected:
            return
        await asyncio.sleep(0.025)
    raise AssertionError("SSE broadcaster did not connect to PostgreSQL")
