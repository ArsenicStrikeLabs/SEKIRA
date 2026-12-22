"""PostgreSQL 16 foundation audit: schema, catalog, partitions, append-only."""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import uuid4

import asyncpg
import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sekira_core.catalog import load_attack_catalog
from sekira_core.events import EventType
from sekira_core.killchain import KILL_CHAIN_STAGE_VALUES
from sekira_core.roles import ROLE_VALUES
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.service import publish_event

API_ROOT = Path(__file__).resolve().parents[1]


async def _scalar(database: Database, sql: str) -> object:
    async with database.sessionmaker() as session:
        return (await session.execute(text(sql))).scalar_one()


@pytest.mark.asyncio
async def test_roles_and_killchain_enum_seeded(database: Database) -> None:
    async with database.sessionmaker() as session:
        roles = (await session.execute(text("SELECT name FROM roles ORDER BY name"))).scalars()
        assert list(roles) == sorted(ROLE_VALUES)
        enum_values = (
            await session.execute(
                text(
                    """
                    SELECT enumlabel FROM pg_enum
                    JOIN pg_type ON pg_type.oid = enumtypid
                    WHERE typname = 'killchain_stage'
                    ORDER BY enumsortorder
                    """
                )
            )
        ).scalars()
        assert list(enum_values) == list(KILL_CHAIN_STAGE_VALUES)


@pytest.mark.asyncio
async def test_tool_call_source_constraint_covers_all_tool_slices(database: Database) -> None:
    definition = await _scalar(
        database,
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conname = 'ck_tool_calls_source'",
    )
    for source in ("internal", "shell", "c2", "mcp", "skill", "playbook", "artifact", "traffic"):
        assert f"'{source}'" in str(definition)


@pytest.mark.asyncio
async def test_attack_catalog_is_complete_and_linked(database: Database) -> None:
    catalog = load_attack_catalog()
    async with database.sessionmaker() as session:
        count = (await session.execute(text("SELECT count(*) FROM attack_techniques"))).scalar_one()
        assert count == len(catalog.techniques)
        tactic_count = (
            await session.execute(
                text(
                    """
                    SELECT count(DISTINCT tactic) FROM attack_techniques
                    """
                )
            )
        ).scalar_one()
        assert tactic_count == 14
        missing_parent = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM attack_techniques
                    WHERE parent_id IS NULL
                      AND position('.' in technique) > 0
                    """
                )
            )
        ).scalar_one()
        # A parent may legitimately be absent in the canonical 14-tactic
        # projection, but the vast majority of sub-techniques must be linked.
        assert missing_parent < len(catalog.techniques) * 0.1
        linked = (
            await session.execute(
                text("SELECT count(*) FROM attack_techniques WHERE parent_id IS NOT NULL")
            )
        ).scalar_one()
        assert linked > 400


@pytest.mark.asyncio
async def test_events_table_is_partitioned_and_append_only(database: Database) -> None:
    async with database.sessionmaker() as session:
        partitioned = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM pg_partitioned_table
                    WHERE partrelid = 'events'::regclass
                    """
                )
            )
        ).scalar_one()
        assert partitioned == 1
        partitions = (
            await session.execute(
                text(
                    """
                    SELECT count(*) FROM pg_inherits
                    WHERE inhparent = 'events'::regclass
                    """
                )
            )
        ).scalar_one()
        assert partitions >= 3  # current month, next month, default

        record = await publish_event(
            session,
            EventType.LOG,
            {"message": "append-only probe"},
            engagement_id=uuid4(),
        )
        await session.commit()
        event_id = record.id

    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(
                text("UPDATE events SET type = 'tool.call' WHERE id = :id"), {"id": event_id}
            )
        await session.rollback()
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(text("DELETE FROM events WHERE id = :id"), {"id": event_id})
        await session.rollback()

    async with database.sessionmaker() as session:
        assert (
            await session.execute(text("SELECT type FROM events WHERE id = :id"), {"id": event_id})
        ).scalar_one() == "log"


@pytest.mark.asyncio
async def test_publish_event_rejects_resync_and_unknown_type(
    database: Database,
) -> None:
    async with database.sessionmaker() as session:
        with pytest.raises(AppError, match="resync"):
            await publish_event(session, EventType.RESYNC)
        with pytest.raises(AppError, match="unknown event type"):
            await publish_event(session, "unknown.type")
        await session.rollback()


@pytest.mark.asyncio
async def test_event_payload_and_scope_columns_persist(database: Database) -> None:
    engagement_id = uuid4()
    run_id = uuid4()
    async with database.sessionmaker() as session:
        record = await publish_event(
            session,
            EventType.GRAPH_UPDATED,
            {"node_ids": ["n1"], "stage": "discovery", "technique": "T1595"},
            engagement_id=engagement_id,
            run_id=run_id,
        )
        await session.commit()
        assert record.envelope.engagement_id == engagement_id
        assert record.envelope.run_id == run_id
    async with database.sessionmaker() as session:
        row = (
            await session.execute(
                text("SELECT engagement_id, run_id, payload FROM events WHERE id = :id"),
                {"id": record.id},
            )
        ).one()
        assert row.engagement_id == engagement_id
        assert row.run_id == run_id
        assert row.payload["stage"] == "discovery"


@pytest.mark.asyncio
async def test_migration_downgrade_and_upgrade_cycle(settings: Settings) -> None:
    target_db = "sekira_migration_test"
    parsed = make_url(settings.database_url)
    admin_url = parsed.set(database="postgres", drivername="postgresql").render_as_string(
        hide_password=False
    )
    target_url = parsed.set(database=target_db, drivername="postgresql").render_as_string(
        hide_password=False
    )
    sqlalchemy_url = parsed.set(database=target_db).render_as_string(hide_password=False)

    admin = await asyncpg.connect(admin_url)
    try:
        if await admin.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", target_db):
            await admin.execute(f'DROP DATABASE "{target_db}" WITH (FORCE)')
        await admin.execute(f'CREATE DATABASE "{target_db}"')
    finally:
        await admin.close()

    def run_upgrade_and_downgrade() -> None:
        config = AlembicConfig(str(API_ROOT / "alembic.ini"))
        config.set_main_option("script_location", str(API_ROOT / "migrations"))
        config.set_main_option("sqlalchemy.url", sqlalchemy_url.replace("%", "%%"))
        alembic_command.upgrade(config, "head")
        alembic_command.downgrade(config, "base")
        alembic_command.upgrade(config, "head")

    try:
        await asyncio.to_thread(run_upgrade_and_downgrade)
        connection = await asyncpg.connect(target_url)
        try:
            tables = await connection.fetch(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            )
            names = {row["tablename"] for row in tables}
            assert {"users", "roles", "attack_techniques", "events"} <= names
            assert await connection.fetchval("SELECT count(*) FROM roles") == 4
            assert await connection.fetchval("SELECT count(*) FROM attack_techniques") > 700
        finally:
            await connection.close()
    finally:
        admin = await asyncpg.connect(admin_url)
        try:
            await admin.execute(f'DROP DATABASE IF EXISTS "{target_db}" WITH (FORCE)')
        finally:
            await admin.close()
