"""Periodic event/log partition lifecycle maintenance."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, text

from sekira.audit import run_audit_retention_check
from sekira.config import Settings
from sekira.db import Database
from sekira.models import C2Event
from sekira.observability import record_audit_chain

logger = logging.getLogger(__name__)


async def run_event_maintenance(database: Database, settings: Settings) -> tuple[int, int]:
    """Ensure future event/log partitions and drop expired partitions.

    The return value keeps the Phase 0 contract ``(months_ahead, dropped_event
    _partitions)``; log partitions use the same schedule with a longer
    retention window.
    """

    async with database.sessionmaker() as session:
        await session.execute(
            text("SELECT sekira_ensure_event_partitions(:months_ahead)"),
            {"months_ahead": settings.event_partition_months_ahead},
        )
        dropped = (
            await session.execute(
                text("SELECT sekira_drop_expired_event_partitions(:retention_days)"),
                {"retention_days": settings.event_retention_days},
            )
        ).scalar_one()
        await session.execute(
            text("SELECT sekira_ensure_log_partitions(:months_ahead)"),
            {"months_ahead": settings.log_partition_months_ahead},
        )
        await session.execute(
            text("SELECT sekira_drop_expired_log_partitions(:retention_days)"),
            {"retention_days": settings.log_retention_days},
        )
        # Phase 3 traffic_records is also monthly range-partitioned; expired
        # partitions are dropped whole, preserving the append-only contract for
        # rows that remain in retention.
        await session.execute(
            text("SELECT sekira_ensure_traffic_partitions(:months_ahead)"),
            {"months_ahead": settings.traffic_partition_months_ahead},
        )
        await session.execute(
            text("SELECT sekira_drop_expired_traffic_partitions(:retention_days)"),
            {"retention_days": settings.traffic_retention_days},
        )
        # C2 simulation events have a 90-day retention window; they are not
        # part of the immutable audit chain (that chain is append-only).
        cutoff = datetime.now(UTC) - timedelta(days=settings.c2_event_retention_days)
        await session.execute(delete(C2Event).where(C2Event.created_at < cutoff))
        retention = await run_audit_retention_check(
            session, retention_days=settings.audit_retention_days
        )
        record_audit_chain(
            valid=bool(retention["valid"]), rows_checked=int(retention["rows_checked"])
        )
        if not retention["valid"]:
            logger.error(
                "Audit hash chain verification failed at row %s: %s",
                retention["first_invalid_id"],
                retention["reason"],
            )
        await session.commit()
    return settings.event_partition_months_ahead, int(dropped)


async def event_maintenance_loop(database: Database, settings: Settings) -> None:
    while True:
        try:
            await run_event_maintenance(database, settings)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Event partition maintenance failed")
        await asyncio.sleep(3600)
