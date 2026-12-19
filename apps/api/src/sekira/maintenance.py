"""Periodic event/log partition lifecycle maintenance."""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import text

from sekira.config import Settings
from sekira.db import Database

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
