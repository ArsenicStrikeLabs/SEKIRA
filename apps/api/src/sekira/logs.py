"""Structured operational log writer with SSE fan-out.

Each log entry is written to the append-only ``logs`` table and published as a
``log`` SSE event in the caller's transaction, so the database row and live
notification commit atomically.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from sekira.events.service import publish_event
from sekira.models import Log
from sekira.redaction import redact_data, redact_text

LOG_LEVELS: frozenset[str] = frozenset({"debug", "info", "warning", "error", "critical"})
MAX_LOG_MESSAGE_CHARS = 4_000


def normalize_log_level(level: str) -> str:
    normalized = level.strip().lower()
    if normalized not in LOG_LEVELS:
        raise ValueError(f"unsupported log level: {level!r}")
    return normalized


async def write_log(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID | None,
    source: str,
    level: str,
    message: str,
    run_id: uuid.UUID | None = None,
    attrs: dict[str, Any] | None = None,
) -> Log:
    """Persist a log row and publish its ``log`` SSE event in one transaction."""

    normalized_level = normalize_log_level(level)
    normalized_source = source.strip()[:32] or "sekira"
    # Redact before the row and SSE payload are created so secrets never land
    # in PostgreSQL or stream to browsers.
    normalized_message = redact_text(message)[:MAX_LOG_MESSAGE_CHARS]
    attrs_value = redact_data(dict(attrs or {}))
    # Reject non-finite values early; JSONB would otherwise raise at commit.
    json.dumps(attrs_value, allow_nan=False)

    row = Log(
        engagement_id=engagement_id,
        run_id=run_id,
        source=normalized_source,
        level=normalized_level,
        message=normalized_message,
        attrs=attrs_value,
    )
    db.add(row)
    await db.flush()
    await publish_event(
        db,
        "log",
        {
            "level": normalized_level,
            "source": normalized_source,
            "message": normalized_message,
            "attrs": attrs_value,
        },
        engagement_id=engagement_id,
        run_id=run_id,
    )
    return row
