"""Shared in-memory record type for persisted event-log rows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sekira_core.events import EventEnvelope, EventType


@dataclass(frozen=True, slots=True)
class EventRecord:
    """One persisted event row paired with its wire envelope."""

    id: int
    engagement_id: UUID | None
    run_id: UUID | None
    type: EventType
    data: dict[str, Any]
    created_at: datetime
    envelope: EventEnvelope
