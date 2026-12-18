"""Scope and type filtering shared by replay and live SSE delivery."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sekira_core.events import ME_STREAM_EVENT_TYPES, EventType
from sqlalchemy import ColumnElement, or_

from sekira.events.service import EventRecord
from sekira.models import Event


@dataclass(frozen=True, slots=True)
class StreamScope:
    """A stream is either engagement-scoped or a global ``/me`` notification stream."""

    engagement_id: UUID | None = None
    event_types: frozenset[EventType] | None = None

    @property
    def is_global(self) -> bool:
        return self.engagement_id is None

    def sql_conditions(self) -> list[ColumnElement[bool]]:
        conditions: list[ColumnElement[bool]] = []
        if self.engagement_id is not None:
            conditions.append(Event.engagement_id == self.engagement_id)
        else:
            conditions.append(
                or_(
                    Event.engagement_id.is_(None),
                    Event.type.in_([event.value for event in ME_STREAM_EVENT_TYPES]),
                )
            )
        if self.event_types is not None:
            conditions.append(Event.type.in_([event.value for event in self.event_types]))
        return conditions

    def matches(self, record: EventRecord) -> bool:
        if self.event_types is not None and record.type not in self.event_types:
            return False
        if self.engagement_id is not None:
            return record.engagement_id == self.engagement_id
        return record.engagement_id is None or record.type in ME_STREAM_EVENT_TYPES
