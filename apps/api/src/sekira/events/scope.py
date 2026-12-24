"""Scope and type filtering shared by replay and live SSE delivery."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sekira_core.events import (
    ALL_USER_STREAM_EVENT_TYPES,
    ME_STREAM_EVENT_TYPES,
    EventType,
)
from sqlalchemy import ColumnElement, and_, or_
from sqlalchemy.sql.elements import ColumnElement as SqlColumnElement

from sekira.events.service import EventRecord
from sekira.models import Event


@dataclass(frozen=True, slots=True)
class StreamScope:
    """A stream is either engagement-scoped or a global ``/me`` notification stream."""

    engagement_id: UUID | None = None
    event_types: frozenset[EventType] | None = None
    engagement_ids: frozenset[UUID] = frozenset()
    allow_global_notifications: bool = False
    all_engagements: bool = False

    @property
    def is_global(self) -> bool:
        return self.engagement_id is None

    def _global_acl(self) -> ColumnElement[bool]:
        me_types = [event.value for event in ME_STREAM_EVENT_TYPES]
        all_user_types = [event.value for event in ALL_USER_STREAM_EVENT_TYPES]
        clauses: list[SqlColumnElement[bool]] = [
            and_(Event.engagement_id.is_(None), Event.type.in_(all_user_types))
        ]
        if self.allow_global_notifications:
            clauses.append(and_(Event.engagement_id.is_(None), Event.type.in_(me_types)))
        if self.all_engagements:
            clauses.append(and_(Event.engagement_id.is_not(None), Event.type.in_(me_types)))
        elif self.engagement_ids:
            clauses.append(
                and_(Event.engagement_id.in_(self.engagement_ids), Event.type.in_(me_types))
            )
        return or_(*clauses)

    def sql_conditions(self) -> list[ColumnElement[bool]]:
        conditions: list[ColumnElement[bool]] = []
        if self.engagement_id is not None:
            conditions.append(Event.engagement_id == self.engagement_id)
        else:
            conditions.append(self._global_acl())
        if self.event_types is not None:
            conditions.append(Event.type.in_([event.value for event in self.event_types]))
        return conditions

    def matches(self, record: EventRecord) -> bool:
        if self.event_types is not None and record.type not in self.event_types:
            return False
        if self.engagement_id is not None:
            return record.engagement_id == self.engagement_id
        if record.type in ALL_USER_STREAM_EVENT_TYPES and record.engagement_id is None:
            return True
        if record.type not in ME_STREAM_EVENT_TYPES:
            return False
        if record.engagement_id is None:
            return self.allow_global_notifications
        return self.all_engagements or record.engagement_id in self.engagement_ids
