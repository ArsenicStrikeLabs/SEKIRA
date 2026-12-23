"""Expand event type check constraint for cross-role resource invalidation.

Revision ID: 0013_resource_changed_events
Revises: 0012_tool_call_sources
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sekira_core.events import PERSISTABLE_EVENT_TYPES, EventType

revision: str = "0013_resource_changed_events"
down_revision: str | None = "0012_tool_call_sources"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _allowed(types: frozenset[EventType]) -> str:
    return ", ".join(f"'{item.value}'" for item in sorted(types, key=lambda item: item.value))


def upgrade() -> None:
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_type")
    op.execute(
        f"ALTER TABLE events ADD CONSTRAINT ck_events_type "
        f"CHECK (type IN ({_allowed(PERSISTABLE_EVENT_TYPES)}))"
    )


def downgrade() -> None:
    baseline = PERSISTABLE_EVENT_TYPES - {EventType.RESOURCE_CHANGED}
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_type")
    op.execute(
        f"ALTER TABLE events ADD CONSTRAINT ck_events_type CHECK (type IN ({_allowed(baseline)}))"
    )
