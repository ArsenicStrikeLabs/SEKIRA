"""SSE event vocabulary and envelope shared by the API and worker."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_serializer


class EventType(StrEnum):
    """Event names defined by the SSE contract in ``docs/dev/architecture/api-and-sse.md``."""

    RUN_STARTED = "run.started"
    RUN_FINISHED = "run.finished"
    AGENT_MESSAGE_DELTA = "agent.message.delta"
    AGENT_CHAT_MESSAGE = "agent.chat.message"
    TOOL_CALL = "tool.call"
    TOOL_RESULT = "tool.result"
    SHELL_OUTPUT = "shell.output"
    C2_SESSION_UPDATED = "c2.session.updated"
    LOG = "log"
    TRAFFIC_RECORD = "traffic.record"
    GRAPH_UPDATED = "graph.updated"
    KILLCHAIN_UPDATED = "killchain.updated"
    OBJECTIVE_UPDATED = "objective.updated"
    FINDING_UPDATED = "finding.updated"
    STATS_UPDATED = "stats.updated"
    APPROVAL_REQUESTED = "approval.requested"
    APPROVAL_DECIDED = "approval.decided"
    PLAYBOOK_RUN_UPDATED = "playbook.run.updated"
    PLAYBOOK_STEP_UPDATED = "playbook.step.updated"
    REPORT_READY = "report.ready"
    SYSTEM_KILLSWITCH = "system.killswitch"
    RESOURCE_CHANGED = "resource.changed"
    # Server-generated stream control event; never persisted to ``events``.
    RESYNC = "resync"


PERSISTABLE_EVENT_TYPES: frozenset[EventType] = frozenset(EventType) - {EventType.RESYNC}

# Global notification events delivered on ``GET /api/v1/me/stream``.
ME_STREAM_EVENT_TYPES: frozenset[EventType] = frozenset(
    {
        EventType.APPROVAL_REQUESTED,
        EventType.APPROVAL_DECIDED,
        EventType.REPORT_READY,
        EventType.SYSTEM_KILLSWITCH,
        EventType.RESOURCE_CHANGED,
    }
)

# Cross-role data-change notifications are visible to every authenticated
# session, including viewers/auditors that are not members of an engagement.
ALL_USER_STREAM_EVENT_TYPES: frozenset[EventType] = frozenset({EventType.RESOURCE_CHANGED})


class EventEnvelope(BaseModel):
    """Wire format for an SSE event, versioned with ``v``."""

    model_config = ConfigDict(extra="forbid")

    v: Literal[1] = 1
    type: EventType
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    engagement_id: UUID | None = None
    run_id: UUID | None = None
    data: dict[str, Any] = Field(default_factory=dict)

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class ResyncData(BaseModel):
    """Payload for the server-generated ``resync`` SSE event."""

    model_config = ConfigDict(extra="forbid")

    reason: str
