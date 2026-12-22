"""Request/response schemas for the c2 module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from sekira.models import (
    C2Event,
    C2Session,
)


class C2SessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_asset_id: uuid.UUID
    protocol: str = Field(default="tcp", max_length=16)
    provider: str = Field(default="external", min_length=1, max_length=64)
    action: str = Field(default="plant", pattern="^(plant|connect)$")
    command: str | list[str] = Field(
        description=(
            "Real external C2/tool command to plant or connect inside the sandbox "
            "container (for example a Sliver server/client or custom listener)."
        )
    )
    metadata: dict[str, Any] = Field(default_factory=dict)


class C2PersistenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = Field(min_length=1, max_length=64)
    command: str | list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)


class C2SessionOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    target_asset_id: uuid.UUID
    protocol: str
    status: str
    last_checkin_at: datetime | None
    metadata: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_session(cls, session: C2Session) -> Self:
        return cls(
            id=session.id,
            engagement_id=session.engagement_id,
            target_asset_id=session.target_asset_id,
            protocol=session.protocol,
            status=session.status,
            last_checkin_at=session.last_checkin_at,
            metadata=session.session_metadata or {},
            created_by=session.created_by,
            created_at=session.created_at,
            updated_at=session.updated_at,
        )


class C2EventOut(BaseModel):
    id: int
    c2_session_id: uuid.UUID
    kind: str
    payload: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_event(cls, event: C2Event) -> Self:
        return cls(
            id=event.id,
            c2_session_id=event.c2_session_id,
            kind=event.kind,
            payload=event.payload or {},
            created_at=event.created_at,
        )


class C2PersistenceOut(BaseModel):
    event_id: int
    c2_session_id: uuid.UUID
    method: str
    command: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    approval_id: uuid.UUID | None = None
