"""Request/response schemas for the audit module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
)

from sekira.artifacts.schemas import ArtifactOut
from sekira.models import (
    AuditLog,
)


class AuditLogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID | None
    actor_type: str
    actor_id: str | None
    action: str
    subject_type: str | None
    subject_id: str | None
    attrs: dict[str, Any]
    ip: str | None
    created_at: datetime
    prev_hash: str
    hash: str

    @classmethod
    def from_row(cls, row: AuditLog) -> Self:
        return cls(
            id=row.id,
            engagement_id=row.engagement_id,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            action=row.action,
            subject_type=row.subject_type,
            subject_id=row.subject_id,
            attrs=row.attrs or {},
            ip=row.ip,
            created_at=row.created_at,
            prev_hash=row.prev_hash,
            hash=row.hash,
        )


class AuditLogsPageOut(BaseModel):
    items: list[AuditLogOut]
    next_cursor: int | None = None


class AuditVerificationOut(BaseModel):
    valid: bool
    rows_checked: int
    first_invalid_id: int | None = None
    reason: str | None = None
    chain_scope: str = "global"


class AuditArchiveOut(BaseModel):
    engagement_id: uuid.UUID
    artifact: ArtifactOut
    verification: AuditVerificationOut
    rows_exported: int
    exported_at: datetime
