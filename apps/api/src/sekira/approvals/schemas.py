"""Request/response schemas for the approvals module."""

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
    Approval,
)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(min_length=1, max_length=16)
    reason: str | None = Field(default=None, max_length=4000)


class ApprovalOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    subject_type: str
    subject_id: str
    action: str
    target: str | None
    arguments: dict[str, Any]
    rationale: str | None
    impact: str | None
    risk_level: str
    status: str
    fingerprint: str
    requested_by: uuid.UUID | None
    requested_by_actor: str | None
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    consumed_at: datetime | None
    expires_at: datetime
    reason: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_approval(cls, approval: Approval) -> Self:
        return cls(
            id=approval.id,
            engagement_id=approval.engagement_id,
            subject_type=approval.subject_type,
            subject_id=approval.subject_id,
            action=approval.action,
            target=approval.target,
            arguments=approval.arguments or {},
            rationale=approval.rationale,
            impact=approval.impact,
            risk_level=approval.risk_level,
            status=approval.status,
            fingerprint=approval.fingerprint,
            requested_by=approval.requested_by,
            requested_by_actor=approval.requested_by_actor,
            decided_by=approval.decided_by,
            decided_at=approval.decided_at,
            consumed_at=approval.consumed_at,
            expires_at=approval.expires_at,
            reason=approval.reason,
            created_at=approval.created_at,
            updated_at=approval.updated_at,
        )
