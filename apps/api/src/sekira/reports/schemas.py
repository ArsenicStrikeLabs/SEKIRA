"""Request/response schemas for the reports module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)
from sekira_core.domain import (
    ReportFormat,
)

from sekira.models import (
    Report,
)


class ReportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    format: ReportFormat
    objective_id: uuid.UUID | None = None


class ReportOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    title: str
    format: str
    status: str
    artifact_id: uuid.UUID
    template_version: str
    generated_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_report(cls, report: Report) -> Self:
        return cls(
            id=report.id,
            engagement_id=report.engagement_id,
            objective_id=report.objective_id,
            title=report.title,
            format=report.format,
            status=report.status,
            artifact_id=report.artifact_id,
            template_version=report.template_version,
            generated_by=report.generated_by,
            created_at=report.created_at,
        )
