"""Request/response schemas for the artifacts module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from sekira.models import (
    Artifact,
)


class ArtifactCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str = Field(min_length=1, max_length=8_000_000)


class ArtifactOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    created_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_artifact(cls, artifact: Artifact) -> Self:
        return cls(
            id=artifact.id,
            engagement_id=artifact.engagement_id,
            filename=artifact.filename,
            content_type=artifact.content_type,
            size_bytes=artifact.size_bytes,
            sha256=artifact.sha256,
            created_by=artifact.created_by,
            created_at=artifact.created_at,
        )
