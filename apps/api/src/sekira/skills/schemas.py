"""Request/response schemas for the skills module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)
from sekira_core.domain import (
    RiskLevel,
)

from sekira.models import (
    Skill,
    SkillVersion,
)


class SkillCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    risk_level: RiskLevel = RiskLevel.LOW
    tags: list[str] = Field(default_factory=list)
    version: str = Field(default="1.0.0", min_length=1, max_length=64)
    manifest: dict[str, Any] = Field(default_factory=dict)
    content: str = Field(default="", max_length=64000)


class SkillVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1, max_length=64)
    manifest: dict[str, Any] = Field(default_factory=dict)
    content: str = Field(default="", max_length=64000)


class SkillVersionOut(BaseModel):
    id: uuid.UUID
    skill_id: uuid.UUID
    version: str
    manifest: dict[str, Any]
    content: str
    checksum: str
    created_at: datetime

    @classmethod
    def from_version(cls, row: SkillVersion) -> Self:
        return cls(
            id=row.id,
            skill_id=row.skill_id,
            version=row.version,
            manifest=row.manifest or {},
            content=row.content,
            checksum=row.checksum,
            created_at=row.created_at,
        )


class SkillOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str | None
    risk_level: str
    tags: list[str]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    latest_version: SkillVersionOut | None = None

    @classmethod
    def from_skill(cls, skill: Skill, *, latest: SkillVersion | None = None) -> Self:
        return cls(
            id=skill.id,
            slug=skill.slug,
            name=skill.name,
            description=skill.description,
            risk_level=skill.risk_level,
            tags=list(skill.tags or []),
            created_by=skill.created_by,
            created_at=skill.created_at,
            updated_at=skill.updated_at,
            latest_version=SkillVersionOut.from_version(latest) if latest is not None else None,
        )
