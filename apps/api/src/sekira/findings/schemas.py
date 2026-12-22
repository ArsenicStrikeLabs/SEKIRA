"""Request/response schemas for the findings module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

from sekira.api.schema_utils import _reject_explicit_nulls
from sekira.models import (
    Finding,
)


class FindingCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    severity: str = Field(default="medium", max_length=16)
    cvss: float | None = Field(default=None, ge=0, le=10)
    status: str = Field(default="open", max_length=24)
    category: str | None = Field(default=None, max_length=128)
    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=64)
    killchain_stage: str | None = Field(default=None, max_length=64)
    attack_tactic: str | None = Field(default=None, max_length=16)
    attack_technique: str | None = Field(default=None, max_length=32)
    objective_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    reproduction_steps: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None = None
    false_positive_reason: str | None = Field(default=None, max_length=4000)


class FindingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=500)
    severity: str | None = Field(default=None, max_length=16)
    cvss: float | None = Field(default=None, ge=0, le=10)
    status: str | None = Field(default=None, max_length=24)
    category: str | None = Field(default=None, max_length=128)
    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=64)
    killchain_stage: str | None = Field(default=None, max_length=64)
    attack_tactic: str | None = Field(default=None, max_length=16)
    attack_technique: str | None = Field(default=None, max_length=32)
    objective_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    reproduction_steps: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] | None = None
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None = None
    false_positive_reason: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(
            self,
            (
                "title",
                "severity",
                "status",
                "evidence",
                "owner_id",
                "attack_tactic",
                "attack_technique",
            ),
        )
        return self


class FindingOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    company_id: uuid.UUID | None
    target_asset_id: uuid.UUID | None
    title: str
    severity: str
    cvss: float | None
    status: str
    category: str | None
    cwe: str | None
    owasp: str | None
    killchain_stage: str | None
    attack_tactic: str | None
    attack_technique: str | None
    description: str | None
    impact: str | None
    remediation: str | None
    reproduction_steps: str | None
    evidence: list[dict[str, Any]]
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None
    verified_by: uuid.UUID | None
    verified_at: datetime | None
    false_positive_reason: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_finding(cls, finding: Finding) -> Self:
        return cls(
            id=finding.id,
            engagement_id=finding.engagement_id,
            objective_id=finding.objective_id,
            company_id=finding.company_id,
            target_asset_id=finding.target_asset_id,
            title=finding.title,
            severity=finding.severity,
            cvss=finding.cvss,
            status=finding.status,
            category=finding.category,
            cwe=finding.cwe,
            owasp=finding.owasp,
            killchain_stage=finding.killchain_stage.value
            if finding.killchain_stage is not None
            else None,
            attack_tactic=finding.attack_tactic,
            attack_technique=finding.attack_technique,
            description=finding.description,
            impact=finding.impact,
            remediation=finding.remediation,
            reproduction_steps=finding.reproduction_steps,
            evidence=list(finding.evidence) if isinstance(finding.evidence, list) else [],
            node_id=finding.node_id,
            owner_id=finding.owner_id,
            verified_by=finding.verified_by,
            verified_at=finding.verified_at,
            false_positive_reason=finding.false_positive_reason,
            created_by=finding.created_by,
            created_at=finding.created_at,
            updated_at=finding.updated_at,
        )
