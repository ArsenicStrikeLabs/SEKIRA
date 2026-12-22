"""Request/response schemas for the killchain module."""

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
    KillchainEvent,
)


class KillChainStageCoverageOut(BaseModel):
    order: int
    stage: str
    tactic: str
    tactic_name: str
    requires_critical_approval: bool
    objective_count: int
    event_count: int = 0
    succeeded: int = 0
    failed: int = 0
    planned: int = 0
    running: int = 0
    blocked: int = 0
    skipped: int = 0
    latest_event_at: datetime | None = None


class KillChainCoverageOut(BaseModel):
    stages: list[KillChainStageCoverageOut]


class AttackTacticCoverageOut(BaseModel):
    tactic: str
    tactic_name: str
    objective_count: int


class AttackTechniqueCoverageOut(BaseModel):
    tactic: str
    technique: str
    objective_count: int


class AttackCoverageOut(BaseModel):
    tactics: list[AttackTacticCoverageOut]
    techniques: list[AttackTechniqueCoverageOut]


class KillchainEventOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    objective_id: uuid.UUID | None
    stage: str
    from_stage: str
    to_stage: str
    tactic: str
    technique: str | None
    status: str
    evidence: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_event(cls, event: KillchainEvent) -> Self:
        return cls(
            id=event.id,
            engagement_id=event.engagement_id,
            run_id=event.run_id,
            objective_id=event.objective_id,
            stage=event.stage.value,
            from_stage=event.from_stage.value,
            to_stage=event.to_stage.value,
            tactic=event.tactic,
            technique=event.technique,
            status=event.status,
            evidence=event.evidence or {},
            created_at=event.created_at,
        )


class KillchainTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective_id: uuid.UUID
    to_stage: str = Field(min_length=1, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=2000)
    approval_id: uuid.UUID | None = None


class AttackMatrixTechniqueOut(BaseModel):
    tactic: str
    technique: str
    name: str
    parent: str | None
    url: str
    objective_count: int
    finding_count: int
    planned: int
    running: int
    succeeded: int
    failed: int
    blocked: int
    skipped: int
    tested: int
    not_tested: bool


class AttackMatrixTacticOut(BaseModel):
    order: int
    stage: str
    tactic: str
    tactic_name: str
    requires_critical_approval: bool
    technique_count: int
    tested_count: int
    succeeded: int
    failed: int
    objective_count: int
    techniques: list[AttackMatrixTechniqueOut]


class AttackMatrixTotalsOut(BaseModel):
    techniques: int
    tested: int
    succeeded: int
    failed: int


class AttackMatrixOut(BaseModel):
    tactics: list[AttackMatrixTacticOut]
    totals: AttackMatrixTotalsOut
