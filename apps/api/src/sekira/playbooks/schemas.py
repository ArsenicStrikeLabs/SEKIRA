"""Request/response schemas for the playbooks module."""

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

from sekira.models import (
    Playbook,
    PlaybookRun,
    PlaybookStep,
)


class PlaybookCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    definition: dict[str, Any] | None = None
    yaml: str | None = Field(default=None, max_length=256000)
    replace: bool = False

    @model_validator(mode="after")
    def _exactly_one_source(self) -> Self:
        provided = int(self.definition is not None) + int(self.yaml is not None)
        if provided != 1:
            raise ValueError("provide exactly one of 'definition' or 'yaml'")
        return self


class PlaybookOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str | None
    version: int
    definition: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_playbook(cls, playbook: Playbook) -> Self:
        return cls(
            id=playbook.id,
            slug=playbook.slug,
            name=playbook.name,
            description=playbook.description,
            version=playbook.version,
            definition=playbook.definition or {},
            created_by=playbook.created_by,
            created_at=playbook.created_at,
            updated_at=playbook.updated_at,
        )


class PlaybookRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inputs: dict[str, Any] = Field(default_factory=dict)
    objective_id: uuid.UUID | None = None


class PlaybookStepOut(BaseModel):
    id: uuid.UUID
    playbook_run_id: uuid.UUID
    step_key: str
    status: str
    attempt: int
    stage: str | None
    attack_technique: str | None
    output: dict[str, Any]
    approval_id: uuid.UUID | None
    error: str | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_step(cls, step: PlaybookStep) -> Self:
        return cls(
            id=step.id,
            playbook_run_id=step.playbook_run_id,
            step_key=step.step_key,
            status=step.status,
            attempt=step.attempt,
            stage=step.stage.value if step.stage is not None else None,
            attack_technique=step.attack_technique,
            output=step.output or {},
            approval_id=step.approval_id,
            error=step.error,
            started_at=step.started_at,
            ended_at=step.ended_at,
            created_at=step.created_at,
            updated_at=step.updated_at,
        )


class PlaybookRunOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    playbook_id: uuid.UUID
    playbook_slug: str | None = None
    objective_id: uuid.UUID | None
    status: str
    inputs: dict[str, Any]
    outputs: dict[str, Any]
    error: str | None
    created_by: uuid.UUID | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime
    steps: list[PlaybookStepOut] = Field(default_factory=list)

    @classmethod
    def from_run(
        cls,
        run: PlaybookRun,
        *,
        steps: list[PlaybookStep] | None = None,
        playbook_slug: str | None = None,
    ) -> Self:
        return cls(
            id=run.id,
            engagement_id=run.engagement_id,
            playbook_id=run.playbook_id,
            playbook_slug=playbook_slug,
            objective_id=run.objective_id,
            status=run.status,
            inputs=run.inputs or {},
            outputs=run.outputs or {},
            error=run.error,
            created_by=run.created_by,
            started_at=run.started_at,
            ended_at=run.ended_at,
            created_at=run.created_at,
            updated_at=run.updated_at,
            steps=[PlaybookStepOut.from_step(step) for step in (steps or [])],
        )
