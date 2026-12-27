"""Request/response schemas for the objectives module."""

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
from sekira_core.domain import (
    ObjectiveStatus,
    RiskLevel,
)
from sekira_core.killchain import KillChainStage

from sekira.api.schema_utils import _reject_explicit_nulls
from sekira.llm_runtime import (
    MAX_BUDGET_COST_USD,
    MAX_BUDGET_DURATION_SECONDS,
    MAX_BUDGET_ITERATIONS,
    MAX_BUDGET_TOKENS,
    MAX_BUDGET_TOOL_CALLS,
)
from sekira.models import (
    Objective,
    ObjectiveTask,
)


class ObjectiveCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=8000)
    target_stage: KillChainStage
    attack_tactic: str | None = None
    attack_technique: str | None = None
    success_criteria: list[str] = Field(default_factory=list)
    constraints: list[str] = Field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    status: ObjectiveStatus = ObjectiveStatus.DRAFT
    company_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None


class ObjectiveUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=8000)
    target_stage: KillChainStage | None = None
    attack_tactic: str | None = None
    attack_technique: str | None = None
    success_criteria: list[str] | None = None
    constraints: list[str] | None = None
    risk_level: RiskLevel | None = None
    status: ObjectiveStatus | None = None
    company_id: uuid.UUID | None = None
    approval_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(
            self,
            (
                "title",
                "target_stage",
                "attack_tactic",
                "success_criteria",
                "constraints",
                "risk_level",
                "status",
            ),
        )
        return self


class ObjectiveOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID | None
    finding_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    title: str
    description: str | None
    target_stage: str
    attack_tactic: str
    attack_technique: str | None
    success_criteria: list[str]
    constraints: list[str]
    risk_level: str
    status: str
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_objective(cls, objective: Objective) -> Self:
        return cls(
            id=objective.id,
            engagement_id=objective.engagement_id,
            company_id=objective.company_id,
            finding_id=objective.finding_id,
            c2_session_id=objective.c2_session_id,
            title=objective.title,
            description=objective.description,
            target_stage=objective.target_stage.value
            if hasattr(objective.target_stage, "value")
            else str(objective.target_stage),
            attack_tactic=objective.attack_tactic,
            attack_technique=objective.attack_technique,
            success_criteria=list(objective.success_criteria or []),
            constraints=list(objective.constraints or []),
            risk_level=objective.risk_level,
            status=objective.status,
            created_by=objective.created_by,
            created_at=objective.created_at,
            updated_at=objective.updated_at,
        )


class RunBudgetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    # Upper bounds keep per-run budgets within operationally sane limits;
    # non-finite floats are rejected by allow_inf_nan=False with a 422.
    max_iterations: int | None = Field(default=None, ge=1, le=MAX_BUDGET_ITERATIONS)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_BUDGET_TOKENS)
    max_cost_usd: float | None = Field(default=None, gt=0, le=MAX_BUDGET_COST_USD)
    max_tool_calls: int | None = Field(default=None, ge=1, le=MAX_BUDGET_TOOL_CALLS)
    max_duration_seconds: int | None = Field(default=None, ge=1, le=MAX_BUDGET_DURATION_SECONDS)


class RunBudgetValuesOut(BaseModel):
    """A concrete run budget (resolved defaults or engagement caps)."""

    model_config = ConfigDict(extra="forbid")

    max_iterations: int
    max_tokens: int
    max_cost_usd: float
    max_tool_calls: int
    max_duration_seconds: int


class RunBudgetLimitsOut(BaseModel):
    """Hard upper bounds accepted by run budget requests."""

    model_config = ConfigDict(extra="forbid")

    max_iterations: int
    max_tokens: int
    max_cost_usd: float
    max_tool_calls: int
    max_duration_seconds: int

    @classmethod
    def from_constants(cls) -> Self:
        return cls(
            max_iterations=MAX_BUDGET_ITERATIONS,
            max_tokens=MAX_BUDGET_TOKENS,
            max_cost_usd=MAX_BUDGET_COST_USD,
            max_tool_calls=MAX_BUDGET_TOOL_CALLS,
            max_duration_seconds=MAX_BUDGET_DURATION_SECONDS,
        )


class BudgetConfigOut(BaseModel):
    """Resolved default budget plus the limits it must respect."""

    model_config = ConfigDict(extra="forbid")

    defaults: RunBudgetValuesOut
    limits: RunBudgetLimitsOut


class ExecuteObjectiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget: RunBudgetRequest | None = None
    thread_id: uuid.UUID | None = None


class ObjectiveTaskOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID
    run_id: uuid.UUID | None
    parent_task_id: uuid.UUID | None
    plan_version: int
    task_key: str
    title: str
    method_id: str | None
    stage: str | None
    tactic: str | None
    technique: str | None
    status: str
    preconditions: list[Any]
    effects: list[Any]
    order_index: int
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_task(cls, task: ObjectiveTask) -> Self:
        return cls(
            id=task.id,
            engagement_id=task.engagement_id,
            objective_id=task.objective_id,
            run_id=task.run_id,
            parent_task_id=task.parent_task_id,
            plan_version=task.plan_version,
            task_key=task.task_key,
            title=task.title,
            method_id=task.method_id,
            stage=task.stage.value if task.stage is not None else None,
            tactic=task.tactic,
            technique=task.technique,
            status=task.status,
            preconditions=list(task.preconditions or []),
            effects=list(task.effects or []),
            order_index=task.order_index,
            created_at=task.created_at,
            updated_at=task.updated_at,
        )
