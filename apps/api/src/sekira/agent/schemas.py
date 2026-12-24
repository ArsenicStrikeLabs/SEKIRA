"""Request/response schemas for the agent module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
)

from sekira.models import (
    AgentDecision,
    AgentMessage,
    AgentRun,
    ToolCall,
)
from sekira.objectives.schemas import RunBudgetRequest


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective_id: uuid.UUID
    budget: RunBudgetRequest | None = None
    thread_id: uuid.UUID | None = None


class AgentRunOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    thread_id: uuid.UUID | None
    playbook_run_id: uuid.UUID | None
    status: str
    stage: str | None
    budget: dict[str, Any]
    usage: dict[str, Any]
    error: str | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_run(cls, run: AgentRun) -> Self:
        return cls(
            id=run.id,
            engagement_id=run.engagement_id,
            objective_id=run.objective_id,
            thread_id=run.thread_id,
            playbook_run_id=run.playbook_run_id,
            status=run.status,
            stage=run.stage.value if run.stage is not None else None,
            budget=run.budget or {},
            usage=run.usage or {},
            error=run.error,
            started_at=run.started_at,
            ended_at=run.ended_at,
            created_at=run.created_at,
            updated_at=run.updated_at,
        )


class AgentMessageOut(BaseModel):
    id: int
    run_id: uuid.UUID
    role: str
    content: str
    tool_call_id: uuid.UUID | None
    token_count: int
    created_at: datetime

    @classmethod
    def from_message(cls, message: AgentMessage) -> Self:
        return cls(
            id=message.id,
            run_id=message.run_id,
            role=message.role,
            content=message.content,
            tool_call_id=message.tool_call_id,
            token_count=message.token_count,
            created_at=message.created_at,
        )


class ToolCallOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID
    tool_name: str
    source: str
    arguments: dict[str, Any]
    result_summary: str | None
    status: str
    started_at: datetime
    ended_at: datetime | None

    @classmethod
    def from_tool_call(cls, call: ToolCall) -> Self:
        return cls(
            id=call.id,
            engagement_id=call.engagement_id,
            run_id=call.run_id,
            tool_name=call.tool_name,
            source=call.source,
            arguments=call.arguments or {},
            result_summary=call.result_summary,
            status=call.status,
            started_at=call.started_at,
            ended_at=call.ended_at,
        )


class AgentDecisionOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID
    objective_id: uuid.UUID | None
    task_id: uuid.UUID | None
    parent_decision_id: uuid.UUID | None
    iteration: int
    chosen_index: int | None
    thought: str | None
    chosen_tool: str | None
    chosen_arguments: dict[str, Any]
    chosen_final: str | None
    candidates: list[Any]
    scores: dict[str, Any]
    stage: str | None
    tactic: str | None
    technique: str | None
    outcome: str | None
    reward: float
    reward_breakdown: dict[str, Any]
    observation_summary: str | None
    tool_call_id: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_decision(cls, decision: AgentDecision) -> Self:
        return cls(
            id=decision.id,
            engagement_id=decision.engagement_id,
            run_id=decision.run_id,
            objective_id=decision.objective_id,
            task_id=decision.task_id,
            parent_decision_id=decision.parent_decision_id,
            iteration=decision.iteration,
            chosen_index=decision.chosen_index,
            thought=decision.thought,
            chosen_tool=decision.chosen_tool,
            chosen_arguments=decision.chosen_arguments or {},
            chosen_final=decision.chosen_final,
            candidates=decision.candidates or [],
            scores=decision.scores or {},
            stage=decision.stage.value if decision.stage is not None else None,
            tactic=decision.tactic,
            technique=decision.technique,
            outcome=decision.outcome,
            reward=decision.reward,
            reward_breakdown=decision.reward_breakdown or {},
            observation_summary=decision.observation_summary,
            tool_call_id=decision.tool_call_id,
            created_at=decision.created_at,
        )
