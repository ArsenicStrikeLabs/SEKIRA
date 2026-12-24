"""Agent run read, cancel, and engagement-scoped run endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sekira_core.domain import ACTIVE_RUN_STATUSES
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.agent.schemas import (
    AgentDecisionOut,
    AgentMessageOut,
    AgentRunOut,
    CreateRunRequest,
    ToolCallOut,
)
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip, dispatch_run
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.errors import AppError
from sekira.models import AgentDecision, AgentMessage, AgentRun, Objective, ToolCall
from sekira.objectives import cancel_run_record, create_run_for_objective

router = APIRouter(tags=["runs"])


async def _load_run(db: AsyncSession, run_id: uuid.UUID) -> AgentRun:
    run = (await db.execute(select(AgentRun).where(AgentRun.id == run_id))).scalar_one_or_none()
    if run is None:
        raise AppError("not_found", "run not found", status_code=404)
    return run


@router.get("/runs/{run_id}", response_model=AgentRunOut)
async def get_run(
    run_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AgentRunOut:
    run = await _load_run(db, run_id)
    await require_engagement_read(db, run.engagement_id, context)
    return AgentRunOut.from_run(run)


@router.get("/runs/{run_id}/messages", response_model=list[AgentMessageOut])
async def get_run_messages(
    run_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[AgentMessageOut]:
    """Return the persisted prompt/assistant/tool transcript for one run."""

    run = await _load_run(db, run_id)
    await require_engagement_read(db, run.engagement_id, context)
    messages = list(
        (
            await db.execute(
                select(AgentMessage)
                .where(AgentMessage.run_id == run_id)
                .order_by(AgentMessage.id.asc())
            )
        ).scalars()
    )
    return [AgentMessageOut.from_message(message) for message in messages]


@router.get("/runs/{run_id}/tool-calls", response_model=list[ToolCallOut])
async def get_run_tool_calls(
    run_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ToolCallOut]:
    """Return persisted tool invocations for one run in execution order."""

    run = await _load_run(db, run_id)
    await require_engagement_read(db, run.engagement_id, context)
    calls = list(
        (
            await db.execute(
                select(ToolCall)
                .where(ToolCall.run_id == run_id)
                .order_by(ToolCall.started_at.asc())
            )
        ).scalars()
    )
    return [ToolCallOut.from_tool_call(call) for call in calls]


@router.get("/runs/{run_id}/decisions", response_model=list[AgentDecisionOut])
async def get_run_decisions(
    run_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[AgentDecisionOut]:
    """Return the append-only AST-lite decision/reward trace for one run."""

    run = await _load_run(db, run_id)
    await require_engagement_read(db, run.engagement_id, context)
    decisions = list(
        (
            await db.execute(
                select(AgentDecision)
                .where(AgentDecision.run_id == run_id)
                .order_by(AgentDecision.created_at.asc(), AgentDecision.id.asc())
            )
        ).scalars()
    )
    return [AgentDecisionOut.from_decision(decision) for decision in decisions]


@router.post("/runs/{run_id}/cancel", response_model=AgentRunOut)
async def cancel_run(
    run_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AgentRunOut:
    run = await _load_run(db, run_id)
    await require_engagement_write(db, run.engagement_id, context)
    if run.status in {status.value for status in ACTIVE_RUN_STATUSES}:
        await cancel_run_record(db, run, actor_id=context.user.id)
        await db.commit()
    return AgentRunOut.from_run(run)


@router.get("/engagements/{engagement_id}/runs", response_model=list[AgentRunOut])
async def list_runs(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[AgentRunOut]:
    await require_engagement_read(db, engagement_id, context)
    runs = list(
        (
            await db.execute(
                select(AgentRun)
                .where(AgentRun.engagement_id == engagement_id)
                .order_by(AgentRun.created_at.desc())
            )
        ).scalars()
    )
    return [AgentRunOut.from_run(run) for run in runs]


@router.post(
    "/engagements/{engagement_id}/runs",
    response_model=AgentRunOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_run(
    engagement_id: uuid.UUID,
    payload: CreateRunRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AgentRunOut:
    await require_engagement_write(db, engagement_id, context)
    objective = (
        await db.execute(
            select(Objective).where(
                Objective.id == payload.objective_id,
                Objective.engagement_id == engagement_id,
            )
        )
    ).scalar_one_or_none()
    if objective is None:
        raise AppError("not_found", "objective not found", status_code=404)
    budget = payload.budget.model_dump(exclude_none=True) if payload.budget is not None else None
    run = await create_run_for_objective(
        db,
        objective=objective,
        settings=request.app.state.settings,
        budget=budget,
        thread_id=payload.thread_id,
    )
    await write_audit_log(
        db,
        action="run.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="agent_run",
        subject_id=str(run.id),
        attrs={"objective_id": str(objective.id), "budget": run.budget},
        ip=client_ip(request),
    )
    await db.commit()
    await dispatch_run(request, db, run)
    return AgentRunOut.from_run(run)
