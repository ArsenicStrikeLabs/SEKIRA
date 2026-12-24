"""Objective read/update/delete, execute, and cancel endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.agent.htn import list_latest_objective_tasks
from sekira.agent.schemas import AgentRunOut
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip, dispatch_run
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.errors import AppError
from sekira.models import Objective
from sekira.objectives import (
    cancel_objective,
    create_run_for_objective,
    delete_objective,
    update_objective,
)
from sekira.objectives.schemas import (
    ExecuteObjectiveRequest,
    ObjectiveOut,
    ObjectiveTaskOut,
    ObjectiveUpdateRequest,
)

router = APIRouter(prefix="/objectives", tags=["objectives"])


async def _load_objective(db: AsyncSession, objective_id: uuid.UUID) -> Objective:
    objective = (
        await db.execute(select(Objective).where(Objective.id == objective_id))
    ).scalar_one_or_none()
    if objective is None:
        raise AppError("not_found", "objective not found", status_code=404)
    return objective


@router.get("/{objective_id}", response_model=ObjectiveOut)
async def get_objective(
    objective_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ObjectiveOut:
    objective = await _load_objective(db, objective_id)
    await require_engagement_read(db, objective.engagement_id, context)
    return ObjectiveOut.from_objective(objective)


@router.get("/{objective_id}/tasks", response_model=list[ObjectiveTaskOut])
async def get_objective_tasks(
    objective_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ObjectiveTaskOut]:
    objective = await _load_objective(db, objective_id)
    await require_engagement_read(db, objective.engagement_id, context)
    tasks = await list_latest_objective_tasks(db, objective_id)
    return [ObjectiveTaskOut.from_task(task) for task in tasks]


@router.patch("/{objective_id}", response_model=ObjectiveOut)
async def patch_objective(
    objective_id: uuid.UUID,
    payload: ObjectiveUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ObjectiveOut:
    objective = await _load_objective(db, objective_id)
    await require_engagement_write(db, objective.engagement_id, context)
    fields = payload.model_fields_set
    updated = await update_objective(
        db,
        objective,
        title=payload.title,
        description=payload.description,
        description_provided="description" in fields,
        target_stage=payload.target_stage,
        attack_tactic=payload.attack_tactic,
        attack_technique=payload.attack_technique,
        attack_technique_provided="attack_technique" in fields,
        success_criteria=payload.success_criteria,
        constraints=payload.constraints,
        risk_level=payload.risk_level.value if payload.risk_level is not None else None,
        status=payload.status.value if payload.status is not None else None,
        company_id=payload.company_id,
        company_id_provided="company_id" in fields,
        approval_id=payload.approval_id,
        settings=request.app.state.settings,
        actor_type="user",
        actor_id=context.user.id,
        reason="objective update",
    )
    await write_audit_log(
        db,
        action="objective.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=updated.engagement_id,
        subject_type="objective",
        subject_id=str(updated.id),
        attrs={"fields": sorted(fields)},
        ip=client_ip(request),
    )
    await db.commit()
    return ObjectiveOut.from_objective(updated)


@router.delete("/{objective_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_objective(
    objective_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    objective = await _load_objective(db, objective_id)
    await require_engagement_write(db, objective.engagement_id, context)
    await write_audit_log(
        db,
        action="objective.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=objective.engagement_id,
        subject_type="objective",
        subject_id=str(objective.id),
        attrs={"title": objective.title},
        ip=client_ip(request),
    )
    await delete_objective(db, objective)
    await db.commit()


@router.post("/{objective_id}/execute", response_model=AgentRunOut)
async def execute_objective(
    objective_id: uuid.UUID,
    request: Request,
    payload: ExecuteObjectiveRequest | None = None,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AgentRunOut:
    objective = await _load_objective(db, objective_id)
    await require_engagement_write(db, objective.engagement_id, context)
    budget = (
        payload.budget.model_dump(exclude_none=True)
        if payload is not None and payload.budget is not None
        else None
    )
    run = await create_run_for_objective(
        db,
        objective=objective,
        settings=request.app.state.settings,
        budget=budget,
        thread_id=payload.thread_id if payload is not None else None,
    )
    await write_audit_log(
        db,
        action="objective.execute",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=objective.engagement_id,
        subject_type="objective",
        subject_id=str(objective.id),
        attrs={"run_id": str(run.id), "budget": run.budget},
        ip=client_ip(request),
    )
    await db.commit()
    await dispatch_run(request, db, run)
    return AgentRunOut.from_run(run)


@router.post("/{objective_id}/cancel", response_model=ObjectiveOut)
async def cancel_objective_route(
    objective_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ObjectiveOut:
    objective = await _load_objective(db, objective_id)
    await require_engagement_write(db, objective.engagement_id, context)
    runs = await cancel_objective(db, objective, context=context)
    await write_audit_log(
        db,
        action="objective.cancel",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=objective.engagement_id,
        subject_type="objective",
        subject_id=str(objective.id),
        attrs={"cancelled_runs": [str(run.id) for run in runs]},
        ip=client_ip(request),
    )
    await db.commit()
    return ObjectiveOut.from_objective(objective)
