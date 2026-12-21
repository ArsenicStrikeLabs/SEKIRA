"""Phase 4 kill-chain event history and ATT&CK coverage-matrix endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.schemas import (
    AttackMatrixOut,
    KillchainEventOut,
    KillchainTransitionRequest,
)
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.killchain import list_killchain_events, transition_objective
from sekira.models import Objective
from sekira.stats import attack_matrix

router = APIRouter(tags=["killchain"])


@router.get(
    "/engagements/{engagement_id}/killchain/events",
    response_model=list[KillchainEventOut],
)
async def get_killchain_events(
    engagement_id: uuid.UUID,
    objective_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status", max_length=16),
    limit: int = Query(default=100, ge=1, le=500),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[KillchainEventOut]:
    await require_engagement_read(db, engagement_id, context)
    events = await list_killchain_events(
        db,
        engagement_id=engagement_id,
        objective_id=objective_id,
        status=status_filter,
        limit=limit,
    )
    return [KillchainEventOut.from_event(event) for event in events]


@router.get("/engagements/{engagement_id}/attack-matrix", response_model=AttackMatrixOut)
async def get_attack_matrix(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AttackMatrixOut:
    await require_engagement_read(db, engagement_id, context)
    return AttackMatrixOut.model_validate(await attack_matrix(db, engagement_id))


@router.post(
    "/engagements/{engagement_id}/killchain/transition",
    response_model=KillchainEventOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_killchain_transition(
    engagement_id: uuid.UUID,
    payload: KillchainTransitionRequest,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> KillchainEventOut:
    """Record an operator transition through the same approval-gated service."""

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
        raise AppError("not_found", "objective not found in this engagement", status_code=404)
    event = await transition_objective(
        db,
        objective=objective,
        to_stage=payload.to_stage,
        attack_technique=payload.attack_technique,
        reason=payload.reason,
        approval_id=payload.approval_id,
        settings=settings,
        actor_type="user",
        actor_id=context.user.id,
    )
    await db.commit()
    return KillchainEventOut.from_event(event)
