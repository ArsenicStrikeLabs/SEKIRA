"""Phase 4 kill-chain event history and ATT&CK coverage-matrix endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read
from sekira.api.deps import get_current_auth, get_db
from sekira.api.schemas import AttackMatrixOut, KillchainEventOut
from sekira.auth import AuthContext
from sekira.killchain import list_killchain_events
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
