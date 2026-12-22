"""Engagement-scoped kill switch endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_write, require_operator
from sekira.api.deps import get_current_auth, get_db
from sekira.auth import AuthContext
from sekira.engagements.schemas import EngagementOut
from sekira.errors import AppError
from sekira.killswitch import kill_engagement, reset_engagement_killswitch
from sekira.killswitch.schemas import KillSwitchOut

router = APIRouter(tags=["killswitch"])


@router.post("/engagements/{engagement_id}/killswitch", response_model=KillSwitchOut)
@router.post("/engagements/{engagement_id}/kill-switch", response_model=KillSwitchOut)
async def post_engagement_killswitch(
    engagement_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> KillSwitchOut:
    await require_engagement_write(db, engagement_id, context)
    require_operator(context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    counts = await kill_engagement(
        db,
        engagement_id=engagement_id,
        context=context,
        runtime=runtime,
        settings=request.app.state.settings,
        registry=request.app.state.pty_registry,
    )
    await db.commit()
    return KillSwitchOut(scope="engagement", target_id=engagement_id, **counts)


@router.post("/engagements/{engagement_id}/killswitch/reset", response_model=EngagementOut)
@router.post("/engagements/{engagement_id}/kill-switch/reset", response_model=EngagementOut)
async def post_engagement_killswitch_reset(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementOut:
    access = await require_engagement_write(db, engagement_id, context)
    require_operator(context)
    engagement = await reset_engagement_killswitch(db, engagement_id=engagement_id, context=context)
    await db.commit()
    await db.refresh(engagement)
    return EngagementOut.from_engagement(engagement, membership_role=access.membership_role)
