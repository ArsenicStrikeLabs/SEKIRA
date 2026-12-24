"""Derived ADR-0008 analytics endpoints (read-only projections)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read
from sekira.analytics import (
    agent_performance_metrics,
    attack_heatmap,
    attack_path_dag,
    killchain_flow,
)
from sekira.analytics.schemas import (
    AgentPerformanceMetricsOut,
    AttackHeatmapOut,
    AttackPathDagOut,
    KillchainFlowOut,
)
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.auth import AuthContext
from sekira.config import Settings

router = APIRouter(tags=["analytics"])


@router.get("/engagements/{engagement_id}/attack-paths", response_model=AttackPathDagOut)
async def get_attack_paths(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AttackPathDagOut:
    await require_engagement_read(db, engagement_id, context)
    return AttackPathDagOut.model_validate(
        await attack_path_dag(db, engagement_id, settings=settings)
    )


@router.get("/engagements/{engagement_id}/attack-heatmap", response_model=AttackHeatmapOut)
async def get_attack_heatmap(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AttackHeatmapOut:
    await require_engagement_read(db, engagement_id, context)
    return AttackHeatmapOut.model_validate(await attack_heatmap(db, engagement_id))


@router.get("/engagements/{engagement_id}/killchain/flow", response_model=KillchainFlowOut)
async def get_killchain_flow(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> KillchainFlowOut:
    await require_engagement_read(db, engagement_id, context)
    return KillchainFlowOut.model_validate(await killchain_flow(db, engagement_id))


@router.get(
    "/engagements/{engagement_id}/agent-metrics",
    response_model=AgentPerformanceMetricsOut,
)
async def get_agent_metrics(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AgentPerformanceMetricsOut:
    await require_engagement_read(db, engagement_id, context)
    return AgentPerformanceMetricsOut.model_validate(
        await agent_performance_metrics(db, engagement_id, settings=settings)
    )
