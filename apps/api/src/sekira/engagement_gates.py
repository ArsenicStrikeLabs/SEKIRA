"""Shared engagement lifecycle and execution-prerequisite gates.

These helpers are used by objectives, shell sessions, C2 sessions, and MCP
execution so every Phase 2 execution path enforces the same active/period/RoE/
scope prerequisites and engagement kill-switch latch.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sekira_core.domain import EngagementStatus
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.models import Company, Engagement, EngagementMember, ScopeRule, TargetAsset
from sekira.validation import normalize_utc_datetime


def _now() -> datetime:
    return datetime.now(UTC)


def ensure_engagement_period(engagement: Engagement, *, now: datetime) -> None:
    """Reject activities outside an engagement's authorized period."""

    starts_at = normalize_utc_datetime(engagement.starts_at, "starts_at")
    ends_at = normalize_utc_datetime(engagement.ends_at, "ends_at")
    if starts_at is not None and now < starts_at:
        raise AppError(
            "conflict",
            "engagement has not started yet",
            status_code=409,
        )
    if ends_at is not None and now > ends_at:
        raise AppError(
            "conflict",
            "engagement period has ended",
            status_code=409,
        )


async def engagement_for_activity(db: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
    """Load an engagement that is open and inside its authorized period."""

    engagement = await db.get(Engagement, engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    if engagement.status not in {
        EngagementStatus.ACTIVE.value,
        EngagementStatus.DRAFT.value,
    }:
        raise AppError(
            "conflict",
            "engagement is closed or archived",
            status_code=409,
        )
    ensure_engagement_period(engagement, now=_now())
    return engagement


async def ensure_engagement_ready_for_execution(db: AsyncSession, engagement: Engagement) -> None:
    """Enforce the documented pre-activity engagement prerequisites.

    Before any run, shell, C2, or MCP execution the engagement must be active,
    inside its period, have an owner, and contain at least one company,
    approved target asset, and allow-list scope rule. The engagement kill
    switch also rejects new execution until explicitly reset.
    """

    if engagement.kill_switched_at is not None:
        raise AppError(
            "killswitch_active",
            "engagement kill switch is active",
            status_code=409,
        )
    if engagement.status != EngagementStatus.ACTIVE.value:
        raise AppError(
            "conflict",
            "engagement must be active before executing objectives",
            status_code=409,
        )
    if engagement.starts_at is None or engagement.ends_at is None:
        raise AppError(
            "conflict",
            "engagement must define a start and end period before executing objectives",
            status_code=409,
        )
    if engagement.roe_artifact_id is None:
        raise AppError(
            "conflict",
            "engagement must reference a RoE artifact before executing objectives",
            status_code=409,
        )
    ensure_engagement_period(engagement, now=_now())
    owner_id = (
        await db.execute(
            select(EngagementMember.user_id).where(
                EngagementMember.engagement_id == engagement.id,
                EngagementMember.role == "owner",
            )
        )
    ).first()
    if owner_id is None:
        raise AppError(
            "conflict",
            "engagement must have an owner before executing objectives",
            status_code=409,
        )
    company_id = (
        await db.execute(select(Company.id).where(Company.engagement_id == engagement.id).limit(1))
    ).first()
    asset_id = (
        await db.execute(
            select(TargetAsset.id).where(TargetAsset.engagement_id == engagement.id).limit(1)
        )
    ).first()
    allow_rule_id = (
        await db.execute(
            select(ScopeRule.id)
            .where(
                ScopeRule.engagement_id == engagement.id,
                ScopeRule.action == "allow",
            )
            .limit(1)
        )
    ).first()
    if company_id is None or asset_id is None or allow_rule_id is None:
        raise AppError(
            "conflict",
            "engagement requires a company, target asset, and allow scope rule "
            "before executing objectives",
            status_code=409,
        )


__all__ = [
    "engagement_for_activity",
    "ensure_engagement_period",
    "ensure_engagement_ready_for_execution",
]
