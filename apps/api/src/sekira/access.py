"""Engagement-scoped authorization helpers.

Global RBAC roles (admin/operator/viewer/auditor) are combined with the
engagement membership role (owner/member/viewer). Admins bypass membership,
which preserves the Phase 0 SSE ACL behavior; every other resource requires
membership and write operations reject engagement viewers.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sekira_core.roles import Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth import AuthContext
from sekira.errors import AppError
from sekira.models import Engagement, EngagementMember

ENGAGEMENT_WRITE_ROLES: frozenset[str] = frozenset({"owner", "member"})


@dataclass(frozen=True, slots=True)
class EngagementAccess:
    """Resolved access decision for one engagement."""

    engagement: Engagement
    membership_role: str | None
    is_admin: bool

    @property
    def can_write(self) -> bool:
        return self.is_admin or self.membership_role in ENGAGEMENT_WRITE_ROLES


async def get_engagement_access(
    db: AsyncSession,
    engagement_id: uuid.UUID,
    context: AuthContext,
    *,
    require_write: bool = False,
) -> EngagementAccess:
    """Load an engagement and enforce membership/write authorization."""

    engagement = (
        await db.execute(select(Engagement).where(Engagement.id == engagement_id))
    ).scalar_one_or_none()
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    is_admin = Role.ADMIN in context.roles
    membership_role = (
        await db.execute(
            select(EngagementMember.role).where(
                EngagementMember.engagement_id == engagement_id,
                EngagementMember.user_id == context.user.id,
            )
        )
    ).scalar_one_or_none()
    if membership_role is None and not is_admin:
        raise AppError("forbidden", "not a member of this engagement", status_code=403)
    access = EngagementAccess(
        engagement=engagement,
        membership_role=membership_role,
        is_admin=is_admin,
    )
    if require_write and not access.can_write:
        raise AppError(
            "forbidden",
            "engagement membership does not allow modifications",
            status_code=403,
        )
    return access


async def require_engagement_read(
    db: AsyncSession, engagement_id: uuid.UUID, context: AuthContext
) -> EngagementAccess:
    return await get_engagement_access(db, engagement_id, context, require_write=False)


async def require_engagement_write(
    db: AsyncSession, engagement_id: uuid.UUID, context: AuthContext
) -> EngagementAccess:
    return await get_engagement_access(db, engagement_id, context, require_write=True)


def require_operator(context: AuthContext) -> None:
    """Require a global operator/admin role for create/delete operations."""

    if not context.roles.intersection({Role.ADMIN, Role.OPERATOR}):
        raise AppError(
            "forbidden",
            "insufficient role for this operation",
            status_code=403,
            details={"required_roles": ["admin", "operator"]},
        )
