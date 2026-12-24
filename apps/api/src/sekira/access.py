"""Engagement-scoped authorization helpers.

Global RBAC roles (admin/operator/viewer/auditor) are combined with the
engagement membership role (owner/member/viewer). Admins bypass membership,
which preserves the SSE ACL behavior; every other resource requires
membership and write operations reject engagement viewers.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sekira_core.roles import Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth_context import AuthContext, require_roles
from sekira.errors import AppError
from sekira.models import Engagement, EngagementMember

ENGAGEMENT_WRITE_ROLES: frozenset[str] = frozenset({"owner", "member"})
# Global viewer/auditor accounts are read-only for engagement data regardless
# of what membership role a database row happens to grant, matching the SPA
# permission check.
GLOBAL_WRITE_ROLES: frozenset[Role] = frozenset({Role.ADMIN, Role.OPERATOR})


@dataclass(frozen=True, slots=True)
class EngagementAccess:
    """Resolved access decision for one engagement."""

    engagement: Engagement
    membership_role: str | None
    is_admin: bool
    global_roles: frozenset[Role] = frozenset()

    @property
    def effective_role(self) -> str | None:
        """Role that determines this caller's effective engagement permissions."""

        return "admin" if self.is_admin else self.membership_role

    @property
    def can_write(self) -> bool:
        # Admin bypasses membership; everyone else needs a global write role
        # AND a writable engagement membership role.
        if self.is_admin:
            return True
        return bool(
            self.global_roles.intersection(GLOBAL_WRITE_ROLES)
            and self.membership_role in ENGAGEMENT_WRITE_ROLES
        )

    @property
    def can_decide_approval(self) -> bool:
        """Approval decisions are reserved for engagement owners and global admins."""

        return self.is_admin or self.membership_role == "owner"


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
        global_roles=context.roles,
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
    """Authorize read access to one engagement."""

    return await get_engagement_access(db, engagement_id, context, require_write=False)


async def require_engagement_write(
    db: AsyncSession, engagement_id: uuid.UUID, context: AuthContext
) -> EngagementAccess:
    """Authorize write access to one engagement."""

    return await get_engagement_access(db, engagement_id, context, require_write=True)


def require_admin(context: AuthContext) -> None:
    """Require a global admin role for administrative resources."""

    require_roles(context, Role.ADMIN)


async def visible_engagement_ids(
    db: AsyncSession, context: AuthContext
) -> frozenset[uuid.UUID] | None:
    """Return engagement ids visible to the caller; ``None`` means all (admin)."""

    if Role.ADMIN in context.roles:
        return None
    return frozenset(
        (
            await db.execute(
                select(EngagementMember.engagement_id).where(
                    EngagementMember.user_id == context.user.id
                )
            )
        ).scalars()
    )


def require_operator(context: AuthContext) -> None:
    """Require a global operator/admin role for create/delete operations."""

    if not context.roles.intersection({Role.ADMIN, Role.OPERATOR}):
        raise AppError(
            "forbidden",
            "insufficient role for this operation",
            status_code=403,
            details={"required_roles": ["admin", "operator"]},
        )
