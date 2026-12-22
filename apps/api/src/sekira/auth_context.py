"""Shared principal/session context and role checks for the backend kernel.

Feature modules and shared services use these lightweight helpers without
importing the authentication feature slice (which owns password/TOTP/session
issuance). The auth module re-exports them for backward compatibility.
"""

from __future__ import annotations

from dataclasses import dataclass

from sekira_core.roles import Role

from sekira.errors import AppError
from sekira.models import Session as DbSession
from sekira.models import User


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Authenticated user, roles, session row, and presented token hash."""

    user: User
    roles: frozenset[Role]
    session: DbSession
    token_hash: str


def normalize_email(email: str) -> str:
    """Normalize an email address for lookup and throttling keys."""

    return email.strip().lower()


def require_roles(context: AuthContext, *allowed: Role) -> None:
    """Raise forbidden unless the principal has at least one allowed role."""

    if not context.roles.intersection(allowed):
        raise AppError(
            "forbidden",
            "insufficient role for this operation",
            status_code=403,
            details={"required_roles": [role.value for role in allowed]},
        )


__all__ = ["AuthContext", "normalize_email", "require_roles"]
