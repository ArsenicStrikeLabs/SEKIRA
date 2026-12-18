"""RBAC roles for local SEKIRA accounts."""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"
    AUDITOR = "auditor"


ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in Role)

# Roles allowed to trigger the kill switch and approve high-impact actions.
OPERATOR_ROLES: frozenset[Role] = frozenset({Role.ADMIN, Role.OPERATOR})
# Roles allowed to read the append-only audit log.
AUDIT_READ_ROLES: frozenset[Role] = frozenset({Role.ADMIN, Role.AUDITOR})


def normalize_roles(roles: Iterable[str | Role]) -> frozenset[Role]:
    """Validate and normalize role names, raising ``ValueError`` on unknown roles."""

    normalized: set[Role] = set()
    for role in roles:
        try:
            normalized.add(role if isinstance(role, Role) else Role(role))
        except ValueError as exc:
            raise ValueError(f"Unknown role: {role!r}") from exc
    return frozenset(normalized)


def has_any_role(user_roles: Iterable[str | Role], allowed: Iterable[str | Role]) -> bool:
    """Return True when the user holds at least one of the allowed roles."""

    return bool(normalize_roles(user_roles) & normalize_roles(allowed))
