"""Shared Phase 1 domain vocabularies.

These enums are used by the API, worker, database checks, and tests so that
status values cannot drift between processes. They intentionally mirror the
values documented in ``docs/internal/features-and-modules.md`` and
``docs/internal/postgresql-data-model.md``.
"""

from __future__ import annotations

from enum import StrEnum


class AgentRole(StrEnum):
    """LLM roles used for profile selection and per-role statistics."""

    PLANNER = "planner"
    EXECUTOR = "executor"
    REPORTER = "reporter"
    JUDGE = "judge"


AGENT_ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in AgentRole)


class RiskLevel(StrEnum):
    """Human-in-the-loop risk classification from the security model."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


RISK_LEVEL_VALUES: tuple[str, ...] = tuple(level.value for level in RiskLevel)


class EngagementStatus(StrEnum):
    """Lifecycle states of an authorized engagement."""

    DRAFT = "draft"
    ACTIVE = "active"
    CLOSED = "closed"
    ARCHIVED = "archived"


ENGAGEMENT_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in EngagementStatus)


class ObjectiveStatus(StrEnum):
    """Lifecycle states of an operator objective."""

    DRAFT = "draft"
    ACTIVE = "active"
    ACHIEVED = "achieved"
    PARTIALLY_ACHIEVED = "partially_achieved"
    NOT_ACHIEVED = "not_achieved"
    CANCELLED = "cancelled"


OBJECTIVE_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ObjectiveStatus)


class TargetAssetKind(StrEnum):
    """Accepted target asset kinds for engagement scope modelling."""

    HOST = "host"
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"
    SERVICE = "service"
    OTHER = "other"


TARGET_ASSET_KIND_VALUES: tuple[str, ...] = tuple(kind.value for kind in TargetAssetKind)


class TargetAssetStatus(StrEnum):
    """Coverage status values for a target asset."""

    NEW = "new"
    DISCOVERED = "discovered"
    TESTED = "tested"
    FINDING = "finding"
    CLEAN = "clean"
    NOT_APPLICABLE = "not_applicable"


TARGET_ASSET_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in TargetAssetStatus)


class ScopeAction(StrEnum):
    """Allow/deny semantics of a scope rule (default is deny)."""

    ALLOW = "allow"
    DENY = "deny"


SCOPE_ACTION_VALUES: tuple[str, ...] = tuple(action.value for action in ScopeAction)


class RunStatus(StrEnum):
    """Agent run lifecycle and stop reasons."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"


RUN_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in RunStatus)

# Statuses that can still be stopped by a kill switch/cancel request.
ACTIVE_RUN_STATUSES: frozenset[RunStatus] = frozenset({RunStatus.QUEUED, RunStatus.RUNNING})
