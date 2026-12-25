"""SQLAlchemy models for the foundation and core tables."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sekira_core.domain import (
    AGENT_DECISION_OUTCOME_VALUES,
    APPROVAL_STATUS_VALUES,
    C2_PROTOCOL_VALUES,
    C2_SESSION_STATUS_VALUES,
    CHAT_MESSAGE_ROLE_VALUES,
    ENGAGEMENT_STATUS_VALUES,
    FINDING_SEVERITY_VALUES,
    FINDING_STATUS_VALUES,
    GRAPH_EDGE_KIND_VALUES,
    GRAPH_EDGE_STATUS_VALUES,
    GRAPH_LIFECYCLE_STATUS_VALUES,
    GRAPH_NODE_KIND_VALUES,
    GRAPH_SOURCE_VALUES,
    KILLCHAIN_EVENT_STATUS_VALUES,
    MCP_SERVER_STATUS_VALUES,
    MCP_TRANSPORT_VALUES,
    OBJECTIVE_STATUS_VALUES,
    OBJECTIVE_TASK_STATUS_VALUES,
    PLAYBOOK_RUN_STATUS_VALUES,
    PLAYBOOK_STEP_STATUS_VALUES,
    REPORT_FORMAT_VALUES,
    REPORT_STATUS_VALUES,
    RISK_LEVEL_VALUES,
    RUN_STATUS_VALUES,
    SCOPE_ACTION_VALUES,
    SHELL_SESSION_MODE_VALUES,
    SHELL_SESSION_STATUS_VALUES,
    TARGET_ASSET_KIND_VALUES,
    TARGET_ASSET_STATUS_VALUES,
    TOOL_CALL_SOURCE_VALUES,
    TRAFFIC_KIND_VALUES,
)
from sekira_core.events import PERSISTABLE_EVENT_TYPES
from sekira_core.killchain import KillChainStage
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sekira.db import Base


def _quoted_values(values: tuple[str, ...]) -> str:
    """Render enum values for a SQL ``IN`` check constraint."""

    return ", ".join(f"'{value}'" for value in values)


def _stage_values() -> list[str]:
    return [stage.value for stage in KillChainStage]


def _event_type_values() -> list[str]:
    return sorted(event_type.value for event_type in PERSISTABLE_EVENT_TYPES)


killchain_stage_enum = Enum(
    KillChainStage,
    name="killchain_stage",
    values_callable=lambda _enum: _stage_values(),
    native_enum=True,
    validate_strings=True,
    create_type=False,
)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)
    nickname: Mapped[str] = mapped_column(String(256), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    totp_secret_enc: Mapped[str] = mapped_column(Text, nullable=False)
    last_totp_step: Mapped[int | None] = mapped_column(BigInteger(), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    roles: Mapped[list[Role]] = relationship(
        secondary="user_roles", lazy="selectin", order_by="Role.name"
    )
    sessions: Mapped[list[Session]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)


class UserRole(Base):
    __tablename__ = "user_roles"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True
    )


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    user: Mapped[User] = relationship(back_populates="sessions")

    __table_args__ = (Index("ix_sessions_user_id", "user_id"),)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        Index("ix_login_attempts_scope_key_time", "scope", "key_hash", "attempted_at"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    attrs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, server_default=text("''"))
    hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_engagement_id", "engagement_id"),
    )


class AuditChainState(Base):
    """External singleton anchor for the global audit hash chain head.

    Keeping the expected row count and head hash outside ``audit_logs`` lets
    chain verification detect tail deletion and full-table truncation even
    when database triggers are temporarily disabled.
    """

    __tablename__ = "audit_chain_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    last_id: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    row_count: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False, server_default=text("''"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (CheckConstraint("id = 1", name="ck_audit_chain_state_singleton"),)


class Engagement(Base):
    __tablename__ = "engagements"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    client_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'active'"))
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Artifacts (RoE documents) are stored separately; the id is a forward
    # reference so the engagement contract can be fixed now.
    roe_artifact_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    # Engagement-level kill switch. While set, execution tools, new shells, C2
    # sessions, and MCP tool calls are rejected until an operator resets it.
    kill_switched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    kill_switched_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    members: Mapped[list[EngagementMember]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan", passive_deletes=True
    )
    companies: Mapped[list[Company]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(ENGAGEMENT_STATUS_VALUES)})",
            name="ck_engagements_status",
        ),
        CheckConstraint(
            "ends_at IS NULL OR starts_at IS NULL OR ends_at >= starts_at",
            name="ck_engagements_period",
        ),
        Index("ix_engagements_status", "status"),
    )


class EngagementMember(Base):
    __tablename__ = "engagement_members"

    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'member'"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    engagement: Mapped[Engagement] = relationship(back_populates="members")

    __table_args__ = (
        CheckConstraint(
            "role IN ('owner', 'member', 'viewer')",
            name="ck_engagement_members_role",
        ),
    )


class Company(Base):
    """A client company inside one engagement; owns target assets."""

    __tablename__ = "companies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    engagement: Mapped[Engagement] = relationship(back_populates="companies")
    target_assets: Mapped[list[TargetAsset]] = relationship(
        back_populates="company", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        UniqueConstraint("engagement_id", "name", name="uq_companies_engagement_name"),
        Index("ix_companies_engagement_id", "engagement_id"),
    )


class TargetAsset(Base):
    """An engagement-scoped host/domain/service used for coverage statistics."""

    __tablename__ = "target_assets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    company_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("companies.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    discovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, server_default=text("'new'"))
    # ``metadata`` is reserved by SQLAlchemy's declarative API, so the Python
    # attribute is named ``asset_metadata`` while the column keeps the contract.
    asset_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    company: Mapped[Company] = relationship(back_populates="target_assets")

    __table_args__ = (
        CheckConstraint(
            f"kind IN ({_quoted_values(TARGET_ASSET_KIND_VALUES)})",
            name="ck_target_assets_kind",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(TARGET_ASSET_STATUS_VALUES)})",
            name="ck_target_assets_status",
        ),
        CheckConstraint("length(btrim(value)) > 0", name="ck_target_assets_value"),
        UniqueConstraint(
            "engagement_id", "company_id", "kind", "value", name="uq_target_assets_identity"
        ),
        Index("ix_target_assets_engagement_id", "engagement_id"),
        Index("ix_target_assets_company_id", "company_id"),
    )


class ScopeRule(Base):
    """An allow or deny rule; the scope guard defaults to deny when no rule matches."""

    __tablename__ = "scope_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(8), nullable=False)
    target_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    ports: Mapped[list[int]] = mapped_column(
        ARRAY(Integer), nullable=False, server_default=text("'{}'::integer[]")
    )
    protocols: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=text("'{}'::text[]")
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"action IN ({_quoted_values(SCOPE_ACTION_VALUES)})",
            name="ck_scope_rules_action",
        ),
        CheckConstraint("length(btrim(target_pattern)) > 0", name="ck_scope_rules_target"),
        # Identical normalized rules are rejected so scope evaluation cannot
        # become ambiguous or accumulate duplicate allow entries.
        UniqueConstraint(
            "engagement_id",
            "action",
            "target_pattern",
            "ports",
            "protocols",
            name="uq_scope_rules_identity",
        ),
        Index("ix_scope_rules_engagement_id", "engagement_id"),
        Index("ix_scope_rules_engagement_action", "engagement_id", "action"),
    )


class Objective(Base):
    """The operator's desired final kill-chain outcome for an engagement."""

    __tablename__ = "objectives"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    company_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("companies.id", ondelete="SET NULL"), nullable=True
    )
    # Findings are stored separately; the identifier is a nullable FK to findings.
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    c2_session_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("c2_sessions.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_stage: Mapped[KillChainStage] = mapped_column(killchain_stage_enum, nullable=False)
    attack_tactic: Mapped[str] = mapped_column(String(16), nullable=False)
    attack_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    success_criteria: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    constraints: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'medium'")
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'draft'"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    engagement: Mapped[Engagement] = relationship()
    company: Mapped[Company | None] = relationship()

    __table_args__ = (
        CheckConstraint(
            f"risk_level IN ({_quoted_values(RISK_LEVEL_VALUES)})",
            name="ck_objectives_risk_level",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(OBJECTIVE_STATUS_VALUES)})",
            name="ck_objectives_status",
        ),
        CheckConstraint(
            "jsonb_typeof(success_criteria) = 'array'", name="ck_objectives_success_criteria"
        ),
        CheckConstraint("jsonb_typeof(constraints) = 'array'", name="ck_objectives_constraints"),
        CheckConstraint("length(btrim(title)) > 0", name="ck_objectives_title"),
        Index("ix_objectives_engagement_id", "engagement_id"),
        Index("ix_objectives_engagement_status", "engagement_id", "status"),
        Index("ix_objectives_engagement_stage", "engagement_id", "target_stage"),
    )


class ObjectiveTask(Base):
    """One HTN-lite task in a persisted objective decomposition plan."""

    __tablename__ = "objective_tasks"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    objective_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True
    )
    parent_task_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objective_tasks.id", ondelete="SET NULL"), nullable=True
    )
    plan_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    task_key: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    method_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    stage: Mapped[KillChainStage | None] = mapped_column(killchain_stage_enum, nullable=True)
    tactic: Mapped[str | None] = mapped_column(String(16), nullable=True)
    technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'pending'")
    )
    preconditions: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    effects: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    order_index: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(OBJECTIVE_TASK_STATUS_VALUES)})",
            name="ck_objective_tasks_status",
        ),
        CheckConstraint(
            "jsonb_typeof(preconditions) = 'array'", name="ck_objective_tasks_preconditions"
        ),
        CheckConstraint("jsonb_typeof(effects) = 'array'", name="ck_objective_tasks_effects"),
        CheckConstraint("plan_version >= 1", name="ck_objective_tasks_plan_version"),
        CheckConstraint("length(btrim(task_key)) > 0", name="ck_objective_tasks_task_key"),
        UniqueConstraint(
            "objective_id", "plan_version", "task_key", name="uq_objective_tasks_plan_key"
        ),
        Index("ix_objective_tasks_objective_version", "objective_id", "plan_version"),
        Index("ix_objective_tasks_run_id", "run_id"),
        Index("ix_objective_tasks_engagement_id", "engagement_id"),
    )


class LlmProfile(Base):
    """A model-agnostic LiteLLM profile bound to optional agent roles."""

    __tablename__ = "llm_profiles"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    # NULL means a global profile managed from /settings/llm.
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=True
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    model: Mapped[str] = mapped_column(Text, nullable=False)
    base_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    # OpenBao KV v2 path such as openbao://kv/sekira/llm/default. The API key
    # itself is never stored in PostgreSQL or returned by the API.
    api_key_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    params: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    fallback: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    # Subset of planner/executor/reporter/judge. Kept separate from generation
    # parameters so role selection remains explicit and queryable.
    roles: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "engagement_id",
            "name",
            name="uq_llm_profiles_scope_name",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint("position('/' in model) > 0", name="ck_llm_profiles_model"),
        Index("ix_llm_profiles_engagement_id", "engagement_id"),
        Index("ix_llm_profiles_is_default", "is_default"),
    )


class LlmCall(Base):
    """One provider attempt, including failed and fallback attempts."""

    __tablename__ = "llm_calls"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    profile_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("llm_profiles.id", ondelete="SET NULL"), nullable=True
    )
    model: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    request_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    response_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    cache_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, server_default=text("0"))
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    first_token_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_fallback: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('success', 'error', 'timeout', 'budget_exhausted')",
            name="ck_llm_calls_status",
        ),
        CheckConstraint(
            "request_tokens >= 0 AND response_tokens >= 0 AND cache_tokens >= 0 "
            "AND cost_usd >= 0 AND latency_ms >= 0",
            name="ck_llm_calls_usage",
        ),
        Index("ix_llm_calls_engagement_created", "engagement_id", "created_at"),
        Index("ix_llm_calls_engagement_model", "engagement_id", "model"),
        Index("ix_llm_calls_run_id", "run_id"),
        Index("ix_llm_calls_profile_id", "profile_id"),
    )


class AgentRun(Base):
    """A planner/executor run for one objective."""

    __tablename__ = "agent_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    # Chat threads and playbook runs are linked explicitly.
    thread_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_threads.id", ondelete="SET NULL"), nullable=True
    )
    playbook_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("playbook_runs.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'queued'"))
    stage: Mapped[KillChainStage | None] = mapped_column(killchain_stage_enum, nullable=True)
    budget: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    usage: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    objective: Mapped[Objective | None] = relationship()

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(RUN_STATUS_VALUES)})", name="ck_agent_runs_status"
        ),
        # Database-level guarantee that at most one queued/running run exists
        # per objective, closing the check-then-insert TOCTOU window.
        Index(
            "uq_agent_runs_active_objective",
            "objective_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running') AND objective_id IS NOT NULL"),
        ),
        Index("ix_agent_runs_engagement_id", "engagement_id"),
        Index("ix_agent_runs_engagement_status", "engagement_id", "status"),
        Index("ix_agent_runs_objective_id", "objective_id"),
        Index("ix_agent_runs_created_at", "created_at"),
    )


class AgentMessage(Base):
    """A stored planner/executor/observer message for an agent run."""

    __tablename__ = "agent_messages"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tool_calls.id", ondelete="SET NULL"), nullable=True
    )
    token_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint(
            "role IN ('system', 'user', 'assistant', 'tool')", name="ck_agent_messages_role"
        ),
        Index("ix_agent_messages_run_id", "run_id"),
    )


class ToolCall(Base):
    """A policy-guarded agent tool invocation."""

    __tablename__ = "tool_calls"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=False
    )
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'internal'")
    )
    arguments: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'running'")
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"source IN ({_quoted_values(TOOL_CALL_SOURCE_VALUES)})",
            name="ck_tool_calls_source",
        ),
        CheckConstraint(
            "status IN ('running', 'success', 'error', 'denied')", name="ck_tool_calls_status"
        ),
        Index("ix_tool_calls_run_id", "run_id"),
        Index("ix_tool_calls_engagement_id", "engagement_id"),
    )


class AgentDecision(Base):
    """Append-only AST-lite decision trace and grounded reward record."""

    __tablename__ = "agent_decisions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="CASCADE"), nullable=False
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    task_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objective_tasks.id", ondelete="SET NULL"), nullable=True
    )
    parent_decision_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_decisions.id", ondelete="SET NULL"), nullable=True
    )
    iteration: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    chosen_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    thought: Mapped[str | None] = mapped_column(Text, nullable=True)
    chosen_tool: Mapped[str | None] = mapped_column(Text, nullable=True)
    chosen_arguments: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    chosen_final: Mapped[str | None] = mapped_column(Text, nullable=True)
    candidates: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    scores: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    stage: Mapped[KillChainStage | None] = mapped_column(killchain_stage_enum, nullable=True)
    tactic: Mapped[str | None] = mapped_column(String(16), nullable=True)
    technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(24), nullable=True)
    reward: Mapped[float] = mapped_column(Float, nullable=False, server_default=text("0"))
    reward_breakdown: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    observation_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tool_calls.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint(
            f"outcome IS NULL OR outcome IN ({_quoted_values(AGENT_DECISION_OUTCOME_VALUES)})",
            name="ck_agent_decisions_outcome",
        ),
        CheckConstraint(
            "jsonb_typeof(chosen_arguments) = 'object'", name="ck_agent_decisions_arguments"
        ),
        CheckConstraint("jsonb_typeof(candidates) = 'array'", name="ck_agent_decisions_candidates"),
        CheckConstraint("jsonb_typeof(scores) = 'object'", name="ck_agent_decisions_scores"),
        CheckConstraint(
            "jsonb_typeof(reward_breakdown) = 'object'", name="ck_agent_decisions_reward_breakdown"
        ),
        CheckConstraint("iteration >= 0", name="ck_agent_decisions_iteration"),
        Index("ix_agent_decisions_run_id", "run_id"),
        Index("ix_agent_decisions_engagement_created", "engagement_id", "created_at"),
        Index("ix_agent_decisions_objective_id", "objective_id"),
        Index("ix_agent_decisions_task_id", "task_id"),
    )


class McpServer(Base):
    """A registered MCP server (global when ``engagement_id`` is NULL)."""

    __tablename__ = "mcp_servers"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=True
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    transport: Mapped[str] = mapped_column(String(32), nullable=False)
    # Non-secret configuration only. Credentials are referenced as OpenBao
    # paths (``openbao://kv/sekira/mcp/...``) and resolved at runtime.
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    image: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'registered'")
    )
    last_health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    tool_permissions: Mapped[list[McpToolPermission]] = relationship(
        back_populates="server", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        CheckConstraint(
            f"transport IN ({_quoted_values(MCP_TRANSPORT_VALUES)})",
            name="ck_mcp_servers_transport",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(MCP_SERVER_STATUS_VALUES)})",
            name="ck_mcp_servers_status",
        ),
        CheckConstraint("length(btrim(name)) > 0", name="ck_mcp_servers_name"),
        UniqueConstraint(
            "engagement_id",
            "name",
            name="uq_mcp_servers_scope_name",
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_mcp_servers_engagement_id", "engagement_id"),
        Index("ix_mcp_servers_status", "status"),
    )


class McpToolPermission(Base):
    """Explicit permission policy for one tool exposed by an MCP server."""

    __tablename__ = "mcp_tool_permissions"

    mcp_server_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("mcp_servers.id", ondelete="CASCADE"), primary_key=True
    )
    tool_name: Mapped[str] = mapped_column(Text, primary_key=True)
    permissions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    requires_approval: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    # Optional per-tool destination allowlist; empty means the engagement
    # scope rules remain the sole destination authority.
    target_allowlist: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )

    server: Mapped[McpServer] = relationship(back_populates="tool_permissions")

    __table_args__ = (
        CheckConstraint("length(btrim(tool_name)) > 0", name="ck_mcp_tool_permissions_name"),
        CheckConstraint(
            "jsonb_typeof(permissions) = 'array'", name="ck_mcp_tool_permissions_permissions"
        ),
        CheckConstraint(
            "jsonb_typeof(target_allowlist) = 'array'",
            name="ck_mcp_tool_permissions_target_allowlist",
        ),
    )


class ShellSession(Base):
    """An ephemeral sandbox shell session (interactive PTY or agent-driven)."""

    __tablename__ = "shell_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True
    )
    c2_session_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("c2_sessions.id", ondelete="SET NULL"), nullable=True
    )
    container_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mode: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'interactive'")
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'starting'")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(SHELL_SESSION_STATUS_VALUES)})",
            name="ck_shell_sessions_status",
        ),
        CheckConstraint(
            f"mode IN ({_quoted_values(SHELL_SESSION_MODE_VALUES)})",
            name="ck_shell_sessions_mode",
        ),
        Index("ix_shell_sessions_engagement_id", "engagement_id"),
        Index("ix_shell_sessions_engagement_status", "engagement_id", "status"),
        Index("ix_shell_sessions_run_id", "run_id"),
        Index("ix_shell_sessions_c2_session_id", "c2_session_id"),
    )


class CommandLog(Base):
    """Redacted summary for one command executed in a shell session."""

    __tablename__ = "command_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    shell_session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("shell_sessions.id", ondelete="CASCADE"),
        nullable=False,
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    command: Mapped[str] = mapped_column(Text, nullable=False)
    cwd: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'/workspace'"))
    exit_code: Mapped[int | None] = mapped_column(Integer(), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer(), nullable=False, server_default=text("0"))
    # Redacted stdout/stderr are stored inline; the artifact store download
    # flow uses artifact ids that stay as forward references.
    stdout: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    stderr: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    stdout_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    stderr_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint("length(btrim(command)) > 0", name="ck_command_logs_command"),
        CheckConstraint("duration_ms >= 0", name="ck_command_logs_duration"),
        Index("ix_command_logs_session_id", "shell_session_id", "id"),
        Index("ix_command_logs_engagement_id", "engagement_id", "created_at"),
        Index("ix_command_logs_run_id", "run_id"),
    )


class C2Session(Base):
    """A real external C2 session command running in an isolated sandbox container."""

    __tablename__ = "c2_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("target_assets.id", ondelete="CASCADE"),
        nullable=False,
    )
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'listening'")
    )
    last_checkin_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # ``metadata`` is reserved by SQLAlchemy's declarative API.
    session_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"protocol IN ({_quoted_values(C2_PROTOCOL_VALUES)})",
            name="ck_c2_sessions_protocol",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(C2_SESSION_STATUS_VALUES)})",
            name="ck_c2_sessions_status",
        ),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="ck_c2_sessions_metadata"),
        Index("ix_c2_sessions_engagement_id", "engagement_id"),
        Index("ix_c2_sessions_engagement_status", "engagement_id", "status"),
        Index("ix_c2_sessions_target_asset_id", "target_asset_id"),
    )


class C2Event(Base):
    """One append-oriented event for a real C2 session."""

    __tablename__ = "c2_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    c2_session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("c2_sessions.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint("jsonb_typeof(payload) = 'object'", name="ck_c2_events_payload"),
        CheckConstraint("length(btrim(kind)) > 0", name="ck_c2_events_kind"),
        Index("ix_c2_events_session_id", "c2_session_id", "id"),
        Index("ix_c2_events_created_at", "created_at"),
    )


class AgentThread(Base):
    """A per-engagement agent chat thread."""

    __tablename__ = "agent_threads"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint("length(btrim(title)) > 0", name="ck_agent_threads_title"),
        Index("ix_agent_threads_engagement_id", "engagement_id"),
    )


class AgentChatMessage(Base):
    """One persisted message in an agent chat thread."""

    __tablename__ = "agent_chat_messages"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    thread_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agent_threads.id", ondelete="CASCADE"),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tool_calls.id", ondelete="SET NULL"), nullable=True
    )
    token_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint(
            f"role IN ({_quoted_values(CHAT_MESSAGE_ROLE_VALUES)})",
            name="ck_agent_chat_messages_role",
        ),
        Index("ix_agent_chat_messages_thread_id", "thread_id", "id"),
    )


class Approval(Base):
    """A human-in-the-loop approval request for an action or playbook step."""

    __tablename__ = "approvals"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    subject_type: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str | None] = mapped_column(Text, nullable=True)
    arguments: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'high'")
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'pending'")
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    requested_by_actor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(APPROVAL_STATUS_VALUES)})",
            name="ck_approvals_status",
        ),
        CheckConstraint(
            f"risk_level IN ({_quoted_values(RISK_LEVEL_VALUES)})",
            name="ck_approvals_risk_level",
        ),
        CheckConstraint("jsonb_typeof(arguments) = 'object'", name="ck_approvals_arguments"),
        CheckConstraint("length(btrim(subject_type)) > 0", name="ck_approvals_subject_type"),
        CheckConstraint("length(btrim(action)) > 0", name="ck_approvals_action"),
        Index("ix_approvals_engagement_status", "engagement_id", "status"),
        Index("ix_approvals_fingerprint", "engagement_id", "fingerprint", "status"),
        Index(
            "uq_approvals_pending_fingerprint",
            "engagement_id",
            "fingerprint",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
        Index("ix_approvals_subject", "subject_type", "subject_id"),
    )


class Skill(Base):
    """A reusable capability definition with immutable versions."""

    __tablename__ = "skills"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'low'")
    )
    tags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    versions: Mapped[list[SkillVersion]] = relationship(
        back_populates="skill", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        CheckConstraint("length(btrim(slug)) > 0", name="ck_skills_slug"),
        CheckConstraint(
            f"risk_level IN ({_quoted_values(RISK_LEVEL_VALUES)})", name="ck_skills_risk_level"
        ),
        CheckConstraint("jsonb_typeof(tags) = 'array'", name="ck_skills_tags"),
    )


class SkillVersion(Base):
    """One immutable version of a skill manifest and SKILL.md content."""

    __tablename__ = "skill_versions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    skill_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("skills.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    skill: Mapped[Skill] = relationship(back_populates="versions")

    __table_args__ = (
        CheckConstraint("jsonb_typeof(manifest) = 'object'", name="ck_skill_versions_manifest"),
        UniqueConstraint("skill_id", "version", name="uq_skill_versions_skill_version"),
        Index("ix_skill_versions_skill_id", "skill_id"),
    )


class Playbook(Base):
    """A validated YAML playbook definition (step DAG)."""

    __tablename__ = "playbooks"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint("length(btrim(slug)) > 0", name="ck_playbooks_slug"),
        CheckConstraint("version >= 1", name="ck_playbooks_version"),
        CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_playbooks_definition"),
    )


class PlaybookRun(Base):
    """One execution of a playbook against an engagement."""

    __tablename__ = "playbook_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    playbook_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("playbooks.id", ondelete="RESTRICT"), nullable=False
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'pending'")
    )
    inputs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    outputs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    definition: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    steps: Mapped[list[PlaybookStep]] = relationship(
        back_populates="run", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(PLAYBOOK_RUN_STATUS_VALUES)})",
            name="ck_playbook_runs_status",
        ),
        CheckConstraint("jsonb_typeof(inputs) = 'object'", name="ck_playbook_runs_inputs"),
        CheckConstraint("jsonb_typeof(outputs) = 'object'", name="ck_playbook_runs_outputs"),
        CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_playbook_runs_definition"),
        Index("ix_playbook_runs_engagement_status", "engagement_id", "status"),
        Index("ix_playbook_runs_playbook_id", "playbook_id"),
    )


class PlaybookStep(Base):
    """One step state row for a playbook run."""

    __tablename__ = "playbook_steps"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    playbook_run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("playbook_runs.id", ondelete="CASCADE"), nullable=False
    )
    step_key: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'pending'")
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    stage: Mapped[KillChainStage | None] = mapped_column(killchain_stage_enum, nullable=True)
    attack_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    output: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    approval_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("approvals.id", ondelete="SET NULL"), nullable=True
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    run: Mapped[PlaybookRun] = relationship(back_populates="steps")

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(PLAYBOOK_STEP_STATUS_VALUES)})",
            name="ck_playbook_steps_status",
        ),
        CheckConstraint("jsonb_typeof(output) = 'object'", name="ck_playbook_steps_output"),
        CheckConstraint("attempt >= 0", name="ck_playbook_steps_attempt"),
        UniqueConstraint("playbook_run_id", "step_key", name="uq_playbook_steps_run_step"),
        Index("ix_playbook_steps_run_id", "playbook_run_id"),
    )


class Finding(Base):
    """An engagement finding with evidence links and validation state."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    company_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("companies.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'medium'")
    )
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'open'"))
    category: Mapped[str | None] = mapped_column(Text, nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    killchain_stage: Mapped[KillChainStage | None] = mapped_column(
        killchain_stage_enum, nullable=True
    )
    attack_tactic: Mapped[str | None] = mapped_column(String(16), nullable=True)
    attack_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("target_assets.id", ondelete="SET NULL"), nullable=True
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    reproduction_steps: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[Any] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    node_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verified_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    false_positive_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"severity IN ({_quoted_values(FINDING_SEVERITY_VALUES)})",
            name="ck_findings_severity",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(FINDING_STATUS_VALUES)})",
            name="ck_findings_status",
        ),
        CheckConstraint("cvss IS NULL OR (cvss >= 0 AND cvss <= 10)", name="ck_findings_cvss"),
        CheckConstraint("length(btrim(title)) > 0", name="ck_findings_title"),
        Index("ix_findings_engagement_id", "engagement_id"),
        Index("ix_findings_engagement_status", "engagement_id", "status"),
        Index("ix_findings_engagement_severity", "engagement_id", "severity"),
    )


class GraphNode(Base):
    """One engagement-scoped attack-graph node.

    ``properties.key`` is the natural identity within ``(engagement_id, kind)``
    so repeated tool/playbook reports upsert the same node instead of creating
    duplicates. ``properties`` also carries ``killchain_stage`` and
    ``attack_technique`` when known.
    """

    __tablename__ = "graph_nodes"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    company_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("companies.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    confidence: Mapped[float] = mapped_column(Float, nullable=False, server_default=text("1.0"))
    source: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'manual'"))
    evidence_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    lifecycle_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'discovered'")
    )
    scope_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'not_applicable'")
    )
    scope_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"kind IN ({_quoted_values(GRAPH_NODE_KIND_VALUES)})", name="ck_graph_nodes_kind"
        ),
        CheckConstraint(
            f"source IN ({_quoted_values(GRAPH_SOURCE_VALUES)})", name="ck_graph_nodes_source"
        ),
        CheckConstraint(
            f"lifecycle_status IN ({_quoted_values(GRAPH_LIFECYCLE_STATUS_VALUES)})",
            name="ck_graph_nodes_lifecycle_status",
        ),
        CheckConstraint(
            "scope_status IN ('in_scope', 'out_of_scope', 'not_applicable')",
            name="ck_graph_nodes_scope_status",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_graph_nodes_confidence"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="ck_graph_nodes_properties"),
        CheckConstraint("length(btrim(label)) > 0", name="ck_graph_nodes_label"),
        CheckConstraint(
            "(kind <> 'target' OR properties ? 'value') "
            "AND (kind <> 'host' OR properties ? 'host' OR properties ? 'hostname' "
            "OR properties ? 'ip') "
            "AND (kind <> 'service' OR properties ? 'port') "
            "AND (kind <> 'vulnerability' OR properties ? 'finding_id' "
            "OR properties ? 'cve' OR properties ? 'cwe') "
            "AND (kind <> 'credential' OR properties ? 'type') "
            "AND (kind <> 'access_session' OR properties ? 'session_id' "
            "OR properties ? 'c2_session_id' OR properties ? 'shell_session_id') "
            "AND (kind <> 'action' OR properties ? 'tool_call_id' "
            "OR properties ? 'playbook_step' OR properties ? 'action') "
            "AND (kind <> 'objective' OR properties ? 'objective_id') "
            "AND (kind <> 'entry_point' OR properties ? 'asset_id' "
            "OR properties ? 'target')",
            name="ck_graph_nodes_required_properties",
        ),
        Index("ix_graph_nodes_engagement_kind", "engagement_id", "kind"),
        Index("ix_graph_nodes_engagement_lifecycle", "engagement_id", "lifecycle_status"),
        Index("ix_graph_nodes_engagement_scope", "engagement_id", "scope_status"),
        Index("ix_graph_nodes_company_id", "company_id"),
    )


class GraphEdge(Base):
    """One directed relation between two graph nodes in the same engagement."""

    __tablename__ = "graph_edges"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    src_node_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False
    )
    dst_node_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    confidence: Mapped[float] = mapped_column(Float, nullable=False, server_default=text("1.0"))
    source: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'manual'"))
    evidence_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'verified'")
    )
    scope_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'not_applicable'")
    )
    scope_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            f"kind IN ({_quoted_values(GRAPH_EDGE_KIND_VALUES)})", name="ck_graph_edges_kind"
        ),
        CheckConstraint(
            f"source IN ({_quoted_values(GRAPH_SOURCE_VALUES)})", name="ck_graph_edges_source"
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(GRAPH_EDGE_STATUS_VALUES)})", name="ck_graph_edges_status"
        ),
        CheckConstraint(
            "scope_status IN ('in_scope', 'out_of_scope', 'not_applicable')",
            name="ck_graph_edges_scope_status",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_graph_edges_confidence"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="ck_graph_edges_properties"),
        CheckConstraint("src_node_id <> dst_node_id", name="ck_graph_edges_distinct"),
        UniqueConstraint(
            "engagement_id", "src_node_id", "dst_node_id", "kind", name="uq_graph_edges_identity"
        ),
        Index("ix_graph_edges_src", "engagement_id", "src_node_id"),
        Index("ix_graph_edges_dst", "engagement_id", "dst_node_id"),
        Index("ix_graph_edges_engagement_status", "engagement_id", "status"),
        Index("ix_graph_edges_engagement_scope", "engagement_id", "scope_status"),
    )


class GraphSnapshot(Base):
    """A point-in-time graph snapshot used for diffs and reporting."""

    __tablename__ = "graph_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    reason: Mapped[str] = mapped_column(String(200), nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    # The serialized graph nodes/edges let diff computation stay independent of
    # later graph mutations without adding a second snapshot table.
    snapshot_data: Mapped[dict[str, Any]] = mapped_column(
        "data", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("jsonb_typeof(stats) = 'object'", name="ck_graph_snapshots_stats"),
        CheckConstraint("jsonb_typeof(data) = 'object'", name="ck_graph_snapshots_data"),
        CheckConstraint("length(btrim(reason)) > 0", name="ck_graph_snapshots_reason"),
        Index("ix_graph_snapshots_engagement_created", "engagement_id", "created_at"),
    )


class KillchainEvent(Base):
    """One persisted kill-chain transition/event for adaptive execution."""

    __tablename__ = "killchain_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    # ``stage`` is the resulting stage (equal to ``to_stage``); keeping it
    # explicit makes per-stage coverage queries simple.
    stage: Mapped[KillChainStage] = mapped_column(killchain_stage_enum, nullable=False)
    from_stage: Mapped[KillChainStage] = mapped_column(killchain_stage_enum, nullable=False)
    to_stage: Mapped[KillChainStage] = mapped_column(killchain_stage_enum, nullable=False)
    tactic: Mapped[str] = mapped_column(String(16), nullable=False)
    technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'succeeded'")
    )
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()")
    )

    __table_args__ = (
        CheckConstraint(
            f"status IN ({_quoted_values(KILLCHAIN_EVENT_STATUS_VALUES)})",
            name="ck_killchain_events_status",
        ),
        CheckConstraint("jsonb_typeof(evidence) = 'object'", name="ck_killchain_events_evidence"),
        CheckConstraint("stage = to_stage", name="ck_killchain_events_stage_matches_to"),
        CheckConstraint("tactic ~ '^TA[0-9]{4}$'", name="ck_killchain_events_tactic_format"),
        CheckConstraint(
            "technique IS NULL OR technique ~ '^T[0-9]{4}(\\.[0-9]{3})?$'",
            name="ck_killchain_events_technique_format",
        ),
        CheckConstraint(
            "octet_length(evidence::text) <= 16000",
            name="ck_killchain_events_evidence_size",
        ),
        Index("ix_killchain_events_engagement_created", "engagement_id", "created_at"),
        Index("ix_killchain_events_engagement_stage", "engagement_id", "stage"),
        Index("ix_killchain_events_objective_id", "objective_id"),
        Index("ix_killchain_events_technique", "engagement_id", "technique"),
    )


class Artifact(Base):
    """Metadata for one redacted/evidence artifact in the S3-compatible store."""

    __tablename__ = "artifacts"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_key: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="ck_artifacts_size"),
        CheckConstraint("length(btrim(filename)) > 0", name="ck_artifacts_filename"),
        Index("ix_artifacts_engagement_id", "engagement_id"),
    )


class Report(Base):
    """Metadata for one generated Markdown, PDF, or JSON engagement report.

    Report bytes are immutable artifacts in the S3-compatible store; this row
    only records the format, template version, generator, and artifact link.
    """

    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    objective_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("objectives.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(Text, nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'ready'"))
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("artifacts.id", ondelete="CASCADE"),
        nullable=False,
    )
    template_version: Mapped[str] = mapped_column(String(32), nullable=False)
    generated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            f"format IN ({_quoted_values(REPORT_FORMAT_VALUES)})",
            name="ck_reports_format",
        ),
        CheckConstraint(
            f"status IN ({_quoted_values(REPORT_STATUS_VALUES)})",
            name="ck_reports_status",
        ),
        CheckConstraint("length(btrim(title)) > 0", name="ck_reports_title"),
        Index("ix_reports_engagement_created", "engagement_id", "created_at"),
        Index("ix_reports_artifact_id", "artifact_id"),
    )


class TrafficRecord(Base):
    """Append-only captured HTTP(S)/PCAP traffic metadata, partitioned by month."""

    __tablename__ = "traffic_records"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    c2_session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    host: Mapped[str | None] = mapped_column(Text, nullable=True)
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    request_size: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    response_size: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        primary_key=True,
        nullable=False,
        server_default=text("clock_timestamp()"),
    )
    request_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    response_headers: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    req_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    resp_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    pcap_artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("artifacts.id", ondelete="SET NULL"), nullable=True
    )
    record_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (
        CheckConstraint(
            f"kind IN ({_quoted_values(TRAFFIC_KIND_VALUES)})", name="ck_traffic_records_kind"
        ),
        CheckConstraint(
            "status_code IS NULL OR (status_code >= 100 AND status_code <= 599)",
            name="ck_traffic_records_status_code",
        ),
        CheckConstraint(
            "request_size >= 0 AND response_size >= 0 AND duration_ms >= 0",
            name="ck_traffic_records_sizes",
        ),
        CheckConstraint(
            "jsonb_typeof(request_headers) = 'object'", name="ck_traffic_records_req_headers"
        ),
        CheckConstraint(
            "jsonb_typeof(response_headers) = 'object'", name="ck_traffic_records_resp_headers"
        ),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="ck_traffic_records_metadata"),
        Index("ix_traffic_records_engagement_started", "engagement_id", "started_at"),
        Index("ix_traffic_records_engagement_id", "engagement_id", "id"),
        Index("ix_traffic_records_run_id", "run_id"),
        Index("ix_traffic_records_c2_session_id", "c2_session_id"),
        Index("ix_traffic_records_host", "engagement_id", "host"),
    )


class MetricDaily(Base):
    """Daily rollup sourced from LLM calls and coverage updates.

    A surrogate primary key is used because PostgreSQL cannot include nullable
    dimensions in a primary key. ``uq_metrics_daily_dimensions`` with
    ``NULLS NOT DISTINCT`` is the effective rollup key.
    """

    __tablename__ = "metrics_daily"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    day: Mapped[date] = mapped_column(Date, nullable=False)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    company_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    profile_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    model: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    stage: Mapped[KillChainStage | None] = mapped_column(killchain_stage_enum, nullable=True)
    tactic: Mapped[str | None] = mapped_column(String(16), nullable=True)
    technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    llm_calls: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    input_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    output_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, server_default=text("0"))
    findings_open: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    findings_new: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    findings_closed: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    assets_in_scope: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    assets_tested: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))

    __table_args__ = (
        UniqueConstraint(
            "day",
            "engagement_id",
            "company_id",
            "profile_id",
            "model",
            "stage",
            "tactic",
            "technique",
            name="uq_metrics_daily_dimensions",
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_metrics_daily_day", "day"),
        Index("ix_metrics_daily_engagement_day", "engagement_id", "day"),
    )


class Log(Base):
    """Append-only operational log; monthly partitioned in PostgreSQL."""

    __tablename__ = "logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    attrs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        primary_key=True,
        nullable=False,
        server_default=text("clock_timestamp()"),
    )

    __table_args__ = (
        CheckConstraint(
            "level IN ('debug', 'info', 'warning', 'error', 'critical')", name="ck_logs_level"
        ),
        CheckConstraint("jsonb_typeof(attrs) = 'object'", name="ck_logs_attrs_object"),
        Index("ix_logs_engagement_id_id", "engagement_id", "id"),
        Index("ix_logs_created_at", "created_at"),
        Index("ix_logs_engagement_level", "engagement_id", "level", "source"),
    )


class SecretRef(Base):
    __tablename__ = "secret_refs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    openbao_path: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AttackTechnique(Base):
    __tablename__ = "attack_techniques"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tactic: Mapped[str] = mapped_column(String(16), nullable=False)
    technique: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("attack_techniques.id", ondelete="SET NULL"), nullable=True
    )
    url: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("technique", "tactic", name="uq_attack_techniques_technique_tactic"),
        Index("ix_attack_techniques_technique", "technique"),
        Index("ix_attack_techniques_tactic", "tactic"),
    )


class Event(Base):
    """Append-only SSE event log; physically partitioned by month in PostgreSQL."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        primary_key=True,
        nullable=False,
        server_default=text("clock_timestamp()"),
    )

    __table_args__ = (
        Index("ix_events_engagement_id_id", "engagement_id", "id"),
        Index("ix_events_created_at", "created_at"),
        CheckConstraint(
            "type IN (" + ", ".join(f"'{value}'" for value in _event_type_values()) + ")",
            name="ck_events_type",
        ),
        CheckConstraint("jsonb_typeof(payload) = 'object'", name="ck_events_payload_object"),
    )
