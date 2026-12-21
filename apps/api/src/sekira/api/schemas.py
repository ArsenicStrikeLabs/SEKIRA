"""Pydantic request/response schemas for API v1."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from sekira_core.domain import (
    AgentRole,
    EngagementStatus,
    ObjectiveStatus,
    ReportFormat,
    RiskLevel,
    TargetAssetKind,
    TargetAssetStatus,
)
from sekira_core.killchain import KillChainStage
from sekira_core.model_ref import parse_model_ref
from sekira_core.roles import Role

from sekira.llm_runtime import (
    MAX_BUDGET_COST_USD,
    MAX_BUDGET_DURATION_SECONDS,
    MAX_BUDGET_ITERATIONS,
    MAX_BUDGET_TOKENS,
    MAX_BUDGET_TOOL_CALLS,
)
from sekira.models import (
    AgentChatMessage,
    AgentMessage,
    AgentRun,
    AgentThread,
    Approval,
    Artifact,
    AuditLog,
    C2Event,
    C2Session,
    CommandLog,
    Company,
    Engagement,
    Finding,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    KillchainEvent,
    LlmProfile,
    Log,
    McpServer,
    McpToolPermission,
    Objective,
    Playbook,
    PlaybookRun,
    PlaybookStep,
    Report,
    ScopeRule,
    ShellSession,
    Skill,
    SkillVersion,
    TargetAsset,
    ToolCall,
    TrafficRecord,
    User,
)


def _reject_explicit_nulls(model: BaseModel, fields: tuple[str, ...]) -> None:
    """Reject PATCH bodies that explicitly send null for non-nullable fields.

    Service update functions use ``if value is not None`` for optional fields;
    without this validator an explicit null would silently be a no-op while the
    audit trail still reported the field as changed.
    """

    for field in fields:
        if field in model.model_fields_set and getattr(model, field) is None:
            raise ValueError(f"{field} must not be null")


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    roles: list[str]
    is_active: bool
    created_at: datetime

    @classmethod
    def from_user(cls, user: User) -> Self:
        return cls(
            id=user.id,
            email=user.email,
            roles=sorted(role.name for role in user.roles),
            is_active=user.is_active,
            created_at=user.created_at,
        )


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LoginResponse(BaseModel):
    user: UserOut


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    roles: list[Role] = Field(min_length=1)

    @field_validator("roles")
    @classmethod
    def _unique_roles(cls, roles: list[Role]) -> list[Role]:
        if len(set(roles)) != len(roles):
            raise ValueError("roles must not contain duplicates")
        return roles


class UserCreatedResponse(BaseModel):
    user: UserOut
    totp_secret: str
    otpauth_uri: str


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool | None = None
    roles: list[Role] | None = None

    @field_validator("roles")
    @classmethod
    def _unique_roles(cls, roles: list[Role] | None) -> list[Role] | None:
        if roles is not None:
            if not roles:
                raise ValueError("roles must not be empty")
            if len(set(roles)) != len(roles):
                raise ValueError("roles must not contain duplicates")
        return roles

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if self.is_active is None and self.roles is None:
            raise ValueError("at least one field must be provided")
        return self


class ReadinessCheck(BaseModel):
    status: str


class ReadinessResponse(BaseModel):
    status: str
    checks: dict[str, ReadinessCheck]


# ---------------------------------------------------------------------------
# Phase 1: engagements, scope, objectives, LLM profiles, runs, stats, logs
# ---------------------------------------------------------------------------


class EngagementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    client_name: str | None = Field(default=None, max_length=256)
    status: EngagementStatus = EngagementStatus.ACTIVE
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    roe_artifact_id: uuid.UUID | None = None
    settings: dict[str, Any] = Field(default_factory=dict)


class EngagementUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=256)
    client_name: str | None = Field(default=None, max_length=256)
    status: EngagementStatus | None = None
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    roe_artifact_id: uuid.UUID | None = None
    settings: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "status", "settings"))
        return self


class EngagementOut(BaseModel):
    id: uuid.UUID
    name: str
    client_name: str | None
    status: str
    starts_at: datetime | None
    ends_at: datetime | None
    roe_artifact_id: uuid.UUID | None
    created_by: uuid.UUID | None
    settings: dict[str, Any]
    kill_switched_at: datetime | None = None
    kill_switched_by: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    membership_role: str | None = None

    @classmethod
    def from_engagement(cls, engagement: Engagement, *, membership_role: str | None = None) -> Self:
        return cls(
            id=engagement.id,
            name=engagement.name,
            client_name=engagement.client_name,
            status=engagement.status,
            starts_at=engagement.starts_at,
            ends_at=engagement.ends_at,
            roe_artifact_id=engagement.roe_artifact_id,
            created_by=engagement.created_by,
            settings=engagement.settings or {},
            kill_switched_at=getattr(engagement, "kill_switched_at", None),
            kill_switched_by=getattr(engagement, "kill_switched_by", None),
            created_at=engagement.created_at,
            updated_at=engagement.updated_at,
            membership_role=membership_role,
        )


class EngagementMemberCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    role: str = Field(min_length=1, max_length=16)


class EngagementMemberUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=16)


class EngagementMemberOut(BaseModel):
    engagement_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    role: str
    created_at: datetime


class CompanyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    notes: str | None = Field(default=None, max_length=4000)


class CompanyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=256)
    notes: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name",))
        return self


class CompanyOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    name: str
    notes: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_company(cls, company: Company) -> Self:
        return cls(
            id=company.id,
            engagement_id=company.engagement_id,
            name=company.name,
            notes=company.notes,
            created_at=company.created_at,
            updated_at=company.updated_at,
        )


class TargetAssetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    company_id: uuid.UUID
    kind: TargetAssetKind
    value: str = Field(min_length=1, max_length=1024)
    status: TargetAssetStatus = TargetAssetStatus.NEW
    discovered_at: datetime | None = None
    tested_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TargetAssetUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    company_id: uuid.UUID | None = None
    kind: TargetAssetKind | None = None
    value: str | None = Field(default=None, min_length=1, max_length=1024)
    status: TargetAssetStatus | None = None
    discovered_at: datetime | None = None
    tested_at: datetime | None = None
    metadata: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("company_id", "kind", "value", "status", "metadata"))
        return self


class TargetAssetOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID
    kind: str
    value: str
    status: str
    discovered_at: datetime | None
    tested_at: datetime | None
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_asset(cls, asset: TargetAsset) -> Self:
        return cls(
            id=asset.id,
            engagement_id=asset.engagement_id,
            company_id=asset.company_id,
            kind=asset.kind,
            value=asset.value,
            status=asset.status,
            discovered_at=asset.discovered_at,
            tested_at=asset.tested_at,
            metadata=asset.asset_metadata or {},
            created_at=asset.created_at,
            updated_at=asset.updated_at,
        )


class ScopeRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str
    target_pattern: str = Field(min_length=1, max_length=512)
    ports: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    note: str | None = Field(default=None, max_length=1000)


class ScopeRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str | None = None
    target_pattern: str | None = Field(default=None, min_length=1, max_length=512)
    ports: list[int] | None = None
    protocols: list[str] | None = None
    note: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("action", "target_pattern", "ports", "protocols"))
        return self


class ScopeRuleOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    action: str
    target_pattern: str
    ports: list[int]
    protocols: list[str]
    note: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_rule(cls, rule: ScopeRule) -> Self:
        return cls(
            id=rule.id,
            engagement_id=rule.engagement_id,
            action=rule.action,
            target_pattern=rule.target_pattern,
            ports=rule.ports or [],
            protocols=rule.protocols or [],
            note=rule.note,
            created_at=rule.created_at,
            updated_at=rule.updated_at,
        )


class ObjectiveCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=8000)
    target_stage: KillChainStage
    attack_tactic: str | None = None
    attack_technique: str | None = None
    success_criteria: list[str] = Field(default_factory=list)
    constraints: list[str] = Field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    status: ObjectiveStatus = ObjectiveStatus.DRAFT
    company_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None


class ObjectiveUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=8000)
    target_stage: KillChainStage | None = None
    attack_tactic: str | None = None
    attack_technique: str | None = None
    success_criteria: list[str] | None = None
    constraints: list[str] | None = None
    risk_level: RiskLevel | None = None
    status: ObjectiveStatus | None = None
    company_id: uuid.UUID | None = None
    approval_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(
            self,
            (
                "title",
                "target_stage",
                "attack_tactic",
                "success_criteria",
                "constraints",
                "risk_level",
                "status",
            ),
        )
        return self


class ObjectiveOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID | None
    finding_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    title: str
    description: str | None
    target_stage: str
    attack_tactic: str
    attack_technique: str | None
    success_criteria: list[str]
    constraints: list[str]
    risk_level: str
    status: str
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_objective(cls, objective: Objective) -> Self:
        return cls(
            id=objective.id,
            engagement_id=objective.engagement_id,
            company_id=objective.company_id,
            finding_id=objective.finding_id,
            c2_session_id=objective.c2_session_id,
            title=objective.title,
            description=objective.description,
            target_stage=objective.target_stage.value
            if hasattr(objective.target_stage, "value")
            else str(objective.target_stage),
            attack_tactic=objective.attack_tactic,
            attack_technique=objective.attack_technique,
            success_criteria=list(objective.success_criteria or []),
            constraints=list(objective.constraints or []),
            risk_level=objective.risk_level,
            status=objective.status,
            created_by=objective.created_by,
            created_at=objective.created_at,
            updated_at=objective.updated_at,
        )


class RunBudgetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    # Upper bounds keep per-run budgets within operationally sane limits;
    # non-finite floats are rejected by allow_inf_nan=False with a 422.
    max_iterations: int | None = Field(default=None, ge=1, le=MAX_BUDGET_ITERATIONS)
    max_tokens: int | None = Field(default=None, ge=1, le=MAX_BUDGET_TOKENS)
    max_cost_usd: float | None = Field(default=None, gt=0, le=MAX_BUDGET_COST_USD)
    max_tool_calls: int | None = Field(default=None, ge=1, le=MAX_BUDGET_TOOL_CALLS)
    max_duration_seconds: int | None = Field(default=None, ge=1, le=MAX_BUDGET_DURATION_SECONDS)


class ExecuteObjectiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget: RunBudgetRequest | None = None
    thread_id: uuid.UUID | None = None


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective_id: uuid.UUID
    budget: RunBudgetRequest | None = None
    thread_id: uuid.UUID | None = None


class AgentRunOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    thread_id: uuid.UUID | None
    playbook_run_id: uuid.UUID | None
    status: str
    stage: str | None
    budget: dict[str, Any]
    usage: dict[str, Any]
    error: str | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_run(cls, run: AgentRun) -> Self:
        return cls(
            id=run.id,
            engagement_id=run.engagement_id,
            objective_id=run.objective_id,
            thread_id=run.thread_id,
            playbook_run_id=run.playbook_run_id,
            status=run.status,
            stage=run.stage.value if run.stage is not None else None,
            budget=run.budget or {},
            usage=run.usage or {},
            error=run.error,
            started_at=run.started_at,
            ended_at=run.ended_at,
            created_at=run.created_at,
            updated_at=run.updated_at,
        )


class AgentMessageOut(BaseModel):
    id: int
    run_id: uuid.UUID
    role: str
    content: str
    tool_call_id: uuid.UUID | None
    token_count: int
    created_at: datetime

    @classmethod
    def from_message(cls, message: AgentMessage) -> Self:
        return cls(
            id=message.id,
            run_id=message.run_id,
            role=message.role,
            content=message.content,
            tool_call_id=message.tool_call_id,
            token_count=message.token_count,
            created_at=message.created_at,
        )


class ToolCallOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID
    tool_name: str
    source: str
    arguments: dict[str, Any]
    result_summary: str | None
    status: str
    started_at: datetime
    ended_at: datetime | None

    @classmethod
    def from_tool_call(cls, call: ToolCall) -> Self:
        return cls(
            id=call.id,
            engagement_id=call.engagement_id,
            run_id=call.run_id,
            tool_name=call.tool_name,
            source=call.source,
            arguments=call.arguments or {},
            result_summary=call.result_summary,
            status=call.status,
            started_at=call.started_at,
            ended_at=call.ended_at,
        )


class LLMProfileCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: SecretStr | None = None
    api_key_ref: str | None = Field(default=None, max_length=512)
    params: dict[str, Any] = Field(default_factory=dict)
    fallback: list[str] = Field(default_factory=list)
    roles: list[AgentRole] = Field(default_factory=list)
    is_default: bool = False
    engagement_id: uuid.UUID | None = None


class LLMProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    model: str | None = Field(default=None, min_length=1, max_length=256)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: SecretStr | None = None
    api_key_ref: str | None = Field(default=None, max_length=512)
    params: dict[str, Any] | None = None
    fallback: list[str] | None = None
    roles: list[AgentRole] | None = None
    is_default: bool | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "model", "params", "fallback", "roles", "is_default"))
        return self


class LLMProfileOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID | None
    name: str
    model: str
    provider: str
    base_url: str | None
    configured: bool
    params: dict[str, Any]
    fallback: list[str]
    roles: list[str]
    is_default: bool
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_profile(cls, profile: LlmProfile) -> Self:
        try:
            provider = parse_model_ref(profile.model).provider
        except ValueError:
            provider = "unknown"
        return cls(
            id=profile.id,
            engagement_id=profile.engagement_id,
            name=profile.name,
            model=profile.model,
            provider=provider,
            base_url=profile.base_url,
            configured=bool(profile.api_key_ref),
            params=profile.params or {},
            fallback=list(profile.fallback or []),
            roles=list(profile.roles or []),
            is_default=profile.is_default,
            created_by=profile.created_by,
            created_at=profile.created_at,
            updated_at=profile.updated_at,
        )


class LLMTestResponse(BaseModel):
    ok: bool
    status: str
    model: str
    provider: str | None
    latency_ms: int
    first_token_ms: int | None
    call_id: int | None
    message: str
    error: str | None


class LLMMetricsOut(BaseModel):
    request_count: int
    successes: int
    failures: int
    fallbacks: int
    input_tokens: int
    output_tokens: int
    cache_tokens: int
    total_tokens: int
    cost_usd: float
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    avg_first_token_ms: float
    p50_first_token_ms: float
    p95_first_token_ms: float
    error_rate: float
    retry_rate: float
    success_rate: float


class LLMModelStatsOut(LLMMetricsOut):
    model: str
    provider: str


class LLMRoleStatsOut(LLMMetricsOut):
    role: str


class RunStatsOut(BaseModel):
    total_runs: int
    active_runs: int
    by_status: dict[str, int]
    stop_reasons: dict[str, int]
    tool_calls_total: int
    tool_calls_per_run: float
    llm_calls_total: int
    avg_iterations: float
    total_tokens: int
    cost_usd: float


class DailyStatsOut(BaseModel):
    day: str
    llm_calls: int
    input_tokens: int
    output_tokens: int
    cost_usd: float


class LLMStatsResponse(BaseModel):
    totals: LLMMetricsOut
    by_model: list[LLMModelStatsOut]
    by_role: list[LLMRoleStatsOut]
    runs: RunStatsOut
    daily: list[DailyStatsOut]


class CoverageGapOut(BaseModel):
    id: str
    kind: str
    value: str
    status: str
    discovered: bool
    tested: bool


class CompanyCoverageOut(BaseModel):
    company_id: str
    company_name: str
    total_assets: int
    discovered_assets: int
    tested_assets: int
    covered_assets: int
    coverage_pct: float
    gaps: list[CoverageGapOut]


class CoverageTotalsOut(BaseModel):
    total_assets: int
    tested_assets: int
    covered_assets: int
    coverage_pct: float


class CoverageResponse(BaseModel):
    companies: list[CompanyCoverageOut]
    totals: CoverageTotalsOut


class LogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID | None
    run_id: uuid.UUID | None
    source: str
    level: str
    message: str
    attrs: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_log(cls, log: Log) -> Self:
        return cls(
            id=log.id,
            engagement_id=log.engagement_id,
            run_id=log.run_id,
            source=log.source,
            level=log.level,
            message=log.message,
            attrs=log.attrs or {},
            created_at=log.created_at,
        )


class LogsPageOut(BaseModel):
    items: list[LogOut]
    next_cursor: int | None = None


class KillChainStageCoverageOut(BaseModel):
    order: int
    stage: str
    tactic: str
    tactic_name: str
    requires_critical_approval: bool
    objective_count: int
    event_count: int = 0
    succeeded: int = 0
    failed: int = 0
    planned: int = 0
    running: int = 0
    blocked: int = 0
    skipped: int = 0
    latest_event_at: datetime | None = None


class KillChainCoverageOut(BaseModel):
    stages: list[KillChainStageCoverageOut]


class AttackTacticCoverageOut(BaseModel):
    tactic: str
    tactic_name: str
    objective_count: int


class AttackTechniqueCoverageOut(BaseModel):
    tactic: str
    technique: str
    objective_count: int


class AttackCoverageOut(BaseModel):
    tactics: list[AttackTacticCoverageOut]
    techniques: list[AttackTechniqueCoverageOut]


class KillchainEventOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    objective_id: uuid.UUID | None
    stage: str
    from_stage: str
    to_stage: str
    tactic: str
    technique: str | None
    status: str
    evidence: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_event(cls, event: KillchainEvent) -> Self:
        return cls(
            id=event.id,
            engagement_id=event.engagement_id,
            run_id=event.run_id,
            objective_id=event.objective_id,
            stage=event.stage.value,
            from_stage=event.from_stage.value,
            to_stage=event.to_stage.value,
            tactic=event.tactic,
            technique=event.technique,
            status=event.status,
            evidence=event.evidence or {},
            created_at=event.created_at,
        )


class KillchainTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective_id: uuid.UUID
    to_stage: str = Field(min_length=1, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=2000)
    approval_id: uuid.UUID | None = None


class AttackMatrixTechniqueOut(BaseModel):
    tactic: str
    technique: str
    name: str
    parent: str | None
    url: str
    objective_count: int
    finding_count: int
    planned: int
    running: int
    succeeded: int
    failed: int
    blocked: int
    skipped: int
    tested: int
    not_tested: bool


class AttackMatrixTacticOut(BaseModel):
    order: int
    stage: str
    tactic: str
    tactic_name: str
    requires_critical_approval: bool
    technique_count: int
    tested_count: int
    succeeded: int
    failed: int
    objective_count: int
    techniques: list[AttackMatrixTechniqueOut]


class AttackMatrixTotalsOut(BaseModel):
    techniques: int
    tested: int
    succeeded: int
    failed: int


class AttackMatrixOut(BaseModel):
    tactics: list[AttackMatrixTacticOut]
    totals: AttackMatrixTotalsOut


# ---------------------------------------------------------------------------
# Phase 4: attack graph and kill-chain board
# ---------------------------------------------------------------------------


class GraphNodeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=32)
    label: str | None = Field(default=None, max_length=200)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    source: str = Field(default="manual", max_length=16)
    company_id: uuid.UUID | None = None
    evidence_artifact_id: uuid.UUID | None = None


class GraphEdgeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    kind: str = Field(min_length=1, max_length=32)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    source: str = Field(default="manual", max_length=16)
    evidence_artifact_id: uuid.UUID | None = None


class GraphNodeOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID | None
    kind: str
    label: str
    properties: dict[str, Any]
    confidence: float
    source: str
    evidence_artifact_id: uuid.UUID | None
    first_seen: datetime
    last_seen: datetime

    @classmethod
    def from_node(cls, node: GraphNode) -> Self:
        return cls(
            id=node.id,
            engagement_id=node.engagement_id,
            company_id=node.company_id,
            kind=node.kind,
            label=node.label,
            properties=node.properties or {},
            confidence=node.confidence,
            source=node.source,
            evidence_artifact_id=node.evidence_artifact_id,
            first_seen=node.first_seen,
            last_seen=node.last_seen,
        )


class GraphEdgeOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    kind: str
    properties: dict[str, Any]
    confidence: float
    source: str
    evidence_artifact_id: uuid.UUID | None
    first_seen: datetime
    last_seen: datetime

    @classmethod
    def from_edge(cls, edge: GraphEdge) -> Self:
        return cls(
            id=edge.id,
            engagement_id=edge.engagement_id,
            src_node_id=edge.src_node_id,
            dst_node_id=edge.dst_node_id,
            kind=edge.kind,
            properties=edge.properties or {},
            confidence=edge.confidence,
            source=edge.source,
            evidence_artifact_id=edge.evidence_artifact_id,
            first_seen=edge.first_seen,
            last_seen=edge.last_seen,
        )


class GraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    stats: dict[str, int]
    total_nodes: int = 0
    truncated: bool = False


class GraphPathOut(BaseModel):
    start_node_id: str
    objective_node_id: str
    node_ids: list[str]
    edge_ids: list[str]
    depth: int
    confidence: float
    score: float
    stages: list[str]
    techniques: list[str]
    hypothesis: bool


class GraphPathsOut(BaseModel):
    paths: list[GraphPathOut]
    max_depth: int
    start_node_id: uuid.UUID | None
    objective_node_id: uuid.UUID | None
    company_id: uuid.UUID | None = None


class GraphSnapshotCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=200)


class GraphSnapshotOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    reason: str
    stats: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_snapshot(cls, snapshot: GraphSnapshot) -> Self:
        return cls(
            id=snapshot.id,
            engagement_id=snapshot.engagement_id,
            reason=snapshot.reason,
            stats=snapshot.stats or {},
            created_by=snapshot.created_by,
            created_at=snapshot.created_at,
        )


class GraphSnapshotDiffOut(BaseModel):
    snapshot_id: str
    against_snapshot_id: str | None
    nodes: dict[str, Any]
    edges: dict[str, Any]
    stats: dict[str, Any]


# ---------------------------------------------------------------------------
# Phase 2: MCP registry, shell sessions, C2 simulator, kill switch, audit
# ---------------------------------------------------------------------------


class McpToolPermissionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    permissions: list[str] = Field(default_factory=list)
    requires_approval: bool = False
    target_allowlist: list[str] = Field(default_factory=list)


class McpToolPermissionOut(BaseModel):
    tool_name: str
    permissions: list[str]
    requires_approval: bool
    target_allowlist: list[str]

    @classmethod
    def from_permission(cls, permission: McpToolPermission) -> Self:
        return cls(
            tool_name=permission.tool_name,
            permissions=list(permission.permissions or []),
            requires_approval=permission.requires_approval,
            target_allowlist=list(permission.target_allowlist or []),
        )


class McpServerCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    transport: str = Field(min_length=1, max_length=32)
    config: dict[str, Any] = Field(default_factory=dict)
    image: str | None = Field(default=None, max_length=512)
    engagement_id: uuid.UUID | None = None
    tool_permissions: list[McpToolPermissionInput] = Field(default_factory=list)


class McpServerUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    transport: str | None = Field(default=None, min_length=1, max_length=32)
    config: dict[str, Any] | None = None
    image: str | None = Field(default=None, max_length=512)
    tool_permissions: list[McpToolPermissionInput] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "transport", "config", "tool_permissions"))
        return self


class McpServerOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID | None
    name: str
    transport: str
    config: dict[str, Any]
    image: str | None
    status: str
    last_health_at: datetime | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    tool_permissions: list[McpToolPermissionOut] = Field(default_factory=list)

    @classmethod
    def from_server(
        cls, server: McpServer, permissions: list[McpToolPermission] | None = None
    ) -> Self:
        return cls(
            id=server.id,
            engagement_id=server.engagement_id,
            name=server.name,
            transport=server.transport,
            config=server.config or {},
            image=server.image,
            status=server.status,
            last_health_at=server.last_health_at,
            created_by=server.created_by,
            created_at=server.created_at,
            updated_at=server.updated_at,
            tool_permissions=[
                McpToolPermissionOut.from_permission(item) for item in (permissions or [])
            ],
        )


class McpHealthOut(BaseModel):
    ok: bool
    status: str
    server_id: uuid.UUID
    checked_at: datetime
    error: str | None


class ShellSessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str = Field(default="interactive", max_length=16)
    run_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None


class ShellSessionOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    container_id: str | None
    mode: str
    status: str
    created_by: uuid.UUID | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_session(cls, session: ShellSession) -> Self:
        return cls(
            id=session.id,
            engagement_id=session.engagement_id,
            run_id=session.run_id,
            c2_session_id=session.c2_session_id,
            container_id=session.container_id,
            mode=session.mode,
            status=session.status,
            created_by=session.created_by,
            started_at=session.started_at,
            ended_at=session.ended_at,
            created_at=session.created_at,
            updated_at=session.updated_at,
        )


class CommandLogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID
    shell_session_id: uuid.UUID
    run_id: uuid.UUID | None
    actor_type: str
    actor_id: str | None
    command: str
    cwd: str
    exit_code: int | None
    duration_ms: int
    stdout: str
    stderr: str
    redacted: bool
    created_at: datetime

    @classmethod
    def from_log(cls, log: CommandLog) -> Self:
        return cls(
            id=log.id,
            engagement_id=log.engagement_id,
            shell_session_id=log.shell_session_id,
            run_id=log.run_id,
            actor_type=log.actor_type,
            actor_id=log.actor_id,
            command=log.command,
            cwd=log.cwd,
            exit_code=log.exit_code,
            duration_ms=log.duration_ms,
            stdout=log.stdout,
            stderr=log.stderr,
            redacted=log.redacted,
            created_at=log.created_at,
        )


class ShellExecRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str | list[str]
    cwd: str | None = Field(default=None, max_length=512)
    timeout_seconds: float | None = Field(default=None, gt=0, le=3600)
    # Matching approved approval record authorizes a high-impact executable.
    approval_id: uuid.UUID | None = None


class ShellExecOut(BaseModel):
    session_id: uuid.UUID
    command_log_id: int
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool


class C2SessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_asset_id: uuid.UUID
    protocol: str = Field(default="tcp", max_length=16)
    metadata: dict[str, Any] = Field(default_factory=dict)
    auto_checkin: bool = True


class C2SessionOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    target_asset_id: uuid.UUID
    protocol: str
    status: str
    last_checkin_at: datetime | None
    metadata: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_session(cls, session: C2Session) -> Self:
        return cls(
            id=session.id,
            engagement_id=session.engagement_id,
            target_asset_id=session.target_asset_id,
            protocol=session.protocol,
            status=session.status,
            last_checkin_at=session.last_checkin_at,
            metadata=session.session_metadata or {},
            created_by=session.created_by,
            created_at=session.created_at,
            updated_at=session.updated_at,
        )


class C2EventOut(BaseModel):
    id: int
    c2_session_id: uuid.UUID
    kind: str
    payload: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_event(cls, event: C2Event) -> Self:
        return cls(
            id=event.id,
            c2_session_id=event.c2_session_id,
            kind=event.kind,
            payload=event.payload or {},
            created_at=event.created_at,
        )


class KillSwitchOut(BaseModel):
    scope: str
    target_id: uuid.UUID
    cancelled_runs: int = 0
    cancelled_objectives: int = 0
    killed_shell_sessions: int = 0
    killed_c2_sessions: int = 0


class AuditLogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID | None
    actor_type: str
    actor_id: str | None
    action: str
    subject_type: str | None
    subject_id: str | None
    attrs: dict[str, Any]
    ip: str | None
    created_at: datetime
    prev_hash: str
    hash: str

    @classmethod
    def from_row(cls, row: AuditLog) -> Self:
        return cls(
            id=row.id,
            engagement_id=row.engagement_id,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            action=row.action,
            subject_type=row.subject_type,
            subject_id=row.subject_id,
            attrs=row.attrs or {},
            ip=row.ip,
            created_at=row.created_at,
            prev_hash=row.prev_hash,
            hash=row.hash,
        )


class AuditLogsPageOut(BaseModel):
    items: list[AuditLogOut]
    next_cursor: int | None = None


class AuditVerificationOut(BaseModel):
    valid: bool
    rows_checked: int
    first_invalid_id: int | None = None
    reason: str | None = None
    chain_scope: str = "global"


# --- Phase 3: chat, skills, playbooks, approvals, findings, traffic, artifacts ---


class SkillCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    risk_level: RiskLevel = RiskLevel.LOW
    tags: list[str] = Field(default_factory=list)
    version: str = Field(default="1.0.0", min_length=1, max_length=64)
    manifest: dict[str, Any] = Field(default_factory=dict)
    content: str = Field(default="", max_length=64000)


class SkillVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1, max_length=64)
    manifest: dict[str, Any] = Field(default_factory=dict)
    content: str = Field(default="", max_length=64000)


class SkillVersionOut(BaseModel):
    id: uuid.UUID
    skill_id: uuid.UUID
    version: str
    manifest: dict[str, Any]
    content: str
    checksum: str
    created_at: datetime

    @classmethod
    def from_version(cls, row: SkillVersion) -> Self:
        return cls(
            id=row.id,
            skill_id=row.skill_id,
            version=row.version,
            manifest=row.manifest or {},
            content=row.content,
            checksum=row.checksum,
            created_at=row.created_at,
        )


class SkillOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str | None
    risk_level: str
    tags: list[str]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    latest_version: SkillVersionOut | None = None

    @classmethod
    def from_skill(cls, skill: Skill, *, latest: SkillVersion | None = None) -> Self:
        return cls(
            id=skill.id,
            slug=skill.slug,
            name=skill.name,
            description=skill.description,
            risk_level=skill.risk_level,
            tags=list(skill.tags or []),
            created_by=skill.created_by,
            created_at=skill.created_at,
            updated_at=skill.updated_at,
            latest_version=SkillVersionOut.from_version(latest) if latest is not None else None,
        )


class PlaybookCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    definition: dict[str, Any] | None = None
    yaml: str | None = Field(default=None, max_length=256000)
    replace: bool = False

    @model_validator(mode="after")
    def _exactly_one_source(self) -> Self:
        provided = int(self.definition is not None) + int(self.yaml is not None)
        if provided != 1:
            raise ValueError("provide exactly one of 'definition' or 'yaml'")
        return self


class PlaybookOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str | None
    version: int
    definition: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_playbook(cls, playbook: Playbook) -> Self:
        return cls(
            id=playbook.id,
            slug=playbook.slug,
            name=playbook.name,
            description=playbook.description,
            version=playbook.version,
            definition=playbook.definition or {},
            created_by=playbook.created_by,
            created_at=playbook.created_at,
            updated_at=playbook.updated_at,
        )


class PlaybookRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inputs: dict[str, Any] = Field(default_factory=dict)
    objective_id: uuid.UUID | None = None


class PlaybookStepOut(BaseModel):
    id: uuid.UUID
    playbook_run_id: uuid.UUID
    step_key: str
    status: str
    attempt: int
    stage: str | None
    attack_technique: str | None
    output: dict[str, Any]
    approval_id: uuid.UUID | None
    error: str | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_step(cls, step: PlaybookStep) -> Self:
        return cls(
            id=step.id,
            playbook_run_id=step.playbook_run_id,
            step_key=step.step_key,
            status=step.status,
            attempt=step.attempt,
            stage=step.stage.value if step.stage is not None else None,
            attack_technique=step.attack_technique,
            output=step.output or {},
            approval_id=step.approval_id,
            error=step.error,
            started_at=step.started_at,
            ended_at=step.ended_at,
            created_at=step.created_at,
            updated_at=step.updated_at,
        )


class PlaybookRunOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    playbook_id: uuid.UUID
    playbook_slug: str | None = None
    objective_id: uuid.UUID | None
    status: str
    inputs: dict[str, Any]
    outputs: dict[str, Any]
    error: str | None
    created_by: uuid.UUID | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime
    steps: list[PlaybookStepOut] = Field(default_factory=list)

    @classmethod
    def from_run(
        cls,
        run: PlaybookRun,
        *,
        steps: list[PlaybookStep] | None = None,
        playbook_slug: str | None = None,
    ) -> Self:
        return cls(
            id=run.id,
            engagement_id=run.engagement_id,
            playbook_id=run.playbook_id,
            playbook_slug=playbook_slug,
            objective_id=run.objective_id,
            status=run.status,
            inputs=run.inputs or {},
            outputs=run.outputs or {},
            error=run.error,
            created_by=run.created_by,
            started_at=run.started_at,
            ended_at=run.ended_at,
            created_at=run.created_at,
            updated_at=run.updated_at,
            steps=[PlaybookStepOut.from_step(step) for step in (steps or [])],
        )


class ThreadCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)


class ChatMessageCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(default="user", max_length=16)
    content: str = Field(min_length=1, max_length=16000)
    tool_call_id: uuid.UUID | None = None
    token_count: int = Field(default=0, ge=0)


class ChatMessageOut(BaseModel):
    id: int
    thread_id: uuid.UUID
    role: str
    content: str
    tool_call_id: uuid.UUID | None
    token_count: int
    created_at: datetime

    @classmethod
    def from_message(cls, message: AgentChatMessage) -> Self:
        return cls(
            id=message.id,
            thread_id=message.thread_id,
            role=message.role,
            content=message.content,
            tool_call_id=message.tool_call_id,
            token_count=message.token_count,
            created_at=message.created_at,
        )


class ThreadOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    title: str
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_thread(cls, thread: AgentThread) -> Self:
        return cls(
            id=thread.id,
            engagement_id=thread.engagement_id,
            title=thread.title,
            created_by=thread.created_by,
            created_at=thread.created_at,
            updated_at=thread.updated_at,
        )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(min_length=1, max_length=16)
    reason: str | None = Field(default=None, max_length=4000)


class ApprovalOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    subject_type: str
    subject_id: str
    action: str
    target: str | None
    arguments: dict[str, Any]
    rationale: str | None
    impact: str | None
    risk_level: str
    status: str
    fingerprint: str
    requested_by: uuid.UUID | None
    requested_by_actor: str | None
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    consumed_at: datetime | None
    expires_at: datetime
    reason: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_approval(cls, approval: Approval) -> Self:
        return cls(
            id=approval.id,
            engagement_id=approval.engagement_id,
            subject_type=approval.subject_type,
            subject_id=approval.subject_id,
            action=approval.action,
            target=approval.target,
            arguments=approval.arguments or {},
            rationale=approval.rationale,
            impact=approval.impact,
            risk_level=approval.risk_level,
            status=approval.status,
            fingerprint=approval.fingerprint,
            requested_by=approval.requested_by,
            requested_by_actor=approval.requested_by_actor,
            decided_by=approval.decided_by,
            decided_at=approval.decided_at,
            consumed_at=approval.consumed_at,
            expires_at=approval.expires_at,
            reason=approval.reason,
            created_at=approval.created_at,
            updated_at=approval.updated_at,
        )


class FindingCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    severity: str = Field(default="medium", max_length=16)
    cvss: float | None = Field(default=None, ge=0, le=10)
    status: str = Field(default="open", max_length=24)
    category: str | None = Field(default=None, max_length=128)
    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=64)
    killchain_stage: str | None = Field(default=None, max_length=64)
    attack_tactic: str | None = Field(default=None, max_length=16)
    attack_technique: str | None = Field(default=None, max_length=32)
    objective_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    reproduction_steps: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None = None
    false_positive_reason: str | None = Field(default=None, max_length=4000)


class FindingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=500)
    severity: str | None = Field(default=None, max_length=16)
    cvss: float | None = Field(default=None, ge=0, le=10)
    status: str | None = Field(default=None, max_length=24)
    category: str | None = Field(default=None, max_length=128)
    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=64)
    killchain_stage: str | None = Field(default=None, max_length=64)
    attack_tactic: str | None = Field(default=None, max_length=16)
    attack_technique: str | None = Field(default=None, max_length=32)
    objective_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    reproduction_steps: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] | None = None
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None = None
    false_positive_reason: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("title", "severity", "status", "evidence", "owner_id"))
        return self


class FindingOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    company_id: uuid.UUID | None
    target_asset_id: uuid.UUID | None
    title: str
    severity: str
    cvss: float | None
    status: str
    category: str | None
    cwe: str | None
    owasp: str | None
    killchain_stage: str | None
    attack_tactic: str | None
    attack_technique: str | None
    description: str | None
    impact: str | None
    remediation: str | None
    reproduction_steps: str | None
    evidence: list[dict[str, Any]]
    node_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None
    verified_by: uuid.UUID | None
    verified_at: datetime | None
    false_positive_reason: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_finding(cls, finding: Finding) -> Self:
        return cls(
            id=finding.id,
            engagement_id=finding.engagement_id,
            objective_id=finding.objective_id,
            company_id=finding.company_id,
            target_asset_id=finding.target_asset_id,
            title=finding.title,
            severity=finding.severity,
            cvss=finding.cvss,
            status=finding.status,
            category=finding.category,
            cwe=finding.cwe,
            owasp=finding.owasp,
            killchain_stage=finding.killchain_stage.value
            if finding.killchain_stage is not None
            else None,
            attack_tactic=finding.attack_tactic,
            attack_technique=finding.attack_technique,
            description=finding.description,
            impact=finding.impact,
            remediation=finding.remediation,
            reproduction_steps=finding.reproduction_steps,
            evidence=list(finding.evidence) if isinstance(finding.evidence, list) else [],
            node_id=finding.node_id,
            owner_id=finding.owner_id,
            verified_by=finding.verified_by,
            verified_at=finding.verified_at,
            false_positive_reason=finding.false_positive_reason,
            created_by=finding.created_by,
            created_at=finding.created_at,
            updated_at=finding.updated_at,
        )


class TrafficRecordCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=16)
    method: str | None = Field(default=None, max_length=16)
    host: str | None = Field(default=None, max_length=253)
    path: str | None = Field(default=None, max_length=4096)
    status_code: int | None = Field(default=None, ge=100, le=599)
    request_size: int = Field(default=0, ge=0)
    response_size: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)
    started_at: datetime | None = None
    request_headers: dict[str, Any] = Field(default_factory=dict)
    response_headers: dict[str, Any] = Field(default_factory=dict)
    request_preview: str | None = Field(default=None, max_length=64000)
    response_preview: str | None = Field(default=None, max_length=64000)
    run_id: uuid.UUID | None = None
    tool_call_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    req_artifact_id: uuid.UUID | None = None
    resp_artifact_id: uuid.UUID | None = None
    pcap_artifact_id: uuid.UUID | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TrafficRecordOut(BaseModel):
    id: int
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    tool_call_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    finding_id: uuid.UUID | None
    kind: str
    method: str | None
    host: str | None
    path: str | None
    status_code: int | None
    request_size: int
    response_size: int
    duration_ms: int
    started_at: datetime
    request_headers: dict[str, Any]
    response_headers: dict[str, Any]
    req_artifact_id: uuid.UUID | None
    resp_artifact_id: uuid.UUID | None
    pcap_artifact_id: uuid.UUID | None
    metadata: dict[str, Any]

    @classmethod
    def from_record(cls, record: TrafficRecord) -> Self:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            run_id=record.run_id,
            tool_call_id=record.tool_call_id,
            c2_session_id=record.c2_session_id,
            finding_id=record.finding_id,
            kind=record.kind,
            method=record.method,
            host=record.host,
            path=record.path,
            status_code=record.status_code,
            request_size=record.request_size,
            response_size=record.response_size,
            duration_ms=record.duration_ms,
            started_at=record.started_at,
            request_headers=record.request_headers or {},
            response_headers=record.response_headers or {},
            req_artifact_id=record.req_artifact_id,
            resp_artifact_id=record.resp_artifact_id,
            pcap_artifact_id=record.pcap_artifact_id,
            metadata=record.record_metadata or {},
        )


class ArtifactCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str = Field(min_length=1, max_length=8_000_000)


class ArtifactOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    created_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_artifact(cls, artifact: Artifact) -> Self:
        return cls(
            id=artifact.id,
            engagement_id=artifact.engagement_id,
            filename=artifact.filename,
            content_type=artifact.content_type,
            size_bytes=artifact.size_bytes,
            sha256=artifact.sha256,
            created_by=artifact.created_by,
            created_at=artifact.created_at,
        )


# ---------------------------------------------------------------------------
# Phase 5: reports, audit archive, observability
# ---------------------------------------------------------------------------


class ReportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    format: ReportFormat
    objective_id: uuid.UUID | None = None


class ReportOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    objective_id: uuid.UUID | None
    title: str
    format: str
    status: str
    artifact_id: uuid.UUID
    template_version: str
    generated_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_report(cls, report: Report) -> Self:
        return cls(
            id=report.id,
            engagement_id=report.engagement_id,
            objective_id=report.objective_id,
            title=report.title,
            format=report.format,
            status=report.status,
            artifact_id=report.artifact_id,
            template_version=report.template_version,
            generated_by=report.generated_by,
            created_at=report.created_at,
        )


class AuditArchiveOut(BaseModel):
    engagement_id: uuid.UUID
    artifact: ArtifactOut
    verification: AuditVerificationOut
    rows_exported: int
    exported_at: datetime
