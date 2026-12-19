"""Objective CRUD and agent-run lifecycle services."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import (
    ACTIVE_RUN_STATUSES,
    EngagementStatus,
    ObjectiveStatus,
    RiskLevel,
    RunStatus,
)
from sekira_core.events import EventType
from sekira_core.killchain import KillChainStage, definition_for_stage
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.agent.runtime import default_run_budget
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.llm_runtime import RunBudget
from sekira.logs import write_log
from sekira.models import (
    AgentRun,
    Company,
    Engagement,
    EngagementMember,
    Objective,
    ScopeRule,
    TargetAsset,
)
from sekira.validation import ensure_no_nul, normalize_utc_datetime

MAX_TITLE_LENGTH = 500
MAX_DESCRIPTION_LENGTH = 8_000
MAX_STRING_LIST_ITEMS = 50
MAX_STRING_LIST_ITEM_LENGTH = 2_000
TERMINAL_OBJECTIVE_STATUSES = frozenset(
    {
        ObjectiveStatus.ACHIEVED.value,
        ObjectiveStatus.PARTIALLY_ACHIEVED.value,
        ObjectiveStatus.NOT_ACHIEVED.value,
        ObjectiveStatus.CANCELLED.value,
    }
)
EXECUTABLE_OBJECTIVE_STATUSES = frozenset(
    {ObjectiveStatus.DRAFT.value, ObjectiveStatus.ACTIVE.value}
)


def _validate_objective_status(value: str) -> str:
    try:
        return ObjectiveStatus(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error", f"invalid objective status: {value!r}", status_code=422
        ) from exc


def _validate_risk(value: str) -> str:
    try:
        return RiskLevel(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error", f"invalid risk_level: {value!r}", status_code=422
        ) from exc


def _validate_string_list(values: list[str], field: str) -> list[str]:
    if not isinstance(values, list):
        raise AppError("validation_error", f"{field} must be a list", status_code=422)
    if len(values) > MAX_STRING_LIST_ITEMS:
        raise AppError(
            "validation_error",
            f"{field} must contain at most {MAX_STRING_LIST_ITEMS} items",
            status_code=422,
        )
    normalized: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise AppError(
                "validation_error",
                f"{field} entries must be non-empty strings",
                status_code=422,
            )
        clean_item = ensure_no_nul(item, field).strip()
        # Reject oversized entries instead of silently truncating audit data.
        if len(clean_item) > MAX_STRING_LIST_ITEM_LENGTH:
            raise AppError(
                "validation_error",
                f"{field} entries must be at most {MAX_STRING_LIST_ITEM_LENGTH} characters",
                status_code=422,
            )
        normalized.append(clean_item)
    try:
        json.dumps(normalized, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AppError("validation_error", f"{field} must be finite JSON", status_code=422) from exc
    return normalized


def validate_stage_and_tactic(
    target_stage: KillChainStage | str,
    attack_tactic: str | None,
    attack_technique: str | None,
) -> tuple[KillChainStage, str, str | None]:
    """Validate kill-chain stage, matching tactic, and catalog technique."""

    try:
        stage = (
            target_stage
            if isinstance(target_stage, KillChainStage)
            else KillChainStage(target_stage)
        )
    except ValueError as exc:
        raise AppError(
            "validation_error", f"unknown target_stage: {target_stage!r}", status_code=422
        ) from exc
    definition = definition_for_stage(stage)
    tactic = definition.tactic
    if attack_tactic is not None and attack_tactic != tactic:
        raise AppError(
            "validation_error",
            f"attack_tactic must be {tactic} for stage {stage.value}",
            status_code=422,
        )
    technique = (
        ensure_no_nul(attack_technique, "attack_technique").strip() if attack_technique else None
    )
    if technique is not None:
        catalog = load_attack_catalog()
        valid = any(
            item.tactic == tactic and item.technique == technique for item in catalog.techniques
        )
        if not valid:
            raise AppError(
                "validation_error",
                f"attack_technique {technique!r} is not in the ATT&CK catalog for {tactic}",
                status_code=422,
            )
    return stage, tactic, technique


async def _validate_company(
    db: AsyncSession, *, engagement_id: uuid.UUID, company_id: uuid.UUID | None
) -> None:
    if company_id is None:
        return
    exists = (
        await db.execute(
            select(Company.id).where(
                Company.id == company_id, Company.engagement_id == engagement_id
            )
        )
    ).scalar_one_or_none()
    if exists is None:
        raise AppError("not_found", "company not found in this engagement", status_code=404)


def _now() -> datetime:
    return datetime.now(UTC)


def _ensure_engagement_period(engagement: Engagement, *, now: datetime) -> None:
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


async def _engagement_for_activity(db: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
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
    _ensure_engagement_period(engagement, now=_now())
    return engagement


async def _ensure_engagement_ready_for_execution(db: AsyncSession, engagement: Engagement) -> None:
    """Enforce the documented pre-activity engagement prerequisites.

    Before any run is queued the engagement must be active, inside its period,
    have an owner, and contain at least one company, approved target asset, and
    allow-list scope rule. This prevents Phase 2 execution tools from ever
    receiving an empty/ambiguous scope.
    """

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
    _ensure_engagement_period(engagement, now=_now())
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


def _resolve_budget_with_engagement_caps(
    *,
    engagement: Engagement,
    settings: Settings,
    requested: dict[str, Any] | None,
) -> RunBudget:
    """Resolve run budget against optional per-engagement caps."""

    defaults = default_run_budget(settings)
    raw_caps = (engagement.settings or {}).get("budget")
    if raw_caps is None:
        caps = defaults
    else:
        if not isinstance(raw_caps, dict):
            raise AppError(
                "validation_error",
                "engagement settings.budget must be an object",
                status_code=422,
            )
        caps = RunBudget.from_mapping(raw_caps, defaults=defaults)
    resolved = RunBudget.from_mapping(requested, defaults=caps)
    for field_name in (
        "max_iterations",
        "max_tokens",
        "max_cost_usd",
        "max_tool_calls",
        "max_duration_seconds",
    ):
        if (
            requested
            and field_name in requested
            and getattr(resolved, field_name) > getattr(caps, field_name)
        ):
            raise AppError(
                "validation_error",
                f"budget.{field_name} exceeds the engagement cap",
                status_code=422,
            )
    return resolved


async def publish_objective_updated(
    db: AsyncSession, objective: Objective, *, progress: float
) -> None:
    await publish_event(
        db,
        EventType.OBJECTIVE_UPDATED,
        {
            "objective_id": str(objective.id),
            "status": objective.status,
            "progress": progress,
        },
        engagement_id=objective.engagement_id,
    )


async def create_objective(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    context: AuthContext,
    title: str,
    description: str | None = None,
    target_stage: KillChainStage | str,
    attack_tactic: str | None = None,
    attack_technique: str | None = None,
    success_criteria: list[str] | None = None,
    constraints: list[str] | None = None,
    risk_level: str = RiskLevel.MEDIUM.value,
    status: str = ObjectiveStatus.DRAFT.value,
    company_id: uuid.UUID | None = None,
    finding_id: uuid.UUID | None = None,
    c2_session_id: uuid.UUID | None = None,
) -> Objective:
    await _engagement_for_activity(db, engagement_id)
    normalized_title = ensure_no_nul(title, "title").strip()
    if not normalized_title:
        raise AppError("validation_error", "title must not be empty", status_code=422)
    if len(normalized_title) > MAX_TITLE_LENGTH:
        raise AppError(
            "validation_error",
            f"title must be at most {MAX_TITLE_LENGTH} characters",
            status_code=422,
        )
    normalized_description = (
        ensure_no_nul(description, "description").strip() if description else None
    )
    if normalized_description and len(normalized_description) > MAX_DESCRIPTION_LENGTH:
        raise AppError(
            "validation_error",
            f"description must be at most {MAX_DESCRIPTION_LENGTH} characters",
            status_code=422,
        )
    normalized_status = _validate_objective_status(status)
    if normalized_status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError(
            "validation_error",
            "objectives cannot be created with a terminal status",
            status_code=422,
        )
    stage, tactic, technique = validate_stage_and_tactic(
        target_stage, attack_tactic, attack_technique
    )
    await _validate_company(db, engagement_id=engagement_id, company_id=company_id)
    objective = Objective(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        company_id=company_id,
        # Forward references to findings/c2_sessions (later phases); ownership
        # validation is added when those tables and their APIs land.
        finding_id=finding_id,
        c2_session_id=c2_session_id,
        title=normalized_title,
        description=normalized_description,
        target_stage=stage,
        attack_tactic=tactic,
        attack_technique=technique,
        success_criteria=_validate_string_list(success_criteria or [], "success_criteria"),
        constraints=_validate_string_list(constraints or [], "constraints"),
        risk_level=_validate_risk(risk_level),
        status=normalized_status,
        created_by=context.user.id,
    )
    db.add(objective)
    await db.flush()
    await publish_objective_updated(db, objective, progress=0.0)
    return objective


async def update_objective(
    db: AsyncSession,
    objective: Objective,
    *,
    title: str | None = None,
    description: str | None = None,
    description_provided: bool = False,
    target_stage: KillChainStage | str | None = None,
    attack_tactic: str | None = None,
    attack_technique: str | None = None,
    attack_technique_provided: bool = False,
    success_criteria: list[str] | None = None,
    constraints: list[str] | None = None,
    risk_level: str | None = None,
    status: str | None = None,
    company_id: uuid.UUID | None = None,
    company_id_provided: bool = False,
) -> Objective:
    if objective.status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError(
            "conflict",
            "terminal objectives cannot be modified",
            status_code=409,
        )
    if title is not None:
        normalized_title = ensure_no_nul(title, "title").strip()
        if not normalized_title or len(normalized_title) > MAX_TITLE_LENGTH:
            raise AppError(
                "validation_error",
                f"title must be between 1 and {MAX_TITLE_LENGTH} characters",
                status_code=422,
            )
        objective.title = normalized_title
    if description_provided:
        normalized_description = (
            ensure_no_nul(description, "description").strip() if description else None
        )
        if normalized_description and len(normalized_description) > MAX_DESCRIPTION_LENGTH:
            raise AppError(
                "validation_error",
                f"description must be at most {MAX_DESCRIPTION_LENGTH} characters",
                status_code=422,
            )
        objective.description = normalized_description
    new_stage = target_stage if target_stage is not None else objective.target_stage
    technique_candidate = (
        attack_technique if attack_technique_provided else objective.attack_technique
    )
    tactic_candidate = attack_tactic if attack_tactic is not None else None
    if tactic_candidate is None and new_stage == objective.target_stage:
        tactic_candidate = objective.attack_tactic
    stage, tactic, technique = validate_stage_and_tactic(
        new_stage, tactic_candidate, technique_candidate
    )
    objective.target_stage = stage
    objective.attack_tactic = tactic
    objective.attack_technique = technique
    if success_criteria is not None:
        objective.success_criteria = _validate_string_list(success_criteria, "success_criteria")
    if constraints is not None:
        objective.constraints = _validate_string_list(constraints, "constraints")
    if risk_level is not None:
        objective.risk_level = _validate_risk(risk_level)
    if status is not None:
        normalized_status = _validate_objective_status(status)
        if normalized_status in TERMINAL_OBJECTIVE_STATUSES:
            raise AppError(
                "conflict",
                "terminal objective status must be set through execute or cancel",
                status_code=409,
            )
        objective.status = normalized_status
    if company_id_provided:
        await _validate_company(db, engagement_id=objective.engagement_id, company_id=company_id)
        objective.company_id = company_id
    objective.updated_at = datetime.now(UTC)
    await db.flush()
    await publish_objective_updated(db, objective, progress=0.0)
    return objective


async def delete_objective(db: AsyncSession, objective: Objective) -> None:
    if objective.status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError(
            "conflict",
            "terminal objectives cannot be deleted",
            status_code=409,
        )
    active = (
        await db.execute(
            select(AgentRun.id).where(
                AgentRun.objective_id == objective.id,
                AgentRun.status.in_([status.value for status in ACTIVE_RUN_STATUSES]),
            )
        )
    ).first()
    if active is not None:
        raise AppError(
            "conflict",
            "cancel active runs before deleting this objective",
            status_code=409,
        )
    await db.delete(objective)
    await db.flush()


async def create_run_for_objective(
    db: AsyncSession,
    *,
    objective: Objective,
    settings: Settings,
    budget: dict[str, Any] | None = None,
) -> AgentRun:
    """Create a queued run after enforcing engagement and objective gates."""

    if objective.status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError(
            "conflict",
            f"{objective.status} objectives cannot be executed",
            status_code=409,
        )
    if objective.status not in EXECUTABLE_OBJECTIVE_STATUSES:
        raise AppError("conflict", "objective is not executable", status_code=409)
    engagement = await db.get(Engagement, objective.engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    await _ensure_engagement_ready_for_execution(db, engagement)
    active_run = (
        await db.execute(
            select(AgentRun.id).where(
                AgentRun.objective_id == objective.id,
                AgentRun.status.in_([status.value for status in ACTIVE_RUN_STATUSES]),
            )
        )
    ).first()
    if active_run is not None:
        raise AppError("conflict", "objective already has an active run", status_code=409)

    resolved_budget = _resolve_budget_with_engagement_caps(
        engagement=engagement,
        settings=settings,
        requested=budget,
    )
    if objective.status == ObjectiveStatus.DRAFT.value:
        objective.status = ObjectiveStatus.ACTIVE.value
        await publish_objective_updated(db, objective, progress=0.0)

    run = AgentRun(
        id=uuid.uuid4(),
        engagement_id=objective.engagement_id,
        objective_id=objective.id,
        status=RunStatus.QUEUED.value,
        stage=objective.target_stage,
        budget=resolved_budget.to_dict(),
        usage={},
    )
    db.add(run)
    try:
        await db.flush()
    except IntegrityError as exc:
        # The partial unique index is the final guard against concurrent
        # execute requests racing past the SELECT above.
        raise AppError(
            "conflict",
            "objective already has an active run",
            status_code=409,
        ) from exc
    await write_log(
        db,
        engagement_id=run.engagement_id,
        run_id=run.id,
        source="agent",
        level="info",
        message="agent run queued",
        attrs={"run_id": str(run.id), "objective_id": str(objective.id)},
    )
    return run


async def cancel_run_record(
    db: AsyncSession,
    run: AgentRun,
    *,
    actor_id: uuid.UUID | str | None,
    reason: str = "cancelled by operator",
) -> AgentRun:
    """Mark a queued/running run cancelled and emit terminal events."""

    if run.status not in {status.value for status in ACTIVE_RUN_STATUSES}:
        return run
    run.status = RunStatus.CANCELLED.value
    run.ended_at = datetime.now(UTC)
    run.error = reason
    run.updated_at = datetime.now(UTC)
    await publish_event(
        db,
        EventType.RUN_FINISHED,
        {
            "run_id": str(run.id),
            "status": RunStatus.CANCELLED.value,
            "usage": run.usage or {},
        },
        engagement_id=run.engagement_id,
        run_id=run.id,
    )
    await write_log(
        db,
        engagement_id=run.engagement_id,
        run_id=run.id,
        source="agent",
        level="warning",
        message="agent run cancelled",
        attrs={"run_id": str(run.id), "reason": reason},
    )
    await write_audit_log(
        db,
        action="run.cancel",
        actor_type="user",
        actor_id=actor_id,
        engagement_id=run.engagement_id,
        subject_type="agent_run",
        subject_id=str(run.id),
        attrs={"reason": reason},
    )
    await db.flush()
    return run


async def cancel_objective(
    db: AsyncSession, objective: Objective, *, context: AuthContext
) -> list[AgentRun]:
    if objective.status == ObjectiveStatus.CANCELLED.value:
        return []
    if objective.status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError(
            "conflict",
            "terminal objectives cannot be cancelled",
            status_code=409,
        )
    objective.status = ObjectiveStatus.CANCELLED.value
    objective.updated_at = datetime.now(UTC)
    await publish_objective_updated(db, objective, progress=0.0)
    runs = list(
        (
            await db.execute(
                select(AgentRun).where(
                    AgentRun.objective_id == objective.id,
                    AgentRun.status.in_([status.value for status in ACTIVE_RUN_STATUSES]),
                )
            )
        ).scalars()
    )
    for run in runs:
        await cancel_run_record(db, run, actor_id=context.user.id)
    await db.flush()
    return runs
