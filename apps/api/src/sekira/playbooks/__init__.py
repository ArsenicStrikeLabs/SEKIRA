"""YAML playbook definition validation and the deterministic step engine.

A playbook is a DAG of steps with input variables, dependencies, optional
approval gates, and optional success criteria. The definition is validated by
Pydantic before it is stored, and the engine executes steps in dependency order
inside the API/worker process:

- ``internal:create_finding`` creates an engagement finding from the step body.
- ``internal:request_approval`` opens an approval gate and pauses the run.
- ``skill:<slug>`` resolves an immutable skill version and records its manifest
  as guidance; execution still happens through policy-guarded sandbox tools.
- ``internal:noop`` records a step output without side effects.

Every run/step status change publishes ``playbook.run.updated`` and
``playbook.step.updated`` in the caller's transaction. A step with
``approval_gate: true`` pauses the run as ``waiting_approval``; approving the
linked approval resumes it.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from sekira_core.domain import (
    ApprovalStatus,
    PlaybookRunStatus,
    PlaybookStepStatus,
    RiskLevel,
)
from sekira_core.events import EventType
from sekira_core.killchain import KillChainStage
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.approvals import create_approval
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.bus import register_event_handler
from sekira.events.service import EventRecord, publish_event
from sekira.findings import create_finding
from sekira.models import Approval, Playbook, PlaybookRun, PlaybookStep
from sekira.redaction import redact_data
from sekira.skills import load_skill_by_slug, load_skill_version, validate_slug
from sekira.taxonomy import validate_stage_and_tactic
from sekira.validation import ensure_json_safe, ensure_no_nul, sanitize_untrusted_json

MAX_PLAYBOOK_STEPS = 50
MAX_STEP_ID_LENGTH = 64
INTERNAL_ACTIONS: frozenset[str] = frozenset({"noop", "create_finding", "request_approval"})
_TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_CRITERIA_PATH = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")


def _parse_success_criteria(criteria: str) -> tuple[str, str, Any]:
    """Parse a restricted ``path == literal`` / ``path != literal`` check."""

    normalized = criteria.strip()
    for operator in ("==", "!="):
        if operator in normalized:
            path, _, literal = normalized.partition(operator)
            clean_path = path.strip()
            raw_literal = literal.strip()
            if not _CRITERIA_PATH.match(clean_path) or not raw_literal:
                break
            try:
                expected = json.loads(raw_literal)
            except json.JSONDecodeError:
                expected = raw_literal.strip("'\"")
            return operator, clean_path, expected
    raise ValueError("success_criteria must use 'path == value' or 'path != value'")


class PlaybookStepDefinition(BaseModel):
    """One validated playbook step."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=MAX_STEP_ID_LENGTH)
    uses: str = Field(min_length=1, max_length=256)
    with_: dict[str, Any] = Field(default_factory=dict, alias="with")
    depends_on: list[str] = Field(default_factory=list)
    approval_gate: bool = False
    success_criteria: str | None = Field(default=None, max_length=500)
    timeout_seconds: int | None = Field(default=None, ge=1, le=3600)
    retry: int = Field(default=0, ge=0, le=5)
    stage: str | None = Field(default=None, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)
    risk_level: RiskLevel | None = None

    @field_validator("id")
    @classmethod
    def _validate_step_id(cls, value: str) -> str:
        normalized = ensure_no_nul(value, "step.id").strip()
        if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$", normalized):
            raise ValueError("step id must start with a letter and use letters, digits, _ or -")
        return normalized

    @field_validator("uses")
    @classmethod
    def _validate_uses(cls, value: str) -> str:
        normalized = ensure_no_nul(value, "step.uses").strip()
        if ":" not in normalized:
            raise ValueError("step uses must be 'internal:<action>' or 'skill:<slug>'")
        kind, _, target = normalized.partition(":")
        if kind == "internal":
            if target not in INTERNAL_ACTIONS:
                raise ValueError(
                    f"unsupported internal action: {target!r}; allowed: {sorted(INTERNAL_ACTIONS)}"
                )
        elif kind == "skill":
            try:
                validate_slug(target, "step.uses")
            except AppError as exc:
                raise ValueError(exc.message) from exc
        else:
            raise ValueError("step uses must be 'internal:<action>' or 'skill:<slug>'")
        return normalized

    @field_validator("success_criteria")
    @classmethod
    def _validate_success_criteria(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _parse_success_criteria(value)
        return value.strip()

    @model_validator(mode="after")
    def _validate_attack_metadata(self) -> PlaybookStepDefinition:
        if self.attack_technique is not None and self.stage is None:
            raise ValueError("step attack_technique requires a stage")
        return self


class PlaybookDefinition(BaseModel):
    """A validated playbook document."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128)
    version: int = Field(default=1, ge=1)
    name: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=4_000)
    stage: str | None = Field(default=None, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)
    inputs: list[str] = Field(default_factory=list)
    steps: list[PlaybookStepDefinition] = Field(min_length=1)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        normalized = validate_slug(value, "id")
        if "/" in normalized:
            raise ValueError("playbook id must not contain '/'")
        return normalized

    @model_validator(mode="after")
    def _validate_attack_metadata(self) -> PlaybookDefinition:
        if self.attack_technique is not None and self.stage is None:
            raise ValueError("attack_technique requires a stage")
        return self

    @field_validator("inputs")
    @classmethod
    def _validate_inputs(cls, value: list[str]) -> list[str]:
        if len(value) > 32:
            raise ValueError("inputs must contain at most 32 names")
        normalized: list[str] = []
        for item in value:
            clean = ensure_no_nul(item, "inputs").strip()
            if not re.match(r"^[A-Za-z][A-Za-z0-9_]{0,63}$", clean):
                raise ValueError(f"invalid input name: {item!r}")
            normalized.append(clean)
        return normalized

    @field_validator("steps")
    @classmethod
    def _validate_steps(cls, value: list[PlaybookStepDefinition]) -> list[PlaybookStepDefinition]:
        ids = [step.id for step in value]
        if len(set(ids)) != len(ids):
            raise ValueError("step ids must be unique")
        known = set(ids)
        for step in value:
            for dependency in step.depends_on:
                if dependency not in known:
                    raise ValueError(f"step {step.id!r} depends on unknown step {dependency!r}")
                if dependency == step.id:
                    raise ValueError(f"step {step.id!r} cannot depend on itself")
        # Detect cycles with an iterative depth-first search over the DAG.
        state: dict[str, int] = {step_id: 0 for step_id in ids}
        dependencies = {step.id: list(step.depends_on) for step in value}
        for root in ids:
            if state[root] != 0:
                continue
            stack: list[tuple[str, int]] = [(root, 0)]
            while stack:
                node, index = stack.pop()
                if index == 0:
                    if state[node] == 1:
                        raise ValueError("playbook steps must not contain a dependency cycle")
                    if state[node] == 2:
                        continue
                    state[node] = 1
                neighbours = dependencies[node]
                if index < len(neighbours):
                    stack.append((node, index + 1))
                    neighbour = neighbours[index]
                    if state[neighbour] == 1:
                        raise ValueError("playbook steps must not contain a dependency cycle")
                    if state[neighbour] == 0:
                        stack.append((neighbour, 0))
                else:
                    state[node] = 2
        return value


def validate_playbook_definition(
    document: dict[str, Any], *, max_steps: int = MAX_PLAYBOOK_STEPS
) -> PlaybookDefinition:
    """Validate a raw YAML/JSON playbook document."""

    if not isinstance(document, dict):
        raise AppError("validation_error", "playbook must be an object", status_code=422)
    safe = ensure_json_safe(document, "definition")
    if not isinstance(safe, dict):
        raise AppError("validation_error", "playbook must be an object", status_code=422)
    if len(safe.get("steps") or []) > max_steps:
        raise AppError(
            "validation_error",
            f"playbook must contain at most {max_steps} steps",
            status_code=422,
        )
    try:
        definition = PlaybookDefinition.model_validate(safe)
    except ValidationError as exc:
        # Pydantic error ``ctx`` can hold exception instances (e.g. ValueError
        # from validators) which are not JSON-serializable; keep only the
        # stable location/message/type fields.
        errors = [
            {
                "loc": [str(part) for part in error.get("loc", ())],
                "msg": str(error.get("msg", "")),
                "type": str(error.get("type", "")),
            }
            for error in exc.errors(include_url=False, include_input=False)
        ]
        raise AppError(
            "validation_error",
            "playbook definition is invalid",
            status_code=422,
            details={"errors": errors},
        ) from exc
    if definition.stage is not None:
        validate_stage_and_tactic(definition.stage, None, definition.attack_technique)
    for step in definition.steps:
        if step.stage is not None:
            validate_stage_and_tactic(step.stage, None, step.attack_technique)
    return definition


def parse_playbook_yaml(text: str, *, max_steps: int = MAX_PLAYBOOK_STEPS) -> PlaybookDefinition:
    """Parse and validate a YAML playbook document.

    PyYAML is imported lazily so the API does not depend on it at import time.
    ``safe_load`` is used exclusively; arbitrary object construction is not
    possible.
    """

    normalized = ensure_no_nul(text, "definition")
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - dependency is packaged
        raise AppError(
            "service_unavailable", "YAML parsing is not available", status_code=503
        ) from exc
    try:
        document = yaml.safe_load(normalized)
    except yaml.YAMLError as exc:
        raise AppError(
            "validation_error", "playbook YAML could not be parsed", status_code=422
        ) from exc
    return validate_playbook_definition(document, max_steps=max_steps)


async def create_playbook(
    db: AsyncSession,
    *,
    document: dict[str, Any],
    created_by: uuid.UUID | None = None,
    settings: Settings,
    replace: bool = False,
) -> Playbook:
    """Create a playbook; ``replace`` bumps an existing slug to the new version."""

    definition = validate_playbook_definition(document, max_steps=settings.playbook_max_steps)
    stored = definition.model_dump(by_alias=True, mode="json")
    existing = (
        await db.execute(select(Playbook).where(Playbook.slug == definition.id))
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    if existing is not None:
        if not replace:
            raise AppError(
                "conflict", f"playbook {definition.id!r} already exists", status_code=409
            )
        existing.name = definition.name or existing.name
        existing.description = definition.description
        existing.version = definition.version
        existing.definition = stored
        existing.updated_at = now
        await db.flush()
        return existing
    playbook = Playbook(
        id=uuid.uuid4(),
        slug=definition.id,
        name=definition.name or definition.id,
        description=definition.description,
        version=definition.version,
        definition=stored,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(playbook)
    await db.flush()
    return playbook


async def load_playbook(db: AsyncSession, playbook_id: uuid.UUID) -> Playbook:
    playbook = (
        await db.execute(select(Playbook).where(Playbook.id == playbook_id))
    ).scalar_one_or_none()
    if playbook is None:
        raise AppError("not_found", "playbook not found", status_code=404)
    return playbook


async def load_playbook_by_slug(db: AsyncSession, slug: str) -> Playbook:
    normalized = validate_slug(slug)
    playbook = (
        await db.execute(select(Playbook).where(Playbook.slug == normalized))
    ).scalar_one_or_none()
    if playbook is None:
        raise AppError("not_found", "playbook not found", status_code=404)
    return playbook


async def list_playbooks(db: AsyncSession) -> list[Playbook]:
    rows = await db.execute(select(Playbook).order_by(Playbook.slug.asc()))
    return list(rows.scalars())


async def load_playbook_run(db: AsyncSession, run_id: uuid.UUID) -> PlaybookRun:
    run = (
        await db.execute(select(PlaybookRun).where(PlaybookRun.id == run_id))
    ).scalar_one_or_none()
    if run is None:
        raise AppError("not_found", "playbook run not found", status_code=404)
    return run


async def list_playbook_runs(db: AsyncSession, engagement_id: uuid.UUID) -> list[PlaybookRun]:
    rows = await db.execute(
        select(PlaybookRun)
        .where(PlaybookRun.engagement_id == engagement_id)
        .order_by(PlaybookRun.created_at.desc(), PlaybookRun.id.desc())
    )
    return list(rows.scalars())


async def list_playbook_steps(db: AsyncSession, run_id: uuid.UUID) -> list[PlaybookStep]:
    rows = await db.execute(
        select(PlaybookStep)
        .where(PlaybookStep.playbook_run_id == run_id)
        .order_by(PlaybookStep.created_at.asc(), PlaybookStep.id.asc())
    )
    return list(rows.scalars())


async def publish_run_updated(db: AsyncSession, run: PlaybookRun) -> None:
    await publish_event(
        db,
        EventType.PLAYBOOK_RUN_UPDATED,
        {"run_id": str(run.id), "playbook_id": str(run.playbook_id), "status": run.status},
        engagement_id=run.engagement_id,
    )


async def publish_step_updated(db: AsyncSession, run: PlaybookRun, step: PlaybookStep) -> None:
    await publish_event(
        db,
        EventType.PLAYBOOK_STEP_UPDATED,
        {
            "run_id": str(run.id),
            "step_key": step.step_key,
            "status": step.status,
            "attempt": max(1, step.attempt),
        },
        engagement_id=run.engagement_id,
    )


# --- Template resolution and success criteria --------------------------------


def _resolve_path(value: Any, path: str) -> Any:
    current = value
    for segment in path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return None
            current = current[segment]
        else:
            return None
    return current


def _render_value(value: Any, context: dict[str, Any]) -> Any:
    if isinstance(value, str):
        whole = _TEMPLATE.fullmatch(value.strip())
        if whole is not None:
            # Preserve the original type when the whole string is a placeholder.
            return _resolve_path(context, whole.group(1))
        return _TEMPLATE.sub(
            lambda match: (
                ""
                if (resolved := _resolve_path(context, match.group(1))) is None
                else str(resolved)
            ),
            value,
        )
    if isinstance(value, dict):
        return {key: _render_value(item, context) for key, item in value.items()}
    if isinstance(value, list):
        return [_render_value(item, context) for item in value]
    return value


def _evaluate_success_criteria(criteria: str, output: dict[str, Any]) -> bool:
    """Evaluate a restricted ``path == literal`` / ``path != literal`` check."""

    try:
        operator, path, expected = _parse_success_criteria(criteria)
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc
    actual = _resolve_path(output, path)
    return bool(actual == expected if operator == "==" else actual != expected)


# --- Engine ------------------------------------------------------------------


async def _create_step_rows(
    db: AsyncSession, *, run: PlaybookRun, definition: PlaybookDefinition
) -> list[PlaybookStep]:
    now = datetime.now(UTC)
    rows: list[PlaybookStep] = []
    for step_definition in definition.steps:
        stage: KillChainStage | None = None
        technique: str | None = None
        if step_definition.stage is not None:
            stage, _tactic, technique = validate_stage_and_tactic(
                step_definition.stage, None, step_definition.attack_technique
            )
        row = PlaybookStep(
            id=uuid.uuid4(),
            playbook_run_id=run.id,
            step_key=step_definition.id,
            status=PlaybookStepStatus.PENDING.value,
            attempt=0,
            stage=stage,
            attack_technique=technique,
            output={},
            created_at=now,
            updated_at=now,
        )
        db.add(row)
        rows.append(row)
    await db.flush()
    return rows


def _topological_order(definition: PlaybookDefinition) -> list[PlaybookStepDefinition]:
    by_id = {step.id: step for step in definition.steps}
    ordered: list[PlaybookStepDefinition] = []
    visited: set[str] = set()

    def visit(step_id: str) -> None:
        if step_id in visited:
            return
        visited.add(step_id)
        for dependency in by_id[step_id].depends_on:
            visit(dependency)
        ordered.append(by_id[step_id])

    for step in definition.steps:
        visit(step.id)
    return ordered


async def _run_internal_action(
    db: AsyncSession,
    *,
    run: PlaybookRun,
    step_definition: PlaybookStepDefinition,
    payload: dict[str, Any],
) -> dict[str, Any]:
    action = step_definition.uses.partition(":")[2]
    if action == "noop":
        return {"ok": True, "payload": payload}
    if action == "create_finding":
        title = str(payload.get("title") or "").strip()
        if not title:
            raise AppError(
                "validation_error",
                "internal:create_finding requires a title",
                status_code=422,
            )
        finding = await create_finding(
            db,
            engagement_id=run.engagement_id,
            title=title,
            severity=str(payload.get("severity") or "medium"),
            status=str(payload.get("status") or "open"),
            description=payload.get("description"),
            impact=payload.get("impact"),
            remediation=payload.get("remediation"),
            reproduction_steps=payload.get("reproduction_steps"),
            evidence=payload.get("evidence"),
            objective_id=run.objective_id,
            created_by=run.created_by,
            source="playbook",
        )
        return {"finding_id": str(finding.id), "status": finding.status}
    if action == "request_approval":
        approval = await create_approval(
            db,
            engagement_id=run.engagement_id,
            subject_type="playbook_step",
            subject_id=f"{run.id}:{step_definition.id}",
            action="playbook.step",
            target=str(payload.get("target") or run.playbook_id),
            arguments=payload,
            rationale=payload.get("rationale"),
            impact=payload.get("impact"),
            risk_level=str(payload.get("risk_level") or RiskLevel.HIGH.value),
            ttl_seconds=3_600,
            requested_by_actor=f"playbook_run:{run.id}",
        )
        return {"approval_id": str(approval.id), "approval_required": True}
    raise AppError(
        "validation_error",
        f"unsupported internal action: {action!r}",
        status_code=422,
    )


async def _run_skill_action(
    db: AsyncSession,
    *,
    step_definition: PlaybookStepDefinition,
    payload: dict[str, Any],
) -> dict[str, Any]:
    slug = step_definition.uses.partition(":")[2]
    skill = await load_skill_by_slug(db, slug)
    version = await load_skill_version(db, skill.id)
    return {
        "skill_id": str(skill.id),
        "skill_slug": skill.slug,
        "skill_version": version.version,
        "checksum": version.checksum,
        "risk_level": skill.risk_level,
        "allowed_tools": version.manifest.get("allowed_tools", []),
        "guidance": "skills provide guidance; execution uses policy-guarded tools",
        "payload": payload,
        "untrusted": False,
    }


async def _execute_step(
    db: AsyncSession,
    *,
    run: PlaybookRun,
    step: PlaybookStep,
    step_definition: PlaybookStepDefinition,
    context: dict[str, Any],
    skip_approval_gate: bool = False,
) -> bool:
    """Execute one step; return ``True`` when the run should pause for approval."""

    now = datetime.now(UTC)
    step.attempt += 1
    step.status = PlaybookStepStatus.RUNNING.value
    step.started_at = now
    step.updated_at = now
    await publish_step_updated(db, run, step)
    rendered = _render_value(step_definition.with_, context)
    payload: dict[str, Any] = rendered if isinstance(rendered, dict) else {}
    payload = redact_data(ensure_json_safe(payload, "step payload"))
    if not isinstance(payload, dict):
        payload = {}
    # A step-level approval gate blocks execution until an operator approves.
    # When resuming an already-approved gated step the gate is skipped.
    if step_definition.approval_gate and not skip_approval_gate:
        approval = await create_approval(
            db,
            engagement_id=run.engagement_id,
            subject_type="playbook_step",
            subject_id=f"{run.id}:{step.step_key}",
            action="playbook.step",
            target=step_definition.uses,
            arguments={
                "step_key": step.step_key,
                "uses": step_definition.uses,
                "payload": payload,
                "risk_level": (
                    step_definition.risk_level.value if step_definition.risk_level else None
                ),
            },
            rationale=f"playbook step {step.step_key} requires approval",
            risk_level=(
                step_definition.risk_level.value
                if step_definition.risk_level
                else RiskLevel.HIGH.value
            ),
            ttl_seconds=3_600,
            requested_by_actor=f"playbook_run:{run.id}",
        )
        step.approval_id = approval.id
        step.status = PlaybookStepStatus.WAITING_APPROVAL.value
        step.updated_at = datetime.now(UTC)
        run.status = PlaybookRunStatus.WAITING_APPROVAL.value
        run.updated_at = step.updated_at
        await publish_step_updated(db, run, step)
        await publish_run_updated(db, run)
        return True
    attempts = max(1, int(step_definition.retry) + 1)
    kind = step_definition.uses.partition(":")[0]
    last_error = "step failed"
    for attempt_index in range(attempts):
        if attempt_index > 0:
            step.attempt += 1
            step.status = PlaybookStepStatus.RUNNING.value
            step.error = None
            step.updated_at = datetime.now(UTC)
            await publish_step_updated(db, run, step)
        try:
            async with db.begin_nested():

                async def _run_action() -> dict[str, Any]:
                    if kind == "skill":
                        return await _run_skill_action(
                            db, step_definition=step_definition, payload=payload
                        )
                    return await _run_internal_action(
                        db, run=run, step_definition=step_definition, payload=payload
                    )

                action = _run_action()
                if step_definition.timeout_seconds is not None:
                    output = await asyncio.wait_for(
                        action, timeout=float(step_definition.timeout_seconds)
                    )
                else:
                    output = await action
                normalized_output = redact_data(
                    sanitize_untrusted_json(ensure_json_safe(output, "step output"))
                )
                if not isinstance(normalized_output, dict):
                    normalized_output = {"value": normalized_output}
                if step_definition.success_criteria is not None and not _evaluate_success_criteria(
                    step_definition.success_criteria, normalized_output
                ):
                    raise AppError(
                        "conflict",
                        f"success criteria not met: {step_definition.success_criteria}",
                        status_code=409,
                    )
            step.output = normalized_output
            step.status = PlaybookStepStatus.SUCCEEDED.value
            step.error = None
            last_error = ""
            break
        except TimeoutError:
            last_error = (
                f"step timed out after {step_definition.timeout_seconds}s"
                if step_definition.timeout_seconds is not None
                else "step timed out"
            )
        except AppError as exc:
            last_error = exc.message[:2_000]
        except Exception as exc:  # pragma: no cover - defensive boundary
            last_error = f"step failed: {exc}"[:2_000]
    if last_error:
        step.status = PlaybookStepStatus.FAILED.value
        step.error = last_error
    step.ended_at = datetime.now(UTC)
    step.updated_at = step.ended_at
    await publish_step_updated(db, run, step)
    return False


async def _fail_run_for_step(
    db: AsyncSession,
    *,
    run: PlaybookRun,
    steps_by_key: dict[str, PlaybookStep],
    step: PlaybookStep,
    reason: str,
) -> PlaybookRun:
    """Mark a step/run failed and skip every other unfinished step."""

    now = datetime.now(UTC)
    step.status = PlaybookStepStatus.FAILED.value
    step.error = reason[:2_000]
    step.ended_at = now
    step.updated_at = now
    run.status = PlaybookRunStatus.FAILED.value
    run.error = f"step {step.step_key} failed: {step.error}"
    run.ended_at = now
    run.updated_at = now
    await publish_step_updated(db, run, step)
    for other in steps_by_key.values():
        if other.id == step.id:
            continue
        if other.status in {
            PlaybookStepStatus.PENDING.value,
            PlaybookStepStatus.WAITING_APPROVAL.value,
        }:
            if other.status == PlaybookStepStatus.WAITING_APPROVAL.value and other.approval_id:
                other_approval = await db.get(Approval, other.approval_id)
                if (
                    other_approval is not None
                    and other_approval.status == ApprovalStatus.PENDING.value
                ):
                    other_approval.status = ApprovalStatus.CANCELLED.value
                    other_approval.updated_at = now
                    await publish_event(
                        db,
                        EventType.APPROVAL_DECIDED,
                        {"approval_id": str(other_approval.id), "status": other_approval.status},
                        engagement_id=run.engagement_id,
                    )
            other.status = PlaybookStepStatus.SKIPPED.value
            other.ended_at = now
            other.updated_at = now
            await publish_step_updated(db, run, other)
    await publish_run_updated(db, run)
    return run


async def fail_playbook_run_for_approval(
    db: AsyncSession, *, approval_id: uuid.UUID, reason: str
) -> None:
    """Fail the waiting playbook step/run linked to an expired/denied approval."""

    step = (
        await db.execute(
            select(PlaybookStep).where(
                PlaybookStep.approval_id == approval_id,
                PlaybookStep.status == PlaybookStepStatus.WAITING_APPROVAL.value,
            )
        )
    ).scalar_one_or_none()
    if step is None:
        return
    run = await db.get(PlaybookRun, step.playbook_run_id)
    if run is None or run.status not in {
        PlaybookRunStatus.PENDING.value,
        PlaybookRunStatus.RUNNING.value,
        PlaybookRunStatus.WAITING_APPROVAL.value,
    }:
        return
    steps = await list_playbook_steps(db, run.id)
    steps_by_key = {item.step_key: item for item in steps}
    await _fail_run_for_step(db, run=run, steps_by_key=steps_by_key, step=step, reason=reason)


async def _advance(
    db: AsyncSession,
    *,
    run: PlaybookRun,
    steps_by_key: dict[str, PlaybookStep],
    definition: PlaybookDefinition,
    context: dict[str, Any],
    resume_step_key: str | None = None,
) -> PlaybookRun:
    """Execute pending steps in dependency order until done or paused."""

    status_by_key = {key: step.status for key, step in steps_by_key.items()}
    if resume_step_key is not None:
        status_by_key[resume_step_key] = PlaybookStepStatus.PENDING.value
    run.status = PlaybookRunStatus.RUNNING.value
    run.started_at = run.started_at or datetime.now(UTC)
    run.updated_at = datetime.now(UTC)
    await publish_run_updated(db, run)

    for step_definition in _topological_order(definition):
        step = steps_by_key[step_definition.id]
        if step.status not in {
            PlaybookStepStatus.PENDING.value,
            PlaybookStepStatus.WAITING_APPROVAL.value,
        }:
            continue
        if any(
            status_by_key[dependency] != PlaybookStepStatus.SUCCEEDED.value
            for dependency in step_definition.depends_on
        ):
            step.status = PlaybookStepStatus.SKIPPED.value
            step.updated_at = datetime.now(UTC)
            await publish_step_updated(db, run, step)
            status_by_key[step_definition.id] = step.status
            continue
        context["steps"] = {
            key: {"output": value.output, "status": value.status}
            for key, value in steps_by_key.items()
        }
        paused = await _execute_step(
            db,
            run=run,
            step=step,
            step_definition=step_definition,
            context=context,
            skip_approval_gate=step_definition.id == resume_step_key,
        )
        status_by_key[step_definition.id] = step.status
        if paused:
            return run
        if step.status == PlaybookStepStatus.FAILED.value:
            # Failure halts the DAG; remaining steps are marked skipped.
            await _fail_run_for_step(
                db,
                run=run,
                steps_by_key=steps_by_key,
                step=step,
                reason=step.error or "step failed",
            )
            return run

    run.status = PlaybookRunStatus.SUCCEEDED.value
    run.ended_at = datetime.now(UTC)
    run.updated_at = run.ended_at
    run.error = None
    raw_outputs = {
        key: {"output": step.output, "status": step.status}
        for key, step in steps_by_key.items()
        if step.output
    }
    redacted_outputs = redact_data(raw_outputs)
    run.outputs = redacted_outputs if isinstance(redacted_outputs, dict) else {}
    await publish_run_updated(db, run)
    return run


async def start_playbook_run(
    db: AsyncSession,
    *,
    playbook: Playbook,
    engagement_id: uuid.UUID,
    inputs: dict[str, Any] | None = None,
    objective_id: uuid.UUID | None = None,
    created_by: uuid.UUID | None = None,
    settings: Settings,
) -> PlaybookRun:
    """Create and execute one playbook run."""

    definition = PlaybookDefinition.model_validate(playbook.definition)
    safe_inputs = ensure_json_safe(inputs or {}, "inputs")
    if not isinstance(safe_inputs, dict):
        raise AppError("validation_error", "inputs must be an object", status_code=422)
    redacted_inputs = redact_data(safe_inputs)
    normalized_inputs = redacted_inputs if isinstance(redacted_inputs, dict) else {}
    missing = [name for name in definition.inputs if name not in normalized_inputs]
    if missing:
        raise AppError(
            "validation_error",
            "playbook run is missing required inputs",
            status_code=422,
            details={"missing": missing},
        )
    now = datetime.now(UTC)
    run = PlaybookRun(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        playbook_id=playbook.id,
        objective_id=objective_id,
        status=PlaybookRunStatus.PENDING.value,
        inputs=normalized_inputs,
        outputs={},
        definition=definition.model_dump(by_alias=True, mode="json"),
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(run)
    await db.flush()
    await publish_run_updated(db, run)
    steps = await _create_step_rows(db, run=run, definition=definition)
    steps_by_key = {step.step_key: step for step in steps}
    context: dict[str, Any] = {"inputs": normalized_inputs, "run": {"id": str(run.id)}}
    return await _advance(
        db, run=run, steps_by_key=steps_by_key, definition=definition, context=context
    )


async def resume_playbook_run(
    db: AsyncSession,
    *,
    run: PlaybookRun,
    step_key: str,
    settings: Settings,
    approval: Approval | None = None,
) -> PlaybookRun:
    """Resume a paused run after its step approval was decided.

    A denied/expired approval fails the run; an approved approval continues from
    the gated step. When ``approval`` is supplied it must be the exact approval
    linked to the gated step, so a caller cannot resume a run with an unrelated
    decision.
    """

    playbook = await load_playbook(db, run.playbook_id)
    raw_definition = run.definition if run.definition else playbook.definition
    definition = PlaybookDefinition.model_validate(raw_definition)
    steps = await list_playbook_steps(db, run.id)
    steps_by_key = {step.step_key: step for step in steps}
    step = steps_by_key.get(step_key)
    if step is None:
        raise AppError("not_found", "playbook step not found", status_code=404)
    if step.status != PlaybookStepStatus.WAITING_APPROVAL.value:
        raise AppError("conflict", "playbook step is not waiting for approval", status_code=409)
    approval_row = approval
    if approval_row is None and step.approval_id is not None:
        approval_row = (
            await db.execute(select(Approval).where(Approval.id == step.approval_id))
        ).scalar_one_or_none()
    if approval_row is not None and approval_row.id != step.approval_id:
        raise AppError(
            "conflict",
            "approval does not belong to this playbook step",
            status_code=409,
        )
    if approval_row is None or approval_row.status != ApprovalStatus.APPROVED.value:
        return await _fail_run_for_step(
            db,
            run=run,
            steps_by_key=steps_by_key,
            step=step,
            reason="approval was not granted",
        )
    step.status = PlaybookStepStatus.PENDING.value
    step.updated_at = datetime.now(UTC)
    await publish_step_updated(db, run, step)
    context: dict[str, Any] = {
        "inputs": run.inputs or {},
        "run": {"id": str(run.id)},
        "steps": {
            key: {"output": value.output, "status": value.status}
            for key, value in steps_by_key.items()
        },
    }
    return await _advance(
        db,
        run=run,
        steps_by_key=steps_by_key,
        definition=definition,
        context=context,
        resume_step_key=step_key,
    )


async def cancel_playbook_run(db: AsyncSession, *, run: PlaybookRun) -> PlaybookRun:
    if run.status not in {
        PlaybookRunStatus.PENDING.value,
        PlaybookRunStatus.RUNNING.value,
        PlaybookRunStatus.WAITING_APPROVAL.value,
    }:
        raise AppError(
            "conflict",
            f"playbook run is already {run.status}",
            status_code=409,
            details={"status": run.status},
        )
    now = datetime.now(UTC)
    run.status = PlaybookRunStatus.CANCELLED.value
    run.ended_at = now
    run.updated_at = now
    steps = await list_playbook_steps(db, run.id)
    for step in steps:
        if step.status in {
            PlaybookStepStatus.PENDING.value,
            PlaybookStepStatus.RUNNING.value,
            PlaybookStepStatus.WAITING_APPROVAL.value,
        }:
            if step.approval_id is not None:
                approval = await db.get(Approval, step.approval_id)
                if approval is not None and approval.status == ApprovalStatus.PENDING.value:
                    approval.status = ApprovalStatus.CANCELLED.value
                    approval.updated_at = now
                    await publish_event(
                        db,
                        EventType.APPROVAL_DECIDED,
                        {"approval_id": str(approval.id), "status": approval.status},
                        engagement_id=run.engagement_id,
                    )
            step.status = PlaybookStepStatus.CANCELLED.value
            step.ended_at = now
            step.updated_at = now
            await publish_step_updated(db, run, step)
    await publish_run_updated(db, run)
    return run


async def _on_approval_decided(db: AsyncSession, record: EventRecord) -> None:
    """Fail a gated playbook step when its approval expires.

    Approval approval/denial decisions themselves are applied by the decision
    route (which resumes or fails the run with the operator's settings); expiry
    can happen lazily on any read, so the playbook engine reacts here to keep
    run status consistent in the same transaction.
    """

    if record.data.get("status") != ApprovalStatus.EXPIRED.value:
        return
    raw_approval_id = record.data.get("approval_id")
    if not isinstance(raw_approval_id, str):
        return
    try:
        approval_id = uuid.UUID(raw_approval_id)
    except ValueError:
        return
    await fail_playbook_run_for_approval(db, approval_id=approval_id, reason="approval expired")


# Event-driven link from the approvals module: expires fail waiting steps
# without importing playbooks from approvals (keeps module dependencies acyclic).
register_event_handler(EventType.APPROVAL_DECIDED, _on_approval_decided)


__all__ = [
    "MAX_PLAYBOOK_STEPS",
    "PlaybookDefinition",
    "PlaybookStepDefinition",
    "cancel_playbook_run",
    "create_playbook",
    "fail_playbook_run_for_approval",
    "list_playbook_runs",
    "list_playbook_steps",
    "list_playbooks",
    "load_playbook",
    "load_playbook_by_slug",
    "load_playbook_run",
    "parse_playbook_yaml",
    "publish_run_updated",
    "publish_step_updated",
    "resume_playbook_run",
    "start_playbook_run",
    "validate_playbook_definition",
]
