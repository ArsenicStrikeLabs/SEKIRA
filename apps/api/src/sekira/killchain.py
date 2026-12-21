"""Adaptive kill-chain transitions and persisted kill-chain events.

Phase 4 records every objective stage transition in ``killchain_events`` so the
operator board, ATT&CK coverage matrix, and future reports share one history.
Critical stages (persistence, exfiltration, impact) require a matching
single-use approval bound to the exact transition scope.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.domain import (
    KILLCHAIN_EVENT_STATUS_VALUES,
    KillchainEventStatus,
    ObjectiveStatus,
    RiskLevel,
)
from sekira_core.events import EventType
from sekira_core.killchain import CRITICAL_APPROVAL_STAGES, KillChainStage
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.approvals import consume_approval, create_approval, load_approval
from sekira.audit import write_audit_log
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.graph import sync_objective_node
from sekira.models import KillchainEvent, Objective
from sekira.redaction import redact_data
from sekira.taxonomy import validate_stage_and_tactic
from sekira.validation import ensure_json_safe

TERMINAL_OBJECTIVE_STATUSES = frozenset(
    {
        ObjectiveStatus.ACHIEVED.value,
        ObjectiveStatus.PARTIALLY_ACHIEVED.value,
        ObjectiveStatus.NOT_ACHIEVED.value,
        ObjectiveStatus.CANCELLED.value,
    }
)
MAX_EVIDENCE_BYTES = 16_000


def validate_event_status(value: str) -> str:
    try:
        return KillchainEventStatus(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid killchain event status: {value!r}",
            status_code=422,
            details={"allowed": list(KILLCHAIN_EVENT_STATUS_VALUES)},
        ) from exc


def _clean_evidence(evidence: dict[str, Any] | None) -> dict[str, Any]:
    if evidence is None:
        return {}
    if not isinstance(evidence, dict):
        raise AppError("validation_error", "evidence must be an object", status_code=422)
    safe = ensure_json_safe(evidence, "evidence")
    redacted = redact_data(safe)
    if not isinstance(redacted, dict):
        raise AppError("validation_error", "evidence must be an object", status_code=422)
    encoded = json.dumps(redacted, sort_keys=True, allow_nan=False)
    if len(encoded.encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise AppError(
            "validation_error",
            f"evidence must be at most {MAX_EVIDENCE_BYTES} bytes",
            status_code=422,
        )
    return redacted


def _transition_scope(
    objective: Objective,
    *,
    to_stage: KillChainStage,
    technique: str | None,
) -> dict[str, Any]:
    return {
        "subject_type": "objective",
        "subject_id": str(objective.id),
        "action": "killchain.transition",
        "target": to_stage.value,
        "arguments": {
            "from_stage": objective.target_stage.value,
            "to_stage": to_stage.value,
            "attack_technique": technique or "",
        },
    }


async def record_killchain_event(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    objective: Objective | None,
    run_id: uuid.UUID | None,
    from_stage: KillChainStage,
    to_stage: KillChainStage,
    tactic: str,
    technique: str | None,
    status: str = "succeeded",
    evidence: dict[str, Any] | None = None,
) -> KillchainEvent:
    """Append one validated kill-chain event row."""

    normalized_status = validate_event_status(status)
    normalized_evidence = _clean_evidence(evidence)
    stage, normalized_tactic, normalized_technique = validate_stage_and_tactic(
        to_stage, tactic, technique
    )
    try:
        previous_stage = (
            from_stage if isinstance(from_stage, KillChainStage) else KillChainStage(from_stage)
        )
    except ValueError as exc:
        raise AppError(
            "validation_error", f"unknown from_stage: {from_stage!r}", status_code=422
        ) from exc
    event = KillchainEvent(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        run_id=run_id,
        objective_id=objective.id if objective is not None else None,
        stage=stage,
        from_stage=previous_stage,
        to_stage=stage,
        tactic=normalized_tactic,
        technique=normalized_technique,
        status=normalized_status,
        evidence=normalized_evidence,
        created_at=datetime.now(UTC),
    )
    db.add(event)
    await db.flush()
    return event


async def transition_objective(
    db: AsyncSession,
    *,
    objective: Objective,
    to_stage: str,
    attack_technique: str | None = None,
    run_id: uuid.UUID | None = None,
    reason: str | None = None,
    approval_id: uuid.UUID | None = None,
    settings: Settings | None = None,
    actor_type: str = "agent",
    actor_id: uuid.UUID | str | None = None,
) -> KillchainEvent:
    """Validate and persist one objective stage transition.

    Critical target stages require an approved, unexpired, single-use approval
    that matches the exact objective/from/to/technique scope. When no approval
    is supplied the pending request is created and ``approval_required`` is
    raised with ``details.approval_id`` so the operator can decide it.
    """

    if objective.status in TERMINAL_OBJECTIVE_STATUSES:
        raise AppError("conflict", "terminal objectives cannot transition", status_code=409)
    stage, tactic, technique = validate_stage_and_tactic(to_stage, None, attack_technique)
    previous_stage = objective.target_stage
    previous_tactic = objective.attack_tactic
    previous_technique = objective.attack_technique
    scope = _transition_scope(objective, to_stage=stage, technique=technique)
    if stage in CRITICAL_APPROVAL_STAGES:
        if approval_id is None:
            approval = await create_approval(
                db,
                engagement_id=objective.engagement_id,
                subject_type=scope["subject_type"],
                subject_id=scope["subject_id"],
                action=scope["action"],
                target=scope["target"],
                arguments=scope["arguments"],
                rationale=f"kill-chain transition to {stage.value} requires critical approval",
                impact="high-impact kill-chain stage",
                risk_level=RiskLevel.CRITICAL.value,
                ttl_seconds=settings.approval_ttl_seconds if settings is not None else 3600,
                requested_by_actor=(
                    f"run:{run_id}" if run_id is not None else f"actor:{actor_id or 'system'}"
                ),
            )
            # The pending approval/event must survive the raised 403 even when
            # the caller closes an uncommitted request session.
            await db.commit()
            raise AppError(
                "approval_required",
                f"stage {stage.value} requires critical approval",
                status_code=403,
                details={
                    "approval_id": str(approval.id),
                    "approval_status": approval.status,
                    "expires_at": approval.expires_at.astimezone(UTC).isoformat(),
                },
            )
        approval = await load_approval(db, approval_id, engagement_id=objective.engagement_id)
        try:
            await consume_approval(
                db,
                approval=approval,
                subject_type=scope["subject_type"],
                subject_id=scope["subject_id"],
                action=scope["action"],
                target=scope["target"],
                arguments=scope["arguments"],
            )
        except AppError:
            # Preserve expiry/consumed status updates made before rejection.
            await db.commit()
            raise

    objective.target_stage = stage
    objective.attack_tactic = tactic
    objective.attack_technique = technique
    objective.updated_at = datetime.now(UTC)
    await db.flush()
    event = await record_killchain_event(
        db,
        engagement_id=objective.engagement_id,
        objective=objective,
        run_id=run_id,
        from_stage=previous_stage,
        to_stage=stage,
        tactic=tactic,
        technique=technique,
        status="succeeded",
        evidence={"reason": reason} if reason else {},
    )
    await publish_event(
        db,
        EventType.KILLCHAIN_UPDATED,
        {
            "objective_id": str(objective.id),
            "from_stage": previous_stage.value,
            "to_stage": stage.value,
            "tactic": tactic,
            "technique": technique or "",
        },
        engagement_id=objective.engagement_id,
        run_id=run_id,
    )
    await sync_objective_node(
        db,
        objective,
        source="agent" if actor_type == "agent" else "manual",
    )
    await write_audit_log(
        db,
        action="killchain.transition",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=objective.engagement_id,
        subject_type="objective",
        subject_id=str(objective.id),
        attrs={
            "from_stage": previous_stage.value,
            "to_stage": stage.value,
            "from_tactic": previous_tactic,
            "to_tactic": tactic,
            "from_technique": previous_technique,
            "to_technique": technique,
            "reason": reason,
            "killchain_event_id": str(event.id),
        },
    )
    return event


async def list_killchain_events(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    objective_id: uuid.UUID | None = None,
    status: str | None = None,
    limit: int = 100,
) -> list[KillchainEvent]:
    query = select(KillchainEvent).where(KillchainEvent.engagement_id == engagement_id)
    if objective_id is not None:
        query = query.where(KillchainEvent.objective_id == objective_id)
    if status is not None:
        query = query.where(KillchainEvent.status == validate_event_status(status))
    rows = await db.execute(
        query.order_by(KillchainEvent.created_at.desc(), KillchainEvent.id.desc()).limit(
            max(1, min(limit, 500))
        )
    )
    return list(rows.scalars())


__all__ = [
    "list_killchain_events",
    "record_killchain_event",
    "transition_objective",
    "validate_event_status",
]
