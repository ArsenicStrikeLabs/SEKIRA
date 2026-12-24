"""Human-in-the-loop approval workflow for high/critical actions.

Approval requests are engagement-scoped, fingerprinted, and time-limited. A
decision is recorded with the deciding user and reason, audited, and published
as ``approval.decided``. Approved rows are single-use: consuming an approval
marks it ``consumed`` so one decision cannot authorize two actions.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sekira_core.domain import (
    APPROVAL_OPEN_STATUSES,
    ApprovalStatus,
    RiskLevel,
)
from sekira_core.events import EventType
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.models import Approval
from sekira.redaction import redact_data, redact_text
from sekira.validation import ensure_json_safe, ensure_no_nul


def approval_fingerprint(
    *,
    subject_type: str,
    subject_id: str,
    action: str,
    target: str | None,
    arguments: dict[str, Any],
) -> str:
    """Return a stable SHA-256 fingerprint for an approval request scope."""

    body = json.dumps(
        {
            "subject_type": subject_type,
            "subject_id": subject_id,
            "action": action,
            "target": redact_text(target) if target else "",
            "arguments": redact_data(arguments or {}),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        allow_nan=False,
    )
    return hashlib.sha256(body.encode()).hexdigest()


def _validate_risk_level(value: str) -> str:
    try:
        return RiskLevel(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error", f"invalid risk_level: {value!r}", status_code=422
        ) from exc


def validate_action_text(value: str, field: str, *, limit: int = 128) -> str:
    normalized = ensure_no_nul(value, field).strip()
    if not normalized or len(normalized) > limit:
        raise AppError(
            "validation_error",
            f"{field} must be between 1 and {limit} characters",
            status_code=422,
        )
    return normalized


def _parse_actor_uuid(value: str | None) -> uuid.UUID | None:
    """Extract a user UUID only from explicit ``actor:<uuid>`` markers.

    Bare UUIDs can be non-user identifiers (for example ``run:<run_id>`` was
    previously sent bare from MCP approvals); never interpret those as a
    ``users.id`` foreign key.
    """

    if value is None or not value.startswith("actor:"):
        return None
    candidate = value[len("actor:") :]
    try:
        return uuid.UUID(candidate)
    except ValueError:
        return None


def is_self_decision(approval: Approval, actor_id: uuid.UUID) -> bool:
    """Return True when ``actor_id`` requested (or authorised) this approval."""

    actor_text = str(actor_id)
    return approval.requested_by == actor_id or approval.requested_by_actor in {
        actor_text,
        f"actor:{actor_text}",
    }


def _normalize_arguments(value: dict[str, Any] | None) -> dict[str, Any]:
    arguments = value or {}
    if not isinstance(arguments, dict):
        raise AppError("validation_error", "arguments must be an object", status_code=422)
    redacted = redact_data(ensure_json_safe(arguments, "arguments"))
    return redacted if isinstance(redacted, dict) else {}


def normalize_target(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = redact_text(ensure_no_nul(value, "target")).strip()
    return normalized or None


async def create_approval(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    subject_type: str,
    subject_id: str,
    action: str,
    target: str | None = None,
    arguments: dict[str, Any] | None = None,
    rationale: str | None = None,
    impact: str | None = None,
    risk_level: str = RiskLevel.HIGH.value,
    ttl_seconds: int = 3600,
    requested_by: uuid.UUID | None = None,
    requested_by_actor: str | None = None,
) -> Approval:
    """Create one pending approval request and publish ``approval.requested``."""

    normalized_subject_type = validate_action_text(subject_type, "subject_type", limit=64)
    normalized_subject_id = validate_action_text(subject_id, "subject_id")
    normalized_action = validate_action_text(action, "action")
    normalized_target = normalize_target(target)
    normalized_arguments = _normalize_arguments(arguments)
    normalized_risk = _validate_risk_level(risk_level)
    if ttl_seconds < 1 or ttl_seconds > 86_400:
        raise AppError(
            "validation_error", "ttl_seconds must be between 1 and 86400", status_code=422
        )
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ttl_seconds)
    fingerprint = approval_fingerprint(
        subject_type=normalized_subject_type,
        subject_id=normalized_subject_id,
        action=normalized_action,
        target=normalized_target,
        arguments=normalized_arguments,
    )
    # Reuse an open, unexpired pending approval for the same action so repeated
    # requests do not flood the operator queue.
    existing = (
        await db.execute(
            select(Approval).where(
                Approval.engagement_id == engagement_id,
                Approval.fingerprint == fingerprint,
                Approval.status.in_(list(APPROVAL_OPEN_STATUSES)),
                Approval.expires_at > now,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    approval = Approval(
        engagement_id=engagement_id,
        subject_type=normalized_subject_type,
        subject_id=normalized_subject_id,
        action=normalized_action,
        target=normalized_target,
        arguments=normalized_arguments,
        rationale=ensure_no_nul(rationale, "rationale")[:4_000] if rationale else None,
        impact=ensure_no_nul(impact, "impact")[:4_000] if impact else None,
        risk_level=normalized_risk,
        status=ApprovalStatus.PENDING.value,
        fingerprint=fingerprint,
        requested_by=requested_by or _parse_actor_uuid(requested_by_actor),
        requested_by_actor=requested_by_actor,
        expires_at=expires_at,
        created_at=now,
        updated_at=now,
    )
    try:
        async with db.begin_nested():
            db.add(approval)
            await db.flush()
    except IntegrityError:
        # A concurrent request won the unique partial index race; return the
        # existing pending approval instead of failing or creating a duplicate.
        existing = (
            await db.execute(
                select(Approval).where(
                    Approval.engagement_id == engagement_id,
                    Approval.fingerprint == fingerprint,
                    Approval.status == ApprovalStatus.PENDING.value,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing
        raise
    await publish_event(
        db,
        EventType.APPROVAL_REQUESTED,
        {"approval_id": str(approval.id), "risk_level": approval.risk_level},
        engagement_id=engagement_id,
    )
    return approval


async def load_approval(
    db: AsyncSession,
    approval_id: uuid.UUID,
    *,
    engagement_id: uuid.UUID | None = None,
) -> Approval:
    query = select(Approval).where(Approval.id == approval_id)
    if engagement_id is not None:
        query = query.where(Approval.engagement_id == engagement_id)
    approval = (await db.execute(query)).scalar_one_or_none()
    if approval is None:
        raise AppError("not_found", "approval not found", status_code=404)
    return approval


async def list_approvals(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    status: str | None = None,
    subject_type: str | None = None,
    subject_id: str | None = None,
) -> list[Approval]:
    query = select(Approval).where(Approval.engagement_id == engagement_id)
    if status is not None:
        try:
            query = query.where(Approval.status == ApprovalStatus(status).value)
        except ValueError as exc:
            raise AppError(
                "validation_error", f"invalid approval status: {status!r}", status_code=422
            ) from exc
    if subject_type is not None:
        query = query.where(Approval.subject_type == subject_type)
    if subject_id is not None:
        query = query.where(Approval.subject_id == subject_id)
    rows = await db.execute(query.order_by(Approval.created_at.desc(), Approval.id.desc()))
    return list(rows.scalars())


def approval_is_expired(approval: Approval, *, now: datetime | None = None) -> bool:
    moment = now or datetime.now(UTC)
    expires_at = approval.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return approval.status == ApprovalStatus.PENDING.value and expires_at <= moment


async def expire_stale_approvals(
    db: AsyncSession, *, engagement_id: uuid.UUID, now: datetime | None = None
) -> int:
    """Mark overdue pending approvals as expired before listing/deciding."""

    moment = now or datetime.now(UTC)
    rows = list(
        (
            await db.execute(
                select(Approval).where(
                    Approval.engagement_id == engagement_id,
                    Approval.status == ApprovalStatus.PENDING.value,
                    Approval.expires_at <= moment,
                )
            )
        ).scalars()
    )
    if rows:
        expired_count = 0
        for approval in rows:
            if approval.status != ApprovalStatus.PENDING.value:
                continue
            approval.status = ApprovalStatus.EXPIRED.value
            approval.updated_at = moment
            expired_count += 1
            # Subscribers (e.g. the playbook engine) react in-transaction to
            # the persisted ``approval.decided`` event instead of keeping a
            # direct dependency from approvals to playbooks.
            await publish_event(
                db,
                EventType.APPROVAL_DECIDED,
                {"approval_id": str(approval.id), "status": approval.status},
                engagement_id=engagement_id,
            )
        await db.flush()
        return expired_count
    return 0


def validate_decision_status(status: str) -> str:
    try:
        decision = ApprovalStatus(status)
    except ValueError as exc:
        raise AppError(
            "validation_error", f"invalid approval decision: {status!r}", status_code=422
        ) from exc
    if decision not in {ApprovalStatus.APPROVED, ApprovalStatus.DENIED}:
        raise AppError(
            "validation_error",
            "decision must be approved or denied",
            status_code=422,
        )
    return decision.value


async def decide_approval(
    db: AsyncSession,
    *,
    approval: Approval,
    decision: str,
    reason: str | None,
    actor_id: uuid.UUID,
) -> Approval:
    """Record one approve/deny decision; status changes are single-shot."""

    normalized_decision = validate_decision_status(decision)
    now = datetime.now(UTC)
    # Serialize concurrent decisions/consumption on the same approval row.
    await db.refresh(approval, with_for_update=True)
    if approval.status == ApprovalStatus.PENDING.value and approval_is_expired(approval, now=now):
        approval.status = ApprovalStatus.EXPIRED.value
        approval.updated_at = now
        # The playbook handler subscribed to ``approval.decided`` fails any
        # waiting step atomically in this same transaction.
        await publish_event(
            db,
            EventType.APPROVAL_DECIDED,
            {"approval_id": str(approval.id), "status": approval.status},
            engagement_id=approval.engagement_id,
        )
        await db.flush()
    if approval.status != ApprovalStatus.PENDING.value:
        raise AppError(
            "conflict",
            f"approval is already {approval.status}",
            status_code=409,
            details={"status": approval.status},
        )
    if is_self_decision(approval, actor_id):
        raise AppError(
            "self_approval_forbidden",
            "the requester cannot decide their own approval",
            status_code=403,
        )
    normalized_reason = (
        ensure_no_nul(reason, "reason").strip()[:4_000] if reason is not None else None
    )
    if normalized_decision == ApprovalStatus.DENIED.value and not normalized_reason:
        raise AppError(
            "validation_error", "a reason is required when denying an approval", status_code=422
        )
    approval.status = normalized_decision
    approval.decided_by = actor_id
    approval.decided_at = now
    approval.reason = normalized_reason or None
    approval.updated_at = now
    await db.flush()
    await publish_event(
        db,
        EventType.APPROVAL_DECIDED,
        {"approval_id": str(approval.id), "status": approval.status},
        engagement_id=approval.engagement_id,
    )
    return approval


async def consume_approval(
    db: AsyncSession,
    *,
    approval: Approval,
    subject_type: str,
    subject_id: str,
    action: str,
    target: str | None = None,
    arguments: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> None:
    """Validate an approved, unexpired, single-use approval and consume it."""

    moment = now or datetime.now(UTC)
    # Lock and refresh the row so two sessions cannot consume the same
    # approval from stale in-memory state.
    await db.refresh(approval, with_for_update=True)
    if approval.status != ApprovalStatus.APPROVED.value:
        raise AppError(
            "approval_required",
            f"approval is {approval.status}, not approved",
            status_code=403,
        )
    if approval.consumed_at is not None:
        raise AppError(
            "approval_required",
            "approval was already consumed",
            status_code=403,
        )
    if approval.expires_at <= moment:
        approval.status = ApprovalStatus.EXPIRED.value
        approval.updated_at = moment
        await publish_event(
            db,
            EventType.APPROVAL_DECIDED,
            {"approval_id": str(approval.id), "status": approval.status},
            engagement_id=approval.engagement_id,
        )
        await db.flush()
        raise AppError(
            "approval_required",
            "approval has expired",
            status_code=403,
        )
    expected = approval_fingerprint(
        subject_type=subject_type,
        subject_id=subject_id,
        action=action,
        target=target,
        arguments=arguments or {},
    )
    if approval.fingerprint != expected:
        raise AppError(
            "approval_required",
            "approval does not match this action",
            status_code=403,
        )
    approval.status = ApprovalStatus.CONSUMED.value
    approval.consumed_at = moment
    approval.updated_at = moment
    await db.flush()


__all__ = [
    "approval_fingerprint",
    "approval_is_expired",
    "consume_approval",
    "create_approval",
    "decide_approval",
    "expire_stale_approvals",
    "is_self_decision",
    "list_approvals",
    "load_approval",
    "normalize_target",
    "validate_decision_status",
]
