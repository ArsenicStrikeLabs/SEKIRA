"""Engagement approval queue and human-in-the-loop decisions."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.approvals import (
    decide_approval,
    expire_stale_approvals,
    list_approvals,
    load_approval,
)
from sekira.approvals.schemas import (
    ApprovalDecisionRequest,
    ApprovalOut,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import PlaybookRun, PlaybookStep
from sekira.playbooks import resume_playbook_run

router = APIRouter(tags=["approvals"])


@router.get("/engagements/{engagement_id}/approvals", response_model=list[ApprovalOut])
async def get_approvals(
    engagement_id: uuid.UUID,
    status: str | None = Query(default=None, max_length=16),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ApprovalOut]:
    await require_engagement_read(db, engagement_id, context)
    expired = await expire_stale_approvals(db, engagement_id=engagement_id)
    if expired:
        await db.commit()
    approvals = await list_approvals(db, engagement_id=engagement_id, status=status)
    return [ApprovalOut.from_approval(approval) for approval in approvals]


@router.get("/approvals/{approval_id}", response_model=ApprovalOut)
async def get_approval(
    approval_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ApprovalOut:
    approval = await load_approval(db, approval_id)
    await require_engagement_read(db, approval.engagement_id, context)
    expired = await expire_stale_approvals(db, engagement_id=approval.engagement_id)
    if expired:
        await db.commit()
        approval = await load_approval(db, approval_id)
    return ApprovalOut.from_approval(approval)


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalOut)
async def post_approval_decision(
    approval_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApprovalOut:
    approval = await load_approval(db, approval_id)
    access = await require_engagement_write(db, approval.engagement_id, context)
    if not access.can_decide_approval:
        raise AppError(
            "forbidden",
            "only an engagement owner or global admin can decide approvals",
            status_code=403,
            details={"required": "engagement owner or admin"},
        )
    decided = await decide_approval(
        db,
        approval=approval,
        decision=payload.decision,
        reason=payload.reason,
        actor_id=context.user.id,
    )
    await write_audit_log(
        db,
        action="approval.decide",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=approval.engagement_id,
        subject_type="approval",
        subject_id=str(approval.id),
        attrs={
            "decision": decided.status,
            "reason": decided.reason,
            "subject_type": decided.subject_type,
            "subject_id": decided.subject_id,
        },
        ip=client_ip(request),
    )
    # Deciding a gated playbook step resumes (or fails) the run in the same
    # transaction: approval continues, denial marks the step/run failed.
    if decided.subject_type == "playbook_step" and ":" in decided.subject_id:
        raw_run_id, _, step_key = decided.subject_id.partition(":")
        try:
            run_id = uuid.UUID(raw_run_id)
        except ValueError as exc:
            raise AppError(
                "validation_error", "approval subject is not a playbook run", status_code=422
            ) from exc
        resumed_run = (
            await db.execute(
                select(PlaybookRun).where(
                    PlaybookRun.id == run_id,
                    PlaybookRun.engagement_id == decided.engagement_id,
                )
            )
        ).scalar_one_or_none()
        if resumed_run is not None:
            # Only a step actually paused at an approval gate resumes the run;
            # approvals opened by an `internal:request_approval` step are
            # standalone decisions and must not fail the already-advanced run.
            waiting_step = (
                await db.execute(
                    select(PlaybookStep).where(
                        PlaybookStep.playbook_run_id == resumed_run.id,
                        PlaybookStep.step_key == step_key,
                        PlaybookStep.status == "waiting_approval",
                        PlaybookStep.approval_id == decided.id,
                    )
                )
            ).scalar_one_or_none()
            if waiting_step is not None:
                await resume_playbook_run(db, run=resumed_run, step_key=step_key, settings=settings)
    await db.commit()
    return ApprovalOut.from_approval(decided)
