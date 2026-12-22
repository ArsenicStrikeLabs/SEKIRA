"""Playbook library, run creation, run inspection, resume, and cancel endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.approvals import load_approval
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.engagement_gates import (
    engagement_for_activity,
    ensure_engagement_ready_for_execution,
)
from sekira.errors import AppError
from sekira.models import Objective, PlaybookRun
from sekira.playbooks import (
    cancel_playbook_run,
    create_playbook,
    list_playbook_runs,
    list_playbook_steps,
    list_playbooks,
    load_playbook,
    load_playbook_by_slug,
    load_playbook_run,
    parse_playbook_yaml,
    resume_playbook_run,
    start_playbook_run,
)
from sekira.playbooks.schemas import (
    PlaybookCreateRequest,
    PlaybookOut,
    PlaybookRunOut,
    PlaybookRunRequest,
)

router = APIRouter(tags=["playbooks"])


async def _run_out(
    db: AsyncSession, run: PlaybookRun, *, playbook_slug: str | None = None
) -> PlaybookRunOut:
    steps = await list_playbook_steps(db, run.id)
    if playbook_slug is None:
        playbook = await load_playbook(db, run.playbook_id)
        playbook_slug = playbook.slug
    return PlaybookRunOut.from_run(run, steps=steps, playbook_slug=playbook_slug)


@router.get("/playbooks", response_model=list[PlaybookOut])
async def get_playbooks(
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[PlaybookOut]:
    playbooks = await list_playbooks(db)
    return [PlaybookOut.from_playbook(playbook) for playbook in playbooks]


@router.post("/playbooks", response_model=PlaybookOut, status_code=status.HTTP_201_CREATED)
async def post_playbook(
    payload: PlaybookCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PlaybookOut:
    from sekira.access import require_operator

    require_operator(context)
    if payload.yaml is not None:
        definition = parse_playbook_yaml(payload.yaml, max_steps=settings.playbook_max_steps)
        document = definition.model_dump(by_alias=True, mode="json")
    else:
        assert payload.definition is not None
        document = payload.definition
    playbook = await create_playbook(
        db,
        document=document,
        created_by=context.user.id,
        settings=settings,
        replace=payload.replace,
    )
    await write_audit_log(
        db,
        action="playbook.create",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="playbook",
        subject_id=str(playbook.id),
        attrs={"slug": playbook.slug, "version": playbook.version, "replace": payload.replace},
        ip=client_ip(request),
    )
    await db.commit()
    return PlaybookOut.from_playbook(playbook)


@router.post(
    "/engagements/{engagement_id}/playbooks/{slug}/run",
    response_model=PlaybookRunOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_playbook_run(
    engagement_id: uuid.UUID,
    slug: str,
    request: Request,
    payload: PlaybookRunRequest | None = None,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PlaybookRunOut:
    await require_engagement_write(db, engagement_id, context)
    engagement = await engagement_for_activity(db, engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
    playbook = await load_playbook_by_slug(db, slug)
    objective_id = payload.objective_id if payload is not None else None
    if objective_id is not None:
        objective = await db.get(Objective, objective_id)
        if objective is None or objective.engagement_id != engagement.id:
            raise AppError("not_found", "objective not found in this engagement", status_code=404)
    run = await start_playbook_run(
        db,
        playbook=playbook,
        engagement_id=engagement_id,
        inputs=payload.inputs if payload is not None else {},
        objective_id=objective_id,
        created_by=context.user.id,
        settings=settings,
    )
    await write_audit_log(
        db,
        action="playbook.run",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="playbook_run",
        subject_id=str(run.id),
        attrs={"playbook": playbook.slug, "status": run.status},
        ip=client_ip(request),
    )
    await db.commit()
    return await _run_out(db, run, playbook_slug=playbook.slug)


@router.get("/playbook-runs/{run_id}", response_model=PlaybookRunOut)
async def get_playbook_run(
    run_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> PlaybookRunOut:
    run = await load_playbook_run(db, run_id)
    await require_engagement_read(db, run.engagement_id, context)
    return await _run_out(db, run)


@router.get("/engagements/{engagement_id}/playbook-runs", response_model=list[PlaybookRunOut])
async def get_engagement_playbook_runs(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[PlaybookRunOut]:
    await require_engagement_read(db, engagement_id, context)
    runs = await list_playbook_runs(db, engagement_id)
    return [await _run_out(db, run) for run in runs]


@router.post("/playbook-runs/{run_id}/resume", response_model=PlaybookRunOut)
async def post_resume_playbook_run(
    run_id: uuid.UUID,
    request: Request,
    step_key: str | None = None,
    approval_id: uuid.UUID | None = None,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PlaybookRunOut:
    """Resume a paused run using an approved step approval.

    The approval is validated and requires operator membership in the
    engagement; the step key defaults to the first waiting step.
    """

    run = await load_playbook_run(db, run_id)
    await require_engagement_write(db, run.engagement_id, context)
    steps = await list_playbook_steps(db, run.id)
    waiting = [step for step in steps if step.status == "waiting_approval"]
    if step_key is not None:
        waiting = [step for step in waiting if step.step_key == step_key]
    if approval_id is not None:
        waiting = [step for step in waiting if step.approval_id == approval_id]
    if not waiting:
        raise AppError(
            "conflict", "playbook run has no approval-gated step to resume", status_code=409
        )
    resolved_step = waiting[0]
    resolved_approval_id = approval_id or resolved_step.approval_id
    if resolved_approval_id is None:
        raise AppError("conflict", "playbook step has no linked approval record", status_code=409)
    approval = await load_approval(db, resolved_approval_id, engagement_id=run.engagement_id)
    await resume_playbook_run(
        db,
        run=run,
        step_key=resolved_step.step_key,
        settings=settings,
        approval=approval,
    )
    await write_audit_log(
        db,
        action="playbook.resume",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=run.engagement_id,
        subject_type="playbook_run",
        subject_id=str(run.id),
        attrs={"step_key": resolved_step.step_key, "approval_id": str(approval.id)},
        ip=client_ip(request),
    )
    await db.commit()
    return await _run_out(db, run)


@router.post("/playbook-runs/{run_id}/cancel", response_model=PlaybookRunOut)
async def post_cancel_playbook_run(
    run_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> PlaybookRunOut:
    run = await load_playbook_run(db, run_id)
    await require_engagement_write(db, run.engagement_id, context)
    await cancel_playbook_run(db, run=run)
    await write_audit_log(
        db,
        action="playbook.cancel",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=run.engagement_id,
        subject_type="playbook_run",
        subject_id=str(run.id),
        attrs={"status": run.status},
        ip=client_ip(request),
    )
    await db.commit()
    return await _run_out(db, run)
