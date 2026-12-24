"""Kill switch for shell sessions, C2 sessions, runs, and engagements."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sekira_core.domain import ACTIVE_RUN_STATUSES, ObjectiveStatus
from sekira_core.events import EventType
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.c2 import list_c2_sessions, terminate_c2_session
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.graph import sync_objective_node
from sekira.logs import write_log
from sekira.models import AgentRun, C2Session, Engagement, Objective, ShellSession
from sekira.objectives import cancel_run_record, publish_objective_updated
from sekira.sandbox import SandboxRuntime
from sekira.shell import close_shell_session, list_shell_sessions

TERMINAL_OBJECTIVE_STATUSES = frozenset(
    {
        ObjectiveStatus.ACHIEVED.value,
        ObjectiveStatus.PARTIALLY_ACHIEVED.value,
        ObjectiveStatus.NOT_ACHIEVED.value,
        ObjectiveStatus.CANCELLED.value,
    }
)


async def kill_engagement(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    context: AuthContext,
    runtime: SandboxRuntime,
    settings: Settings,
    registry: object | None = None,
) -> dict[str, int]:
    """Stop all active work in an engagement and latch the kill switch."""

    del settings  # Reserved for future notification sinks.
    engagement = await db.get(Engagement, engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    now = datetime.now(UTC)
    engagement.kill_switched_at = now
    engagement.kill_switched_by = context.user.id
    engagement.updated_at = now

    cancelled_runs = 0
    active_runs = list(
        (
            await db.execute(
                select(AgentRun).where(
                    AgentRun.engagement_id == engagement_id,
                    AgentRun.status.in_([status.value for status in ACTIVE_RUN_STATUSES]),
                )
            )
        ).scalars()
    )
    active_objective_ids = {run.objective_id for run in active_runs if run.objective_id}
    for run in active_runs:
        await cancel_run_record(
            db,
            run,
            actor_id=context.user.id,
            reason="engagement kill switch",
        )
        cancelled_runs += 1
    objectives = list(
        (
            await db.execute(
                select(Objective).where(
                    Objective.engagement_id == engagement_id,
                    Objective.status.in_(
                        [ObjectiveStatus.ACTIVE.value, ObjectiveStatus.DRAFT.value]
                    ),
                )
            )
        ).scalars()
    )
    cancelled_objectives = 0
    for objective in objectives:
        if (
            objective.id not in active_objective_ids
            and objective.status != ObjectiveStatus.ACTIVE.value
        ):
            continue
        objective.status = ObjectiveStatus.CANCELLED.value
        objective.updated_at = now
        await sync_objective_node(db, objective)
        await publish_objective_updated(db, objective, progress=0.0)
        cancelled_objectives += 1

    killed_shells = 0
    for shell in await list_shell_sessions(db, engagement_id):
        if shell.status in {"starting", "active"}:
            await close_shell_session(
                db,
                session=shell,
                runtime=runtime,
                actor_type="user",
                actor_id=context.user.id,
                kill=True,
                reason="engagement kill switch",
            )
            if registry is not None and hasattr(registry, "close_session"):
                registry.close_session(shell.id, reason="engagement_killswitch")
            killed_shells += 1
    killed_c2 = 0
    for c2_session in await list_c2_sessions(db, engagement_id):
        if c2_session.status in {"listening", "checked_in", "shell_open"}:
            await terminate_c2_session(
                db,
                session=c2_session,
                runtime=runtime,
                actor_type="user",
                actor_id=context.user.id,
                kill=True,
                reason="engagement kill switch",
            )
            killed_c2 += 1
    await publish_event(
        db,
        EventType.SYSTEM_KILLSWITCH,
        {"scope": "engagement", "target_id": str(engagement_id)},
        engagement_id=engagement_id,
    )
    await write_log(
        db,
        engagement_id=engagement_id,
        source="killswitch",
        level="warning",
        message="engagement kill switch engaged",
        attrs={
            "cancelled_runs": cancelled_runs,
            "cancelled_objectives": cancelled_objectives,
            "killed_shells": killed_shells,
            "killed_c2_sessions": killed_c2,
        },
    )
    await write_audit_log(
        db,
        action="killswitch.engagement",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement",
        subject_id=str(engagement_id),
        attrs={
            "cancelled_runs": cancelled_runs,
            "cancelled_objectives": cancelled_objectives,
            "killed_shells": killed_shells,
            "killed_c2_sessions": killed_c2,
        },
    )
    await db.flush()
    return {
        "cancelled_runs": cancelled_runs,
        "cancelled_objectives": cancelled_objectives,
        "killed_shell_sessions": killed_shells,
        "killed_c2_sessions": killed_c2,
    }


async def reset_engagement_killswitch(
    db: AsyncSession, *, engagement_id: uuid.UUID, context: AuthContext
) -> Engagement:
    """Clear the latched engagement kill switch for a new authorized window."""

    engagement = await db.get(Engagement, engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    if engagement.kill_switched_at is None:
        return engagement
    engagement.kill_switched_at = None
    engagement.kill_switched_by = None
    engagement.updated_at = datetime.now(UTC)
    await write_log(
        db,
        engagement_id=engagement_id,
        source="killswitch",
        level="info",
        message="engagement kill switch reset",
        attrs={},
    )
    await write_audit_log(
        db,
        action="killswitch.reset",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement",
        subject_id=str(engagement_id),
        attrs={},
    )
    await db.flush()
    return engagement


async def kill_shell_session(
    db: AsyncSession,
    *,
    session: ShellSession,
    context: AuthContext,
    runtime: SandboxRuntime,
    registry: object | None = None,
) -> ShellSession:
    """Kill one shell session and close attached PTY connections."""

    closed = await close_shell_session(
        db,
        session=session,
        runtime=runtime,
        actor_type="user",
        actor_id=context.user.id,
        kill=True,
        reason="session kill switch",
    )
    if registry is not None and hasattr(registry, "close_session"):
        registry.close_session(session.id, reason="session_killswitch")
    await publish_event(
        db,
        EventType.SYSTEM_KILLSWITCH,
        {"scope": "shell_session", "target_id": str(session.id)},
        engagement_id=session.engagement_id,
        run_id=session.run_id,
    )
    await write_audit_log(
        db,
        action="killswitch.shell_session",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=session.engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={"killswitch": True},
    )
    return closed


async def kill_c2_session(
    db: AsyncSession,
    *,
    session: C2Session,
    context: AuthContext,
    runtime: SandboxRuntime,
) -> C2Session:
    """Kill one real C2 container/session and its related shells."""

    killed = await terminate_c2_session(
        db,
        session=session,
        runtime=runtime,
        actor_type="user",
        actor_id=context.user.id,
        kill=True,
        reason="C2 session kill switch",
    )
    await publish_event(
        db,
        EventType.SYSTEM_KILLSWITCH,
        {"scope": "c2_session", "target_id": str(session.id)},
        engagement_id=session.engagement_id,
    )
    await write_audit_log(
        db,
        action="killswitch.c2_session",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={"killswitch": True},
    )
    return killed


__all__ = [
    "kill_c2_session",
    "kill_engagement",
    "kill_shell_session",
    "reset_engagement_killswitch",
]
