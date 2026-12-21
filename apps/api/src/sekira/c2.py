"""Lab-only C2 listener/implant simulator and session lifecycle.

The simulator is strictly synthetic: it runs on the engagement sandbox network,
records dummy check-in/event data, never connects to public networks, and can
be stopped or killed at session or engagement scope. Every state change emits
a ``c2.session.updated`` SSE event and an audit row.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.engagement_gates import (
    engagement_for_activity,
    ensure_engagement_ready_for_execution,
)
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.graph import sync_c2_session_node
from sekira.logs import write_log
from sekira.models import C2Event, C2Session, Engagement, ShellSession, TargetAsset
from sekira.redaction import contains_plaintext_secret, is_sensitive_key
from sekira.sandbox import SandboxError, SandboxRuntime
from sekira.scope import enforce_target_scope
from sekira.validation import ensure_json_safe

MAX_METADATA_BYTES = 16_000


def _validate_metadata(value: dict[str, Any] | None) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AppError("validation_error", "metadata must be an object", status_code=422)
    ensure_json_safe(value, "metadata")

    def reject_secrets(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise AppError(
                        "validation_error", "metadata keys must be strings", status_code=422
                    )
                if is_sensitive_key(key):
                    raise AppError(
                        "validation_error",
                        "C2 metadata must not contain plaintext secrets",
                        status_code=422,
                    )
                reject_secrets(child)
        elif isinstance(item, list):
            for child in item:
                reject_secrets(child)
        elif isinstance(item, str) and contains_plaintext_secret(item):
            raise AppError(
                "validation_error",
                "C2 metadata must not contain plaintext secrets",
                status_code=422,
            )

    reject_secrets(value)
    try:
        encoded = json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AppError("validation_error", "metadata must be finite JSON", status_code=422) from exc
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise AppError("validation_error", "metadata is too large", status_code=422)
    return value


async def _emit_session_updated(db: AsyncSession, session: C2Session, *, now: datetime) -> None:
    await publish_event(
        db,
        "c2.session.updated",
        {
            "c2_session_id": str(session.id),
            "status": session.status,
            "last_checkin_at": (session.last_checkin_at or now).isoformat(),
        },
        engagement_id=session.engagement_id,
    )


async def _add_event(
    db: AsyncSession,
    session: C2Session,
    *,
    kind: str,
    payload: dict[str, Any] | None = None,
) -> C2Event:
    event = C2Event(
        c2_session_id=session.id,
        kind=kind,
        payload=payload or {},
        created_at=datetime.now(UTC),
    )
    db.add(event)
    await db.flush()
    return event


async def load_c2_session(
    db: AsyncSession, session_id: uuid.UUID, *, engagement_id: uuid.UUID | None = None
) -> C2Session:
    query = select(C2Session).where(C2Session.id == session_id)
    if engagement_id is not None:
        query = query.where(C2Session.engagement_id == engagement_id)
    session = (await db.execute(query)).scalar_one_or_none()
    if session is None:
        raise AppError("not_found", "C2 session not found", status_code=404)
    return session


async def list_c2_sessions(db: AsyncSession, engagement_id: uuid.UUID) -> list[C2Session]:
    result = await db.execute(
        select(C2Session)
        .where(C2Session.engagement_id == engagement_id)
        .order_by(C2Session.created_at.desc())
    )
    return list(result.scalars())


async def list_c2_events(db: AsyncSession, c2_session_id: uuid.UUID) -> list[C2Event]:
    result = await db.execute(
        select(C2Event).where(C2Event.c2_session_id == c2_session_id).order_by(C2Event.id.asc())
    )
    return list(result.scalars())


async def create_c2_session(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    target_asset_id: uuid.UUID,
    protocol: str,
    metadata: dict[str, Any] | None,
    context: AuthContext,
    settings: Settings,
    runtime: SandboxRuntime,
    auto_checkin: bool = True,
) -> C2Session:
    """Create a simulated listener/implant session on the sandbox network."""

    engagement = await engagement_for_activity(db, engagement_id)
    if engagement.kill_switched_at is not None:
        raise AppError("killswitch_active", "engagement kill switch is active", status_code=409)
    await ensure_engagement_ready_for_execution(db, engagement)
    if protocol not in {"tcp", "http", "https", "dns"}:
        raise AppError("validation_error", f"invalid protocol: {protocol!r}", status_code=422)
    active_count = (
        await db.execute(
            select(func.count(C2Session.id)).where(
                C2Session.engagement_id == engagement_id,
                C2Session.status.in_(["listening", "checked_in", "shell_open"]),
            )
        )
    ).scalar_one()
    if int(active_count) >= settings.c2_max_sessions_per_engagement:
        raise AppError("conflict", "maximum active C2 sessions reached", status_code=409)
    asset = (
        await db.execute(
            select(TargetAsset).where(
                TargetAsset.id == target_asset_id,
                TargetAsset.engagement_id == engagement_id,
            )
        )
    ).scalar_one_or_none()
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    await enforce_target_scope(
        db,
        engagement_id=engagement_id,
        target=asset.value,
        protocol="tcp" if protocol in {"http", "https"} else protocol,
        tool="c2.create_session",
        settings=settings,
        actor_type="user",
        actor_id=context.user.id,
    )
    clean_metadata = _validate_metadata(metadata)
    clean_metadata.setdefault("label", f"lab-{protocol}-{str(target_asset_id)[:8]}")
    clean_metadata["simulated"] = True
    clean_metadata["sandbox_network"] = settings.sandbox_network
    now = datetime.now(UTC)
    session_id = uuid.uuid4()
    # Run the simulated listener placeholder in its own sandbox container.
    try:
        container_id = await runtime.create_session(
            session_id=session_id, engagement_id=engagement_id
        )
    except SandboxError as exc:
        raise AppError(
            "sandbox_unavailable",
            "C2 listener sandbox could not start",
            status_code=503,
            details={"reason": str(exc)[:300]},
        ) from exc
    clean_metadata["listener_container_id"] = container_id
    session = C2Session(
        id=session_id,
        engagement_id=engagement_id,
        target_asset_id=target_asset_id,
        protocol=protocol,
        status="listening",
        last_checkin_at=None,
        session_metadata=clean_metadata,
        created_by=context.user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(session)
    await db.flush()
    await _add_event(
        db,
        session,
        kind="listener_started",
        payload={
            "protocol": protocol,
            "target_asset_id": str(target_asset_id),
            "synthetic": True,
        },
    )
    await write_log(
        db,
        engagement_id=engagement_id,
        source="c2",
        level="info",
        message="C2 simulated listener started",
        attrs={
            "c2_session_id": str(session.id),
            "protocol": protocol,
            "target": asset.value,
            "synthetic": True,
        },
    )
    await write_audit_log(
        db,
        action="c2.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={
            "target_asset_id": str(target_asset_id),
            "target": asset.value,
            "protocol": protocol,
            "synthetic": True,
        },
    )
    if auto_checkin:
        await _record_checkin(db, session, now=now, source="implant_simulator")
        session.status = "checked_in"
    await sync_c2_session_node(db, session)
    await _emit_session_updated(db, session, now=now)
    return session


async def _record_checkin(
    db: AsyncSession,
    session: C2Session,
    *,
    now: datetime,
    source: str = "operator_simulation",
) -> C2Event:
    session.last_checkin_at = now
    session.updated_at = now
    existing = (
        await db.execute(
            select(func.count(C2Event.id)).where(
                C2Event.c2_session_id == session.id, C2Event.kind == "checkin"
            )
        )
    ).scalar_one()
    event = await _add_event(
        db,
        session,
        kind="checkin",
        payload={
            "synthetic": True,
            "source": source,
            "protocol": session.protocol,
            "sequence": int(existing) + 1,
        },
    )
    await write_log(
        db,
        engagement_id=session.engagement_id,
        source="c2",
        level="info",
        message="C2 simulated implant check-in",
        attrs={
            "c2_session_id": str(session.id),
            "sequence": int(existing) + 1,
            "synthetic": True,
        },
    )
    return event


async def record_c2_checkin(
    db: AsyncSession, *, session: C2Session, context: AuthContext
) -> C2Session:
    """Record one simulated beacon check-in for an active C2 session."""

    engagement = await db.get(Engagement, session.engagement_id)
    if engagement is not None and engagement.kill_switched_at is not None:
        raise AppError("killswitch_active", "engagement kill switch is active", status_code=409)
    if session.status in {"stopped", "killed"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    now = datetime.now(UTC)
    await _record_checkin(db, session, now=now)
    if session.status == "listening":
        session.status = "checked_in"
    await sync_c2_session_node(db, session)
    await write_audit_log(
        db,
        action="c2.checkin",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={"synthetic": True},
    )
    await _emit_session_updated(db, session, now=now)
    return session


async def _related_active_shells(db: AsyncSession, c2_session_id: uuid.UUID) -> list[ShellSession]:
    result = await db.execute(
        select(ShellSession).where(
            ShellSession.c2_session_id == c2_session_id,
            ShellSession.status.in_(["starting", "active"]),
        )
    )
    return list(result.scalars())


async def terminate_c2_session(
    db: AsyncSession,
    *,
    session: C2Session,
    runtime: SandboxRuntime,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
    kill: bool = False,
    reason: str = "stopped by operator",
) -> C2Session:
    """Stop or kill a C2 listener, simulator, and all related shells."""

    if session.status in {"stopped", "killed"}:
        return session
    from sekira.shell import close_shell_session  # local import avoids module cycle

    for shell in await _related_active_shells(db, session.id):
        await close_shell_session(
            db,
            session=shell,
            runtime=runtime,
            actor_type=actor_type,
            actor_id=actor_id,
            kill=kill,
            reason=reason,
        )
    container_id = (session.session_metadata or {}).get("listener_container_id")
    if isinstance(container_id, str) and container_id:
        await runtime.close_session(session_id=session.id, container_id=container_id, kill=kill)
    now = datetime.now(UTC)
    previous_status = session.status
    session.status = "killed" if kill else "stopped"
    session.updated_at = now
    await sync_c2_session_node(db, session)
    await _add_event(
        db,
        session,
        kind="killed" if kill else "stopped",
        payload={
            "synthetic": True,
            "reason": reason,
            "previous_status": previous_status,
        },
    )
    await write_log(
        db,
        engagement_id=session.engagement_id,
        source="c2",
        level="warning" if kill else "info",
        message="C2 session killed" if kill else "C2 session stopped",
        attrs={
            "c2_session_id": str(session.id),
            "reason": reason,
            "synthetic": True,
        },
    )
    await write_audit_log(
        db,
        action="c2.kill" if kill else "c2.stop",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={"reason": reason, "previous_status": previous_status},
    )
    await _emit_session_updated(db, session, now=now)
    return session


__all__ = [
    "create_c2_session",
    "list_c2_events",
    "list_c2_sessions",
    "load_c2_session",
    "record_c2_checkin",
    "terminate_c2_session",
]
