"""Real external C2 session lifecycle and operator-approved persistence actions.

A C2 session launches an operator/agent-supplied external tool command (for
example a Sliver server/client, custom implant, or listener) inside an isolated
sandbox container via the configured ``SandboxRuntime``. The runtime starts a
real detached process, records real start/check-in/stop events, and keeps the
container kill-switchable. No fake beacons or synthetic check-ins are emitted.

Agent access is approval-gated: the agent may request planting/connecting a C2
session, planting persistence/backdoor, and running bounded post-exploitation
commands via human-approved tools; interactive C2-linked PTY sessions remain
operator-only.
"""

from __future__ import annotations

import json
import re
import shlex
import uuid
from dataclasses import dataclass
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
from sekira.models import C2Event, C2Session, ShellSession, TargetAsset
from sekira.redaction import contains_plaintext_secret, is_sensitive_key, redact_text
from sekira.sandbox import ExecResult, SandboxError, SandboxRuntime
from sekira.scope import enforce_target_scope
from sekira.validation import ensure_json_safe, ensure_no_nul

MAX_METADATA_BYTES = 16_000
MAX_COMMAND_ARGS = 64
MAX_COMMAND_ARG_LENGTH = 4_096
_PERSISTENCE_METHOD = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


@dataclass(frozen=True, slots=True)
class PersistenceResult:
    """Real result of one persistence deployment action."""

    event: C2Event
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int


@dataclass(frozen=True, slots=True)
class C2ExecutionResult:
    """Real result of one approval-gated command in a C2 container."""

    event: C2Event
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int


def normalize_c2_command(command: str | list[str]) -> tuple[str, ...]:
    """Normalize a real C2/persistence command into a bounded argv tuple."""

    if isinstance(command, str):
        ensure_no_nul(command, "command")
        try:
            tokens = shlex.split(command)
        except ValueError as exc:
            raise AppError(
                "validation_error", "command quoting is invalid", status_code=422
            ) from exc
    elif isinstance(command, list) and all(isinstance(item, str) for item in command):
        tokens = list(command)
    else:
        raise AppError(
            "validation_error", "command must be a string or string argv list", status_code=422
        )
    if not tokens or len(tokens) > MAX_COMMAND_ARGS:
        raise AppError(
            "validation_error",
            f"command must contain between 1 and {MAX_COMMAND_ARGS} arguments",
            status_code=422,
        )
    if any(not token or len(token) > MAX_COMMAND_ARG_LENGTH or "\x00" in token for token in tokens):
        raise AppError("validation_error", "command contains an invalid argument", status_code=422)
    return tuple(tokens)


def normalize_c2_persistence_method(value: str) -> str:
    """Validate a persistence mechanism label (cron, systemd, custom, ...)."""

    normalized = ensure_no_nul(value.strip().lower(), "method")
    if not _PERSISTENCE_METHOD.fullmatch(normalized):
        raise AppError("validation_error", "persistence method is invalid", status_code=422)
    return normalized


def validate_c2_metadata(value: dict[str, Any] | None) -> dict[str, Any]:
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
    provider: str,
    action: str,
    command: str | list[str],
    metadata: dict[str, Any] | None,
    settings: Settings,
    runtime: SandboxRuntime,
    actor_type: str = "user",
    actor_id: uuid.UUID | str | None = None,
    created_by: uuid.UUID | None = None,
    approval_id: uuid.UUID | None = None,
) -> C2Session:
    """Launch a real external C2 action in a sandbox container.

    ``command`` is the concrete external command that plants or connects the
    real C2/backdoor (for example a Sliver server/client invocation or a
    downloaded external tool). It runs detached inside the session container.
    """

    engagement = await engagement_for_activity(db, engagement_id)
    if engagement.kill_switched_at is not None:
        raise AppError("killswitch_active", "engagement kill switch is active", status_code=409)
    await ensure_engagement_ready_for_execution(db, engagement)
    if protocol not in {"tcp", "http", "https", "dns"}:
        raise AppError("validation_error", f"invalid protocol: {protocol!r}", status_code=422)
    normalized_action = action.strip().lower()
    if normalized_action not in {"plant", "connect"}:
        raise AppError(
            "validation_error", "C2 action must be 'plant' or 'connect'", status_code=422
        )
    normalized_provider = ensure_no_nul(provider.strip(), "provider")[:64]
    if not normalized_provider:
        raise AppError("validation_error", "provider must not be empty", status_code=422)
    argv = normalize_c2_command(command)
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
        actor_type=actor_type,
        actor_id=actor_id,
    )
    clean_metadata = validate_c2_metadata(metadata)
    redacted_command = redact_text(shlex.join(argv))
    clean_metadata.setdefault(
        "label",
        f"real-{normalized_provider}-{protocol}-{str(target_asset_id)[:8]}",
    )
    clean_metadata.update(
        {
            "mode": "real",
            "provider": normalized_provider,
            "action": normalized_action,
            "protocol": protocol,
            "command": redacted_command,
            "target_asset_id": str(target_asset_id),
            "sandbox_network": settings.sandbox_network,
        }
    )
    if approval_id is not None:
        clean_metadata["approval_id"] = str(approval_id)
    now = datetime.now(UTC)
    session_id = uuid.uuid4()
    try:
        container_id = await runtime.create_session(
            session_id=session_id, engagement_id=engagement_id
        )
    except SandboxError as exc:
        raise AppError(
            "sandbox_unavailable",
            "C2 action sandbox could not start",
            status_code=503,
            details={"reason": str(exc)[:300]},
        ) from exc
    try:
        spawned = await runtime.spawn(
            session_id=session_id,
            container_id=container_id,
            command=list(argv),
            cwd=settings.sandbox_workspace_root,
        )
        if spawned.exit_code != 0:
            raise SandboxError(spawned.stderr.strip() or "C2 command failed to start")
    except SandboxError as exc:
        await runtime.close_session(session_id=session_id, container_id=container_id, kill=True)
        raise AppError(
            "sandbox_unavailable",
            "C2 action command could not be started",
            status_code=503,
            details={"reason": str(exc)[:300]},
        ) from exc
    clean_metadata["listener_container_id"] = container_id
    session = C2Session(
        id=session_id,
        engagement_id=engagement_id,
        target_asset_id=target_asset_id,
        protocol=protocol,
        status="checked_in" if normalized_action == "connect" else "listening",
        last_checkin_at=now if normalized_action == "connect" else None,
        session_metadata=clean_metadata,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(session)
    await db.flush()
    event_kind = "listener_started" if normalized_action == "plant" else "connection_started"
    await _add_event(
        db,
        session,
        kind=event_kind,
        payload={
            "real": True,
            "action": normalized_action,
            "provider": normalized_provider,
            "protocol": protocol,
            "target_asset_id": str(target_asset_id),
            "command": redacted_command,
            "container_id": container_id,
            "approval_id": str(approval_id) if approval_id is not None else None,
        },
    )
    await write_log(
        db,
        engagement_id=engagement_id,
        source="c2",
        level="info",
        message=f"C2 real {normalized_action} action started",
        attrs={
            "c2_session_id": str(session.id),
            "provider": normalized_provider,
            "protocol": protocol,
            "target": asset.value,
            "container_id": container_id,
            "command": redacted_command,
            "real": True,
        },
    )
    await write_audit_log(
        db,
        action="c2.create",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={
            "target_asset_id": str(target_asset_id),
            "target": asset.value,
            "provider": normalized_provider,
            "action": normalized_action,
            "protocol": protocol,
            "container_id": container_id,
            "command": redacted_command,
            "approval_id": str(approval_id) if approval_id is not None else None,
            "real": True,
        },
    )
    await sync_c2_session_node(
        db,
        session,
        source="agent"
        if actor_type == "agent"
        else "playbook"
        if actor_type == "playbook"
        else "manual",
    )
    await _emit_session_updated(db, session, now=now)
    return session


async def _record_checkin(
    db: AsyncSession,
    session: C2Session,
    *,
    now: datetime,
    source: str = "operator_observed",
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
            "real": True,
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
        message="C2 check-in recorded",
        attrs={
            "c2_session_id": str(session.id),
            "sequence": int(existing) + 1,
            "source": source,
            "real": True,
        },
    )
    return event


async def record_c2_checkin(
    db: AsyncSession, *, session: C2Session, context: AuthContext
) -> C2Session:
    """Record an operator/provider-observed check-in for an active C2 session."""

    engagement = await engagement_for_activity(db, session.engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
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
        attrs={"real": True, "source": "operator_observed"},
    )
    await _emit_session_updated(db, session, now=now)
    return session


async def install_persistence(
    db: AsyncSession,
    *,
    session: C2Session,
    method: str,
    command: str | list[str],
    metadata: dict[str, Any] | None,
    runtime: SandboxRuntime,
    settings: Settings,
    actor_type: str = "user",
    actor_id: uuid.UUID | str | None = None,
    approval_id: uuid.UUID | None = None,
) -> PersistenceResult:
    """Execute a real persistence/backdoor deployment command in the C2 container."""

    engagement = await engagement_for_activity(db, session.engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
    if session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    container_id = (session.session_metadata or {}).get("listener_container_id")
    if not isinstance(container_id, str) or not container_id:
        raise AppError("conflict", "C2 session has no running container", status_code=409)
    normalized_method = normalize_c2_persistence_method(method)
    argv = normalize_c2_command(command)
    clean_metadata = validate_c2_metadata(metadata)
    asset = await db.get(TargetAsset, session.target_asset_id)
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    await enforce_target_scope(
        db,
        engagement_id=session.engagement_id,
        target=asset.value,
        tool="c2.persistence",
        settings=settings,
        actor_type=actor_type,
        actor_id=actor_id,
    )
    redacted_command = redact_text(shlex.join(argv))
    started = datetime.now(UTC)
    try:
        result: ExecResult | None = await runtime.exec(
            session_id=session.id,
            container_id=container_id,
            command=list(argv),
            cwd=settings.sandbox_workspace_root,
            timeout_seconds=settings.sandbox_timeout_seconds,
        )
        exec_error: str | None = None
    except SandboxError as exc:
        result = None
        exec_error = redact_text(str(exc))[:500]
    exit_code = result.exit_code if result is not None else None
    stdout = redact_text(result.stdout if result is not None else "")[:4_000]
    stderr = redact_text(result.stderr if result is not None else (exec_error or ""))[:4_000]
    duration_ms = result.duration_ms if result is not None else 0
    payload: dict[str, Any] = {
        "real": True,
        "method": normalized_method,
        "command": redacted_command,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": duration_ms,
        "approval_id": str(approval_id) if approval_id is not None else None,
        "metadata": clean_metadata,
        "started_at": started.isoformat(),
    }
    event = await _add_event(
        db,
        session,
        kind="persistence_installed" if exit_code == 0 else "persistence_failed",
        payload=payload,
    )
    session.updated_at = datetime.now(UTC)
    await write_log(
        db,
        engagement_id=session.engagement_id,
        source="c2",
        level="info" if exit_code == 0 else "warning",
        message=(
            "C2 persistence deployed" if exit_code == 0 else "C2 persistence deployment failed"
        ),
        attrs={
            "c2_session_id": str(session.id),
            "method": normalized_method,
            "exit_code": exit_code,
            "command": redacted_command,
            "real": True,
        },
    )
    await write_audit_log(
        db,
        action="persistence.install",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={
            "method": normalized_method,
            "command": redacted_command,
            "exit_code": exit_code,
            "approval_id": str(approval_id) if approval_id is not None else None,
            "real": True,
        },
    )
    return PersistenceResult(
        event=event,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration_ms,
    )


async def execute_c2_command(
    db: AsyncSession,
    *,
    session: C2Session,
    command: str | list[str],
    runtime: SandboxRuntime,
    settings: Settings,
    metadata: dict[str, Any] | None = None,
    actor_type: str = "agent",
    actor_id: uuid.UUID | str | None = None,
    approval_id: uuid.UUID | None = None,
) -> C2ExecutionResult:
    """Execute one approval-gated command inside an active C2 session container."""

    if session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    container_id = (session.session_metadata or {}).get("listener_container_id")
    if not isinstance(container_id, str) or not container_id:
        raise AppError("conflict", "C2 session has no running container", status_code=409)
    argv = normalize_c2_command(command)
    clean_metadata = validate_c2_metadata(metadata)
    asset = await db.get(TargetAsset, session.target_asset_id)
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    engagement = await engagement_for_activity(db, session.engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
    await enforce_target_scope(
        db,
        engagement_id=session.engagement_id,
        target=asset.value,
        tool="c2.exec",
        settings=settings,
        actor_type=actor_type,
        actor_id=actor_id,
    )
    redacted_command = redact_text(shlex.join(argv))
    started_at = datetime.now(UTC)
    try:
        result: ExecResult | None = await runtime.exec(
            session_id=session.id,
            container_id=container_id,
            command=list(argv),
            cwd=settings.sandbox_workspace_root,
            timeout_seconds=settings.sandbox_timeout_seconds,
        )
        exec_error: str | None = None
    except SandboxError as exc:
        result = None
        exec_error = redact_text(str(exc))[:500]
    exit_code = result.exit_code if result is not None else None
    stdout = redact_text(result.stdout if result is not None else "")[:8_000]
    stderr = redact_text(result.stderr if result is not None else (exec_error or ""))[:2_000]
    duration_ms = result.duration_ms if result is not None else 0
    event = await _add_event(
        db,
        session,
        kind="command_executed" if exit_code == 0 else "command_failed",
        payload={
            "real": True,
            "command": redacted_command,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": duration_ms,
            "approval_id": str(approval_id) if approval_id is not None else None,
            "metadata": clean_metadata,
            "started_at": started_at.isoformat(),
        },
    )
    now = datetime.now(UTC)
    session.last_checkin_at = now
    session.updated_at = now
    if session.status == "listening":
        session.status = "checked_in"
    await write_log(
        db,
        engagement_id=session.engagement_id,
        source="c2",
        level="info" if exit_code == 0 else "warning",
        message=("C2 command executed" if exit_code == 0 else "C2 command failed"),
        attrs={
            "c2_session_id": str(session.id),
            "command": redacted_command,
            "exit_code": exit_code,
            "approval_id": str(approval_id) if approval_id is not None else None,
            "real": True,
        },
    )
    await write_audit_log(
        db,
        action="c2.exec",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={
            "command": redacted_command,
            "exit_code": exit_code,
            "approval_id": str(approval_id) if approval_id is not None else None,
            "real": True,
        },
    )
    await _emit_session_updated(db, session, now=now)
    return C2ExecutionResult(
        event=event,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration_ms,
    )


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
    """Stop or kill a real C2 container and all related operator shells."""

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
    await sync_c2_session_node(
        db,
        session,
        source="agent" if actor_type == "agent" else "manual",
    )
    await _add_event(
        db,
        session,
        kind="killed" if kill else "stopped",
        payload={
            "real": True,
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
            "real": True,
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
    "C2ExecutionResult",
    "PersistenceResult",
    "create_c2_session",
    "execute_c2_command",
    "install_persistence",
    "list_c2_events",
    "list_c2_sessions",
    "load_c2_session",
    "normalize_c2_command",
    "normalize_c2_persistence_method",
    "record_c2_checkin",
    "terminate_c2_session",
    "validate_c2_metadata",
]
