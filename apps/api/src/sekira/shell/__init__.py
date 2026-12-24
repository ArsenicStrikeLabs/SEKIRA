"""Shell session lifecycle, command policy, PTY registry, and execution.

Shell commands are validated by a default-deny policy (executable allowlist,
path restriction, timeout, output cap, per-session rate limit) before they are
executed through the sandbox runtime. Network utilities have their destination
checked by the runtime scope guard. Every execution writes a redacted
``command_logs`` row, audit record, operational log, and ``shell.output`` SSE
event.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import shlex
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.approvals import consume_approval, create_approval, load_approval
from sekira.audit import write_audit_log
from sekira.config import Settings
from sekira.egress import sync_egress_policy
from sekira.engagement_gates import (
    engagement_for_activity,
    ensure_engagement_ready_for_execution,
)
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.graph import sync_shell_session_node
from sekira.logs import write_log
from sekira.models import (
    C2Event,
    C2Session,
    CommandLog,
    ShellSession,
    TargetAsset,
)
from sekira.redaction import redact_text
from sekira.sandbox import ExecResult, SandboxError, SandboxRuntime
from sekira.scope import (
    check_target_scope,
    enforce_target_scope,
    extract_network_targets_from_command,
    load_scope_rules,
)

# Destructive or control-plane-facing utilities always require a future
# approval workflow and are always rejected even if configured in the
# allowlist by mistake.
HIGH_IMPACT_EXECUTABLES = frozenset(
    {
        "rm",
        "rmdir",
        "dd",
        "mkfs",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "kill",
        "pkill",
        "killall",
        "chmod",
        "chown",
        "chgrp",
        "mount",
        "umount",
        "sudo",
        "su",
        "chroot",
        "nsenter",
        "unshare",
        "systemctl",
        "service",
        "iptables",
        "nft",
        "cryptsetup",
        "wipefs",
        "fdisk",
        "parted",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "tcpdump",
    }
)
SHELL_OPERATOR_TOKENS = frozenset({";", "&&", "||", "|", "&", ">", ">>", "<", "<<", "2>", "2>>"})
# Config/input files can inject unscoped URLs into network utilities; the
# shell policy rejects these flags because file contents cannot be scope-checked.
_NETWORK_TOOL_CONFIG_FLAGS: dict[str, frozenset[str]] = {
    "curl": frozenset({"-K", "--config"}),
    "wget": frozenset({"-i", "--input-file", "--config"}),
}
MAX_ARGS = 64
MAX_ARG_LENGTH = 4_096


@dataclass(frozen=True, slots=True)
class ShellPolicyDecision:
    """Result of static command validation before sandbox execution."""

    allowed: bool
    command: tuple[str, ...] = ()
    cwd: str = "/workspace"
    timeout_seconds: float = 30.0
    reason: str = "ok"
    code: str = "command_denied"


@dataclass(frozen=True, slots=True)
class ShellExecution:
    """Persisted command result returned to API/tool callers."""

    log: CommandLog
    stdout: str
    stderr: str
    exit_code: int | None
    duration_ms: int
    truncated: bool


class ShellRateLimiter:
    """Small in-process sliding-window limiter keyed by shell session id."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str, *, limit: int, window_seconds: float) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= limit:
            retry = max(1, int(window_seconds - (now - hits[0])) + 1)
            return False, retry
        hits.append(now)
        return True, 0

    def reset(self) -> None:
        self._hits.clear()


SHELL_RATE_LIMITER = ShellRateLimiter()


class PtyRegistry:
    """Tracks connected PTY WebSocket queues so kill switches close them."""

    def __init__(self) -> None:
        self._connections: dict[uuid.UUID, set[asyncio.Queue[dict[str, Any]]]] = {}

    def register(self, session_id: uuid.UUID) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=128)
        self._connections.setdefault(session_id, set()).add(queue)
        return queue

    def unregister(self, session_id: uuid.UUID, queue: asyncio.Queue[dict[str, Any]]) -> None:
        queues = self._connections.get(session_id)
        if not queues:
            return
        queues.discard(queue)
        if not queues:
            self._connections.pop(session_id, None)

    def close_session(self, session_id: uuid.UUID, *, reason: str = "session_closed") -> None:
        for queue in list(self._connections.get(session_id, set())):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait({"type": "exit", "reason": reason})
        self._connections.pop(session_id, None)


def _normalize_cwd(cwd: str | None, settings: Settings) -> str:
    root = settings.sandbox_workspace_root.rstrip("/") or "/workspace"
    candidate = (cwd or root).strip()
    if not candidate:
        candidate = root
    if "\x00" in candidate or candidate.startswith("~"):
        raise AppError("validation_error", "cwd is invalid", status_code=422)
    if not candidate.startswith("/"):
        candidate = f"{root.rstrip('/')}/{candidate}"
    parts: list[str] = []
    for part in candidate.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            raise AppError(
                "validation_error", "cwd must stay inside the workspace", status_code=422
            )
        parts.append(part)
    normalized = "/" + "/".join(parts)
    if normalized != root and not normalized.startswith(f"{root}/"):
        raise AppError("validation_error", "cwd must stay inside the workspace", status_code=422)
    return normalized


def _validate_path_argument(arg: str, workspace_root: str) -> bool:
    """Return whether every path-like form in an argument stays in workspace/tmp.

    Checks cover regular operands, ``--option=value`` / ``--option=@file``
    forms, ``@file`` response/upload prefixes, and short options with attached
    values such as ``-o/etc/passwd`` or ``-d@/etc/passwd``.
    """

    if "\x00" in arg:
        return False
    candidates: list[str] = []

    def add_candidate(value: str) -> None:
        if value and value not in candidates:
            candidates.append(value)

    add_candidate(arg)
    index = 0
    while index < len(candidates):
        candidate = candidates[index]
        index += 1
        if "=" in candidate:
            add_candidate(candidate.split("=", 1)[1])
        stripped_at = candidate.lstrip("@")
        add_candidate(stripped_at)
        # Short option with an attached value: ``-o/path``, ``-d@/path``.
        if (
            stripped_at.startswith("-")
            and not stripped_at.startswith("--")
            and len(stripped_at) > 2
        ):
            tail = stripped_at[2:]
            add_candidate(tail)
            add_candidate(tail.lstrip("@"))
    for candidate in candidates:
        if ".." in candidate.split("/"):
            return False
        if candidate.startswith("/") and not (
            candidate == workspace_root
            or candidate.startswith(f"{workspace_root}/")
            or candidate == "/tmp"
            or candidate.startswith("/tmp/")
        ):
            return False
    return True


def _has_network_tool_config_flag(executable: str, args: list[str]) -> bool:
    flags = _NETWORK_TOOL_CONFIG_FLAGS.get(executable)
    if not flags:
        return False
    for token in args:
        for flag in flags:
            if token == flag or token.startswith(f"{flag}="):
                return True
            if not flag.startswith("--") and token.startswith(flag) and len(token) > len(flag):
                return True
    return False


def normalize_shell_command_text(command: str | list[str]) -> str:
    """Return a stable text form of a command for approval fingerprints/audit."""

    if isinstance(command, str):
        try:
            return shlex.join(shlex.split(command))
        except ValueError:
            return command.strip()
    return shlex.join([str(item) for item in command])


def shell_approval_scope(command: str | list[str], *, cwd: str | None = None) -> dict[str, Any]:
    """Return the approval scope (subject/action/target/arguments) for a command.

    The scope binds an approval to the exact command text so an operator can
    never approve one command and have a different one run.
    """

    normalized = normalize_shell_command_text(command)
    return {
        "subject_type": "shell_command",
        "subject_id": hashlib.sha256(normalized.encode()).hexdigest()[:32],
        "action": "shell.exec",
        "target": normalized[:1_024],
        "arguments": {"command": normalized, "cwd": cwd or ""},
    }


def _validate_command_list(
    tokens: list[str],
    settings: Settings,
    *,
    depth: int = 0,
    allow_high_impact: bool = False,
) -> tuple[list[str] | None, str, str]:
    if not tokens:
        return None, "empty_command", "validation_error"
    if len(tokens) > MAX_ARGS or any(
        not isinstance(token, str) or not token or len(token) > MAX_ARG_LENGTH or "\x00" in token
        for token in tokens
    ):
        return None, "invalid_command", "validation_error"
    if any(token in SHELL_OPERATOR_TOKENS for token in tokens) or any(
        "`" in token or "$(" in token for token in tokens
    ):
        return None, "shell_operators_not_allowed", "command_denied"
    executable_token = tokens[0]
    # Absolute/relative paths are allowed for binaries only if the basename is
    # allowlisted and no traversal is present.
    if "/" in executable_token and ".." in executable_token.split("/"):
        return None, "path_not_allowed", "command_denied"
    executable = executable_token.rsplit("/", 1)[-1].lower()
    high_impact = executable in HIGH_IMPACT_EXECUTABLES
    if high_impact and not allow_high_impact:
        # High-impact utilities are never auto-approved: they need a matching,
        # unexpired, single-use approval record (human-in-the-loop workflow).
        return None, "approval_required", "approval_required"
    allowlist = settings.shell_allowlist_set
    # An approved high-impact command is authorized by the approval record, so
    # it does not additionally need to be in the allowlist.
    if not high_impact and executable not in allowlist:
        return None, f"command_not_allowed:{executable}", "command_denied"
    root = settings.sandbox_workspace_root.rstrip("/") or "/workspace"
    if executable in {"sh", "bash", "dash"}:
        # Only non-interactive ``-c <simple-command>`` is accepted and the
        # nested command is itself validated against the same allowlist.
        if depth > 0 or len(tokens) < 3 or tokens[1] != "-c":
            return None, "interactive_shell_not_allowed", "command_denied"
        script = " ".join(tokens[2:])
        if any(marker in script for marker in (";", "|", "&", "`", "$(", ">", "<", "\n", "\r")):
            return None, "shell_operators_not_allowed", "command_denied"
        try:
            nested = shlex.split(script)
        except ValueError:
            return None, "invalid_shell_quoting", "command_denied"
        validated, reason, code = _validate_command_list(
            nested, settings, depth=depth + 1, allow_high_impact=allow_high_impact
        )
        if validated is None:
            return None, reason, code
        # Execute the nested command directly rather than spawning a wrapper
        # shell; this keeps execution non-interactive and easy to audit.
        return validated, "ok", "ok"
    if _has_network_tool_config_flag(executable, tokens[1:]):
        return None, "network_tool_config_not_allowed", "command_denied"
    for arg in tokens[1:]:
        if not _validate_path_argument(arg, root):
            return None, "path_not_allowed", "command_denied"
    return tokens, "ok", "ok"


def validate_shell_policy(
    command: str | list[str],
    *,
    settings: Settings,
    cwd: str | None = None,
    timeout_seconds: float | None = None,
    allow_high_impact: bool = False,
) -> ShellPolicyDecision:
    """Apply the static shell command policy without touching the database.

    ``allow_high_impact`` is only ever set after a matching approval record has
    been validated and consumed by :func:`execute_shell_command`.
    """

    normalized_cwd = _normalize_cwd(cwd, settings)
    if isinstance(command, str):
        if len(command) > settings.sandbox_max_command_length:
            return ShellPolicyDecision(
                allowed=False,
                cwd=normalized_cwd,
                reason="command_too_long",
                code="validation_error",
            )
        if any(character in command for character in ("\x00", "\n", "\r")):
            return ShellPolicyDecision(
                allowed=False,
                cwd=normalized_cwd,
                reason="invalid_command",
                code="validation_error",
            )
        try:
            tokens = shlex.split(command)
        except ValueError:
            return ShellPolicyDecision(
                allowed=False,
                cwd=normalized_cwd,
                reason="invalid_shell_quoting",
                code="validation_error",
            )
    elif isinstance(command, list) and all(isinstance(item, str) for item in command):
        tokens = list(command)
    else:
        return ShellPolicyDecision(
            allowed=False,
            cwd=normalized_cwd,
            reason="invalid_command",
            code="validation_error",
        )
    validated, reason, code = _validate_command_list(
        tokens, settings, allow_high_impact=allow_high_impact
    )
    max_timeout = float(settings.shell_max_timeout_seconds)
    resolved_timeout = float(settings.sandbox_timeout_seconds)
    if timeout_seconds is not None:
        if timeout_seconds <= 0 or timeout_seconds > max_timeout:
            return ShellPolicyDecision(
                allowed=False,
                cwd=normalized_cwd,
                reason="invalid_timeout",
                code="validation_error",
            )
        resolved_timeout = float(timeout_seconds)
    else:
        resolved_timeout = min(resolved_timeout, max_timeout)
    if validated is None:
        return ShellPolicyDecision(
            allowed=False,
            cwd=normalized_cwd,
            timeout_seconds=resolved_timeout,
            reason=reason,
            code=code,
        )
    return ShellPolicyDecision(
        allowed=True,
        command=tuple(validated),
        cwd=normalized_cwd,
        timeout_seconds=resolved_timeout,
        reason="ok",
        code="ok",
    )


def change_cwd(current_cwd: str, argument: str, *, settings: Settings) -> str:
    """Resolve an interactive ``cd`` command inside the workspace."""

    if any(marker in argument for marker in (";", "|", "&", "`", "$(", "\n", "\r", "\x00")):
        raise AppError("validation_error", "cd argument is invalid", status_code=422)
    root = settings.sandbox_workspace_root.rstrip("/") or "/workspace"
    target = argument.strip() or root
    if target.startswith("~"):
        raise AppError("validation_error", "cd must stay inside the workspace", status_code=422)
    candidate = target if target.startswith("/") else f"{current_cwd.rstrip('/')}/{target}"
    parts: list[str] = []
    for part in candidate.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                raise AppError(
                    "validation_error", "cd must stay inside the workspace", status_code=422
                )
            parts.pop()
            continue
        parts.append(part)
    normalized = "/" + "/".join(parts)
    if normalized != root and not normalized.startswith(f"{root}/"):
        raise AppError("validation_error", "cd must stay inside the workspace", status_code=422)
    return normalized


async def _deny_command(
    db: AsyncSession,
    *,
    session: ShellSession,
    reason: str,
    code: str,
    command_text: str,
    actor_type: str,
    actor_id: str | None,
    tool: str,
    status_code: int = 403,
    headers: dict[str, str] | None = None,
    extra_details: dict[str, Any] | None = None,
) -> None:
    """Persist denial audit/log before raising so the decision is durable."""

    await write_audit_log(
        db,
        action="shell.command",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={
            "decision": "deny",
            "reason": reason,
            "tool": tool,
            "command": redact_text(command_text)[:500],
        },
    )
    await write_log(
        db,
        engagement_id=session.engagement_id,
        run_id=session.run_id,
        source="shell",
        level="warning",
        message="shell command denied",
        attrs={
            "shell_session_id": str(session.id),
            "reason": reason,
            "tool": tool,
        },
    )
    await db.commit()
    details: dict[str, Any] = {"reason": reason, "session_id": str(session.id)}
    if extra_details:
        details.update(extra_details)
    raise AppError(
        code,
        f"shell command denied: {reason}",
        status_code=status_code,
        details=details,
        headers=headers,
    )


async def load_shell_session(
    db: AsyncSession, session_id: uuid.UUID, *, engagement_id: uuid.UUID | None = None
) -> ShellSession:
    query = select(ShellSession).where(ShellSession.id == session_id)
    if engagement_id is not None:
        query = query.where(ShellSession.engagement_id == engagement_id)
    session = (await db.execute(query)).scalar_one_or_none()
    if session is None:
        raise AppError("not_found", "shell session not found", status_code=404)
    return session


async def list_shell_sessions(db: AsyncSession, engagement_id: uuid.UUID) -> list[ShellSession]:
    result = await db.execute(
        select(ShellSession)
        .where(ShellSession.engagement_id == engagement_id)
        .order_by(ShellSession.created_at.desc())
    )
    return list(result.scalars())


async def create_shell_session(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    runtime: SandboxRuntime,
    settings: Settings,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
    mode: str = "interactive",
    run_id: uuid.UUID | None = None,
    c2_session_id: uuid.UUID | None = None,
    target_asset_id: uuid.UUID | None = None,
) -> ShellSession:
    """Create an ephemeral sandbox shell session after all execution gates."""

    if c2_session_id is not None and actor_type == "agent":
        raise AppError(
            "operator_required",
            "C2-linked shells are restricted to the human operator",
            status_code=403,
        )
    engagement = await engagement_for_activity(db, engagement_id)
    if engagement.kill_switched_at is not None:
        raise AppError(
            "killswitch_active",
            "engagement kill switch is active",
            status_code=409,
        )
    await ensure_engagement_ready_for_execution(db, engagement)
    if mode not in {"interactive", "agent"}:
        raise AppError("validation_error", "invalid shell session mode", status_code=422)
    active_count = (
        await db.execute(
            select(func.count(ShellSession.id)).where(
                ShellSession.engagement_id == engagement_id,
                ShellSession.status.in_(["starting", "active"]),
            )
        )
    ).scalar_one()
    if int(active_count) >= settings.sandbox_max_concurrent_sessions:
        raise AppError(
            "conflict",
            "maximum concurrent shell sessions reached",
            status_code=409,
        )
    c2_session: C2Session | None = None
    if c2_session_id is not None:
        c2_session = (
            await db.execute(
                select(C2Session).where(
                    C2Session.id == c2_session_id,
                    C2Session.engagement_id == engagement_id,
                )
            )
        ).scalar_one_or_none()
        if c2_session is None:
            raise AppError("not_found", "C2 session not found", status_code=404)
        if c2_session.status not in {"listening", "checked_in", "shell_open"}:
            raise AppError("conflict", "C2 session is not active", status_code=409)
        if target_asset_id is None:
            target_asset_id = c2_session.target_asset_id
    asset: TargetAsset | None = None
    if target_asset_id is not None:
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
            tool="shell.open_session",
            settings=settings,
            actor_type=actor_type,
            actor_id=actor_id,
        )
    elif c2_session is not None:
        # A C2-linked shell always re-checks the recorded target asset.
        asset = await db.get(TargetAsset, c2_session.target_asset_id)
        if asset is None:
            raise AppError("not_found", "C2 target asset not found", status_code=404)
        await enforce_target_scope(
            db,
            engagement_id=engagement_id,
            target=asset.value,
            tool="c2.open_shell",
            settings=settings,
            actor_type=actor_type,
            actor_id=actor_id,
        )
    session_id = uuid.uuid4()
    try:
        container_id = await runtime.create_session(
            session_id=session_id, engagement_id=engagement_id
        )
    except SandboxError as exc:
        raise AppError(
            "sandbox_unavailable",
            "sandbox runtime could not start a session",
            status_code=503,
            details={"reason": str(exc)[:300]},
        ) from exc
    now = datetime.now(UTC)
    session = ShellSession(
        id=session_id,
        engagement_id=engagement_id,
        run_id=run_id,
        c2_session_id=c2_session_id,
        container_id=container_id,
        mode=mode,
        status="active",
        # Only authenticated operator actors have a user FK; agent/system
        # actors are identified by run_id and leave created_by NULL.
        created_by=(
            uuid.UUID(str(actor_id)) if actor_type == "user" and actor_id is not None else None
        ),
        started_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(session)
    if c2_session is not None:
        c2_session.status = "shell_open"
        c2_session.updated_at = now
        db.add(
            C2Event(
                c2_session_id=c2_session.id,
                kind="shell_opened",
                payload={"shell_session_id": str(session.id), "real": True},
            )
        )
        await publish_event(
            db,
            "c2.session.updated",
            {
                "c2_session_id": str(c2_session.id),
                "status": c2_session.status,
                "last_checkin_at": (c2_session.last_checkin_at or now).isoformat(),
            },
            engagement_id=engagement_id,
        )
    if settings.sandbox_enable_wireguard:
        rules = await load_scope_rules(db, engagement_id)
        try:
            sync_egress_policy(engagement_id, rules, settings)
        except OSError as exc:
            await runtime.close_session(session_id=session.id, container_id=container_id, kill=True)
            raise AppError(
                "egress_policy_error",
                "could not write WireGuard egress policy",
                status_code=503,
                details={"reason": str(exc)[:200]},
            ) from exc
    await db.flush()
    # Local sandbox shells are execution containers, not target access. Only
    # C2-linked shells represent a target access session in the Living Attack
    # Graph; ordinary LLM/operator sandbox activity must not look like a
    # spawned target terminal.
    if c2_session_id is not None:
        await sync_shell_session_node(
            db, session, source="agent" if actor_type == "agent" else "manual"
        )
    await write_log(
        db,
        engagement_id=engagement_id,
        run_id=run_id,
        source="shell",
        level="info",
        message="shell session opened",
        attrs={
            "shell_session_id": str(session.id),
            "mode": mode,
            "c2_session_id": str(c2_session_id) if c2_session_id else None,
        },
    )
    await write_audit_log(
        db,
        action="shell.open",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={
            "mode": mode,
            "run_id": str(run_id) if run_id else None,
            "c2_session_id": str(c2_session_id) if c2_session_id else None,
            "target": asset.value if asset is not None else None,
        },
    )
    return session


async def execute_shell_command(
    db: AsyncSession,
    *,
    session: ShellSession,
    runtime: SandboxRuntime,
    settings: Settings,
    command: str | list[str],
    cwd: str | None = None,
    timeout_seconds: float | None = None,
    actor_type: str = "agent",
    actor_id: uuid.UUID | str | None = None,
    tool: str = "shell.exec",
    approval_id: uuid.UUID | None = None,
) -> ShellExecution:
    """Validate, scope-check, execute, and audit one shell command.

    High-impact executables are rejected with ``approval_required`` unless the
    caller supplies an approved, unexpired, single-use ``approval_id`` whose
    fingerprint matches this exact command; that approval is consumed here.
    """

    if session.c2_session_id is not None and actor_type == "agent":
        raise AppError(
            "operator_required",
            "C2-linked shell operations are restricted to the human operator",
            status_code=403,
        )
    engagement = await engagement_for_activity(db, session.engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
    if session.status == "killed":
        raise AppError("session_killed", "shell session was killed", status_code=409)
    if session.status != "active":
        raise AppError("conflict", "shell session is not active", status_code=409)
    command_text = command if isinstance(command, str) else shlex.join(command)
    allowed, retry_after = SHELL_RATE_LIMITER.check(
        str(session.id),
        limit=settings.shell_rate_limit_requests,
        window_seconds=float(settings.shell_rate_limit_window_seconds),
    )
    if not allowed:
        await _deny_command(
            db,
            session=session,
            reason="rate_limited",
            code="rate_limited",
            command_text=command_text,
            actor_type=actor_type,
            actor_id=str(actor_id) if actor_id is not None else None,
            tool=tool,
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )
    decision = validate_shell_policy(
        command,
        settings=settings,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
    )
    # High-impact commands are allowed only when the caller presents a matching
    # approved, unexpired, single-use approval record. Consumption happens
    # before execution so a replayed approval cannot run the command twice.
    if not decision.allowed and decision.code == "approval_required" and approval_id is not None:
        scope = shell_approval_scope(command, cwd=decision.cwd)
        approval = await load_approval(db, approval_id, engagement_id=session.engagement_id)
        await consume_approval(
            db,
            approval=approval,
            subject_type=scope["subject_type"],
            subject_id=scope["subject_id"],
            action=scope["action"],
            target=scope["target"],
            arguments=scope["arguments"],
        )
        decision = validate_shell_policy(
            command,
            settings=settings,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            allow_high_impact=True,
        )
    if not decision.allowed:
        extra_details: dict[str, Any] | None = None
        if decision.reason == "invalid_timeout":
            extra_details = {"max_timeout_seconds": settings.shell_max_timeout_seconds}
        if decision.code == "approval_required" and approval_id is None:
            # Open a single-use approval request bound to this exact command so
            # an operator can approve it via the approval workflow.
            scope = shell_approval_scope(command, cwd=decision.cwd)
            approval = await create_approval(
                db,
                engagement_id=session.engagement_id,
                subject_type=scope["subject_type"],
                subject_id=scope["subject_id"],
                action=scope["action"],
                target=scope["target"],
                arguments=scope["arguments"],
                rationale="high-impact shell executable requires operator approval",
                risk_level="high",
                ttl_seconds=settings.approval_ttl_seconds,
                requested_by=(
                    actor_id if actor_type == "user" and isinstance(actor_id, uuid.UUID) else None
                ),
                requested_by_actor=(
                    f"actor:{actor_id}"
                    if actor_type == "user" and actor_id is not None
                    else actor_type
                ),
            )
            extra_details = {
                "approval_id": str(approval.id),
                "approval_status": approval.status,
                "expires_at": approval.expires_at.isoformat(),
            }
        await _deny_command(
            db,
            session=session,
            reason=decision.reason,
            code=decision.code,
            command_text=command_text,
            actor_type=actor_type,
            actor_id=str(actor_id) if actor_id is not None else None,
            tool=tool,
            status_code=(403 if decision.code in {"command_denied", "approval_required"} else 422),
            extra_details=extra_details,
        )
    tokens = list(decision.command)
    # Scope middleware: every target of a network utility must be in scope,
    # including inline flag forms such as ``curl --url=http://host``.
    targets = extract_network_targets_from_command(tokens)
    target = targets[0] if targets else None
    for scope_target in targets:
        await enforce_target_scope(
            db,
            engagement_id=session.engagement_id,
            target=scope_target,
            tool=tool,
            settings=settings,
            actor_type=actor_type,
            actor_id=actor_id,
            extra={"shell_session_id": str(session.id)},
        )
    # Shells spawned from a C2 session re-validate the C2 target asset.
    if session.c2_session_id is not None:
        c2 = await db.get(C2Session, session.c2_session_id)
        if c2 is not None:
            if c2.status not in {"checked_in", "shell_open"}:
                raise AppError("conflict", "C2 session is not active", status_code=409)
            asset = await db.get(TargetAsset, c2.target_asset_id)
            if asset is not None:
                await enforce_target_scope(
                    db,
                    engagement_id=session.engagement_id,
                    target=asset.value,
                    tool="c2.open_shell",
                    settings=settings,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    extra={"shell_session_id": str(session.id)},
                )
    try:
        result: ExecResult = await runtime.exec(
            session_id=session.id,
            container_id=session.container_id,
            command=tokens,
            cwd=decision.cwd,
            timeout_seconds=decision.timeout_seconds,
        )
    except SandboxError as exc:
        # Runtime failures are still command attempts: persist a redacted
        # command log, operational log, and audit row before failing closed.
        failure_reason = redact_text(str(exc))[:300]
        redacted_command = redact_text(shlex.join(tokens))
        failed_log = CommandLog(
            engagement_id=session.engagement_id,
            shell_session_id=session.id,
            run_id=session.run_id,
            actor_type=actor_type,
            actor_id=str(actor_id) if actor_id is not None else None,
            command=redacted_command,
            cwd=decision.cwd,
            exit_code=None,
            duration_ms=0,
            stdout="",
            stderr=failure_reason,
            redacted=(redacted_command != shlex.join(tokens)),
            created_at=datetime.now(UTC),
        )
        db.add(failed_log)
        await db.flush()
        await write_log(
            db,
            engagement_id=session.engagement_id,
            run_id=session.run_id,
            source="shell",
            level="error",
            message="shell command execution failed",
            attrs={
                "shell_session_id": str(session.id),
                "command_log_id": failed_log.id,
                "command": redacted_command[:500],
                "reason": failure_reason,
            },
        )
        await write_audit_log(
            db,
            action="shell.command",
            actor_type=actor_type,
            actor_id=actor_id,
            engagement_id=session.engagement_id,
            subject_type="shell_session",
            subject_id=str(session.id),
            attrs={
                "decision": "error",
                "reason": "sandbox_error",
                "tool": tool,
                "command": redacted_command[:1_000],
                "cwd": decision.cwd,
                "command_log_id": failed_log.id,
                "target": target,
            },
        )
        await db.commit()
        raise AppError(
            "sandbox_error",
            "sandbox command execution failed",
            status_code=503,
            details={"reason": str(exc)[:300]},
        ) from exc
    raw_stdout = result.stdout
    raw_stderr = result.stderr
    redacted_stdout = redact_text(raw_stdout)
    redacted_stderr = redact_text(raw_stderr)
    redacted_command = redact_text(shlex.join(tokens))
    max_chars = settings.sandbox_max_output_bytes
    truncated = (
        result.truncated or len(redacted_stdout) > max_chars or len(redacted_stderr) > max_chars
    )
    stored_stdout = redacted_stdout[:max_chars]
    stored_stderr = redacted_stderr[:max_chars]
    command_log = CommandLog(
        engagement_id=session.engagement_id,
        shell_session_id=session.id,
        run_id=session.run_id,
        actor_type=actor_type,
        actor_id=str(actor_id) if actor_id is not None else None,
        command=redacted_command,
        cwd=decision.cwd,
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        stdout=stored_stdout,
        stderr=stored_stderr,
        redacted=(
            redacted_stdout != raw_stdout
            or redacted_stderr != raw_stderr
            or redacted_command != shlex.join(tokens)
        ),
        created_at=datetime.now(UTC),
    )
    db.add(command_log)
    await db.flush()
    await publish_event(
        db,
        "shell.output",
        {
            "session_id": str(session.id),
            "chunk": (stored_stdout + stored_stderr)[:4_000],
            "seq": command_log.id,
        },
        engagement_id=session.engagement_id,
        run_id=session.run_id,
    )
    await write_log(
        db,
        engagement_id=session.engagement_id,
        run_id=session.run_id,
        source="shell",
        level="info" if result.exit_code == 0 else "warning",
        message="shell command executed",
        attrs={
            "shell_session_id": str(session.id),
            "command_log_id": command_log.id,
            "command": redacted_command[:500],
            "cwd": decision.cwd,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "truncated": truncated,
        },
    )
    await write_audit_log(
        db,
        action="shell.command",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={
            "decision": "allow",
            "tool": tool,
            "command": redacted_command[:1_000],
            "cwd": decision.cwd,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
            "command_log_id": command_log.id,
            "target": target,
            "approval_id": str(approval_id) if approval_id is not None else None,
        },
    )
    return ShellExecution(
        log=command_log,
        stdout=stored_stdout,
        stderr=stored_stderr,
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        truncated=truncated,
    )


async def close_shell_session(
    db: AsyncSession,
    *,
    session: ShellSession,
    runtime: SandboxRuntime,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
    kill: bool = False,
    reason: str = "closed by operator",
) -> ShellSession:
    """Close or kill a shell session and remove its ephemeral container."""

    if session.status in {"closed", "killed"}:
        return session
    await runtime.close_session(session_id=session.id, container_id=session.container_id, kill=kill)
    now = datetime.now(UTC)
    previous_status = session.status
    session.status = "killed" if kill else "closed"
    session.ended_at = now
    session.updated_at = now
    if session.c2_session_id is not None:
        c2 = await db.get(C2Session, session.c2_session_id)
        if c2 is not None and c2.status == "shell_open":
            remaining = (
                await db.execute(
                    select(func.count(ShellSession.id)).where(
                        ShellSession.c2_session_id == c2.id,
                        ShellSession.id != session.id,
                        ShellSession.status.in_(["starting", "active"]),
                    )
                )
            ).scalar_one()
            if int(remaining) == 0 and c2.status not in {"stopped", "killed"}:
                c2.status = "checked_in"
                c2.updated_at = now
                db.add(
                    C2Event(
                        c2_session_id=c2.id,
                        kind="shell_closed",
                        payload={
                            "shell_session_id": str(session.id),
                            "reason": reason,
                            "real": True,
                        },
                    )
                )
                await publish_event(
                    db,
                    "c2.session.updated",
                    {
                        "c2_session_id": str(c2.id),
                        "status": c2.status,
                        "last_checkin_at": (c2.last_checkin_at or now).isoformat(),
                    },
                    engagement_id=session.engagement_id,
                )
    await write_log(
        db,
        engagement_id=session.engagement_id,
        run_id=session.run_id,
        source="shell",
        level="warning" if kill else "info",
        message="shell session killed" if kill else "shell session closed",
        attrs={"shell_session_id": str(session.id), "reason": reason},
    )
    await write_audit_log(
        db,
        action="shell.kill" if kill else "shell.close",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=session.engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={
            "previous_status": previous_status,
            "reason": reason,
        },
    )
    if session.c2_session_id is not None:
        await sync_shell_session_node(
            db, session, source="agent" if actor_type == "agent" else "manual"
        )
    await db.flush()
    return session


async def authorize_session_target(
    db: AsyncSession,
    *,
    session: ShellSession,
    target: str,
    settings: Settings,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
    tool: str,
) -> None:
    """Explicit target check used by middleware/tests for a shell session."""

    decision = await check_target_scope(
        db,
        engagement_id=session.engagement_id,
        target=target,
        settings=settings,
    )
    if not decision.allowed:
        await _deny_command(
            db,
            session=session,
            reason=decision.reason,
            code="scope_denied",
            command_text=target,
            actor_type=actor_type,
            actor_id=str(actor_id) if actor_id is not None else None,
            tool=tool,
        )


__all__ = [
    "HIGH_IMPACT_EXECUTABLES",
    "SHELL_RATE_LIMITER",
    "PtyRegistry",
    "ShellExecution",
    "ShellPolicyDecision",
    "ShellRateLimiter",
    "authorize_session_target",
    "change_cwd",
    "close_shell_session",
    "create_shell_session",
    "execute_shell_command",
    "list_shell_sessions",
    "load_shell_session",
    "validate_shell_policy",
]
