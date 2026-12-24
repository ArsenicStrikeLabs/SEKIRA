"""Shell session REST endpoints and PTY WebSocket bridge."""

from __future__ import annotations

import asyncio
import contextlib
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import (
    require_engagement_read,
    require_engagement_write,
    require_operator,
)
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext, load_auth_context
from sekira.engagement_gates import engagement_for_activity, ensure_engagement_ready_for_execution
from sekira.errors import AppError
from sekira.killswitch import kill_shell_session
from sekira.models import AgentRun, CommandLog, Engagement, ShellSession
from sekira.shell import (
    change_cwd,
    close_shell_session,
    create_shell_session,
    execute_shell_command,
    list_shell_sessions,
    load_shell_session,
)
from sekira.shell.schemas import (
    CommandLogOut,
    ShellExecOut,
    ShellExecRequest,
    ShellSessionCreateRequest,
    ShellSessionOut,
)

router = APIRouter(tags=["shell"])


@router.get("/engagements/{engagement_id}/shell-sessions", response_model=list[ShellSessionOut])
async def get_shell_sessions(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ShellSessionOut]:
    await require_engagement_read(db, engagement_id, context)
    sessions = await list_shell_sessions(db, engagement_id)
    return [ShellSessionOut.from_session(session) for session in sessions]


@router.post(
    "/engagements/{engagement_id}/shell-sessions",
    response_model=ShellSessionOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_shell_session(
    engagement_id: uuid.UUID,
    payload: ShellSessionCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ShellSessionOut:
    await require_engagement_write(db, engagement_id, context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    if payload.run_id is not None:
        run = await db.get(AgentRun, payload.run_id)
        if run is None or run.engagement_id != engagement_id:
            raise AppError("not_found", "run not found", status_code=404)
    session = await create_shell_session(
        db,
        engagement_id=engagement_id,
        runtime=runtime,
        settings=request.app.state.settings,
        actor_type="user",
        actor_id=context.user.id,
        mode=payload.mode,
        run_id=payload.run_id,
        c2_session_id=payload.c2_session_id,
        target_asset_id=payload.target_asset_id,
    )
    await write_audit_log(
        db,
        action="shell.session.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="shell_session",
        subject_id=str(session.id),
        attrs={"mode": session.mode},
        ip=client_ip(request),
    )
    await db.commit()
    await db.refresh(session)
    return ShellSessionOut.from_session(session)


@router.get("/shell-sessions/{session_id}", response_model=ShellSessionOut)
async def get_shell_session(
    session_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ShellSessionOut:
    session = await load_shell_session(db, session_id)
    await require_engagement_read(db, session.engagement_id, context)
    return ShellSessionOut.from_session(session)


@router.get("/shell-sessions/{session_id}/commands", response_model=list[CommandLogOut])
async def get_shell_session_commands(
    session_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[CommandLogOut]:
    session = await load_shell_session(db, session_id)
    await require_engagement_read(db, session.engagement_id, context)
    rows = list(
        (
            await db.execute(
                select(CommandLog)
                .where(CommandLog.shell_session_id == session.id)
                .order_by(CommandLog.id.asc())
            )
        ).scalars()
    )
    return [CommandLogOut.from_log(row) for row in rows]


@router.post("/shell-sessions/{session_id}/exec", response_model=ShellExecOut)
async def post_shell_exec(
    session_id: uuid.UUID,
    payload: ShellExecRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ShellExecOut:
    session = await load_shell_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    execution = await execute_shell_command(
        db,
        session=session,
        runtime=runtime,
        settings=request.app.state.settings,
        command=payload.command,
        cwd=payload.cwd,
        timeout_seconds=payload.timeout_seconds,
        actor_type="user",
        actor_id=context.user.id,
        tool="shell.exec",
        approval_id=payload.approval_id,
    )
    await db.commit()
    return ShellExecOut(
        session_id=session.id,
        command_log_id=execution.log.id,
        exit_code=execution.exit_code,
        stdout=execution.stdout,
        stderr=execution.stderr,
        duration_ms=execution.duration_ms,
        truncated=execution.truncated,
    )


@router.delete("/shell-sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_shell_session(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    session = await load_shell_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    await close_shell_session(
        db,
        session=session,
        runtime=runtime,
        actor_type="user",
        actor_id=context.user.id,
        kill=False,
        reason="closed by operator",
    )
    registry = request.app.state.pty_registry
    if registry is not None:
        registry.close_session(session.id, reason="session_closed")
    await db.commit()


@router.post("/shell-sessions/{session_id}/killswitch", response_model=ShellSessionOut)
@router.post("/shell-sessions/{session_id}/kill", response_model=ShellSessionOut)
async def post_shell_kill(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ShellSessionOut:
    session = await load_shell_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    require_operator(context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    killed = await kill_shell_session(
        db,
        session=session,
        context=context,
        runtime=runtime,
        registry=request.app.state.pty_registry,
    )
    await db.commit()
    await db.refresh(killed)
    return ShellSessionOut.from_session(killed)


async def _pty_authenticate(
    websocket: WebSocket,
) -> tuple[AuthContext, uuid.UUID] | None:
    """Authenticate a PTY WebSocket via the session cookie and engagement RBAC."""

    app = websocket.app
    settings = app.state.settings
    database = app.state.db
    token = websocket.cookies.get(settings.session_cookie_name)
    async with database.sessionmaker() as session:
        context = await load_auth_context(session, settings, token)
        if context is None:
            await websocket.close(code=4401)
            return None
        try:
            shell_session = await load_shell_session(session, websocket.path_params["session_id"])
            access = await require_engagement_write(session, shell_session.engagement_id, context)
            engagement = await engagement_for_activity(session, access.engagement.id)
            await ensure_engagement_ready_for_execution(session, engagement)
        except AppError:
            await websocket.close(code=4403)
            return None
        return context, shell_session.id


async def _pty_send(websocket: WebSocket, payload: dict[str, Any]) -> None:
    await websocket.send_text(json.dumps(payload, separators=(",", ":")))


async def _pty_handle_line(
    *,
    app: Any,
    context: AuthContext,
    session_id: uuid.UUID,
    line: str,
    cwd: str,
    websocket: WebSocket,
) -> tuple[str, bool]:
    """Process one submitted PTY line; return (new_cwd, should_close)."""

    settings = app.state.settings
    database = app.state.db
    runtime = app.state.sandbox_runtime
    trimmed = line.strip()
    if not trimmed:
        await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
        return cwd, False
    if trimmed in {"exit", "quit"}:
        await _pty_send(websocket, {"type": "exit", "code": 0})
        return cwd, True
    if trimmed == "pwd":
        await _pty_send(websocket, {"type": "output", "data": f"{cwd}\n", "seq": 0})
        await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
        return cwd, False
    if trimmed == "help":
        await _pty_send(
            websocket,
            {
                "type": "output",
                "data": (
                    "Commands pass through the shell policy guard. Use cd <dir>, pwd, help, exit.\n"
                ),
                "seq": 0,
            },
        )
        await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
        return cwd, False
    if trimmed.startswith("cd"):
        argument = trimmed[2:].strip()
        try:
            new_cwd = change_cwd(cwd, argument, settings=settings)
        except AppError as exc:
            await _pty_send(websocket, {"type": "error", "code": exc.code, "message": exc.message})
            await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
            return cwd, False
        await _pty_send(websocket, {"type": "output", "data": f"{new_cwd}$ ", "seq": 0})
        return new_cwd, False
    async with database.sessionmaker() as session:
        shell = await session.get(ShellSession, session_id)
        if shell is None or shell.status in {"closed", "killed"}:
            await _pty_send(websocket, {"type": "exit", "reason": "session_closed"})
            return cwd, True
        try:
            execution = await execute_shell_command(
                session,
                session=shell,
                runtime=runtime,
                settings=settings,
                command=trimmed,
                cwd=cwd,
                actor_type="user",
                actor_id=context.user.id,
                tool="shell.pty",
            )
            await session.commit()
            output = execution.stdout + execution.stderr
            if output:
                await _pty_send(
                    websocket,
                    {
                        "type": "output",
                        "data": output,
                        "seq": execution.log.id,
                    },
                )
            await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
            return cwd, False
        except AppError as exc:
            await session.commit()
            await _pty_send(
                websocket,
                {"type": "error", "code": exc.code, "message": exc.message},
            )
            if exc.code in {"killswitch_active", "session_killed"}:
                await _pty_send(websocket, {"type": "exit", "reason": exc.code})
                return cwd, True
            await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
            return cwd, False


@router.websocket("/sessions/{session_id}/pty")
async def pty_websocket(websocket: WebSocket) -> None:
    """Line-oriented PTY bridge; every input line passes the shell policy guard."""

    app = websocket.app
    settings = app.state.settings
    origin = websocket.headers.get("origin")
    # Browsers always send Origin on WebSocket handshakes. Non-browser clients
    # in development/test may omit it; production requires an allowlisted origin.
    if origin is not None:
        if origin.rstrip("/") not in settings.trusted_origin_set:
            await websocket.close(code=4403)
            return
    elif settings.env == "production":
        await websocket.close(code=4403)
        return
    authenticated = await _pty_authenticate(websocket)
    if authenticated is None:
        return
    context, session_id = authenticated
    registry = app.state.pty_registry
    queue = registry.register(session_id) if registry is not None else asyncio.Queue()
    await websocket.accept()
    cwd = settings.sandbox_workspace_root.rstrip("/") or "/workspace"
    await _pty_send(websocket, {"type": "ready", "session_id": str(session_id), "cwd": cwd})
    await _pty_send(websocket, {"type": "output", "data": f"{cwd}$ ", "seq": 0})
    line_buffer = ""
    receive_task: asyncio.Task[str] = asyncio.create_task(websocket.receive_text())
    queue_task: asyncio.Task[dict[str, Any]] = asyncio.create_task(queue.get())
    database = app.state.db
    try:
        while True:
            done, _pending = await asyncio.wait(
                {receive_task, queue_task}, timeout=1.0, return_when=asyncio.FIRST_COMPLETED
            )
            if not done:
                # Periodic DB check closes PTYs when a kill switch is triggered
                # by another API process/instance.
                async with database.sessionmaker() as check_session:
                    current = await check_session.get(ShellSession, session_id)
                    engagement = (
                        await check_session.get(Engagement, current.engagement_id)
                        if current is not None
                        else None
                    )
                if (
                    current is None
                    or current.status in {"closed", "killed"}
                    or (engagement is not None and engagement.kill_switched_at is not None)
                ):
                    await _pty_send(websocket, {"type": "exit", "reason": "session_closed"})
                    break
                continue
            if queue_task in done:
                item = queue_task.result()
                if item.get("type") == "exit":
                    await _pty_send(websocket, item)
                    break
                await _pty_send(websocket, item)
                queue_task = asyncio.create_task(queue.get())
            if receive_task not in done:
                continue
            try:
                message = receive_task.result()
            except WebSocketDisconnect:
                break
            receive_task = asyncio.create_task(websocket.receive_text())
            try:
                parsed = json.loads(message)
            except ValueError:
                parsed = {"type": "input", "data": message}
            if not isinstance(parsed, dict):
                continue
            msg_type = parsed.get("type")
            if msg_type == "ping":
                await _pty_send(websocket, {"type": "pong"})
                continue
            if msg_type == "resize":
                # Line-oriented execution has no kernel PTY size state; accept
                # resize frames so xterm.js attach/resize clients stay healthy.
                cols = parsed.get("cols")
                rows = parsed.get("rows")
                if isinstance(cols, int) and isinstance(rows, int):
                    await _pty_send(websocket, {"type": "resized", "cols": cols, "rows": rows})
                continue
            if msg_type != "input" or not isinstance(parsed.get("data"), str):
                continue
            data = parsed["data"]
            for character in data:
                if character in {"\r", "\n"}:
                    line = line_buffer
                    line_buffer = ""
                    await _pty_send(websocket, {"type": "output", "data": "\r\n", "seq": 0})
                    cwd, should_close = await _pty_handle_line(
                        app=app,
                        context=context,
                        session_id=session_id,
                        line=line,
                        cwd=cwd,
                        websocket=websocket,
                    )
                    if should_close:
                        return
                elif character in {"\x7f", "\b"}:
                    if line_buffer:
                        line_buffer = line_buffer[:-1]
                        await _pty_send(websocket, {"type": "output", "data": "\b \b", "seq": 0})
                elif character == "\x03":
                    line_buffer = ""
                    await _pty_send(
                        websocket,
                        {"type": "output", "data": f"^C\n{cwd}$ ", "seq": 0},
                    )
                elif character.isprintable():
                    line_buffer += character
                    await _pty_send(websocket, {"type": "output", "data": character, "seq": 0})
    except WebSocketDisconnect:
        pass
    finally:
        for pending_task in (receive_task, queue_task):
            if not pending_task.done():
                pending_task.cancel()
        if registry is not None:
            registry.unregister(session_id, queue)
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await websocket.close()
