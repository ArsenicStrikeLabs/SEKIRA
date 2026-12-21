"""MCP server registry, health, and tool catalog endpoints (admin-managed)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sekira_core.roles import Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.api.schemas import (
    McpHealthOut,
    McpServerCreateRequest,
    McpServerOut,
    McpServerUpdateRequest,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext, require_roles
from sekira.errors import AppError
from sekira.mcp_servers import (
    check_mcp_server_health,
    create_mcp_server,
    delete_mcp_server,
    get_mcp_server,
    get_tool_permissions,
    list_mcp_servers,
    list_mcp_tools,
    update_mcp_server,
)
from sekira.models import Engagement, EngagementMember, McpServer

router = APIRouter(prefix="/mcp-servers", tags=["mcp-servers"])


def _require_admin(context: AuthContext) -> None:
    require_roles(context, Role.ADMIN)


async def _visible_engagement_ids(
    db: AsyncSession, context: AuthContext
) -> frozenset[uuid.UUID] | None:
    if Role.ADMIN in context.roles:
        return None
    return frozenset(
        (
            await db.execute(
                select(EngagementMember.engagement_id).where(
                    EngagementMember.user_id == context.user.id
                )
            )
        ).scalars()
    )


async def _ensure_visible(db: AsyncSession, server: McpServer, context: AuthContext) -> None:
    if Role.ADMIN in context.roles:
        return
    if server.engagement_id is None:
        # Global server configs (commands/URLs/credential refs) are admin-only.
        raise AppError("forbidden", "global MCP servers require admin access", status_code=403)
    await require_engagement_read(db, server.engagement_id, context)


async def _ensure_execution_allowed(db: AsyncSession, server: McpServer) -> None:
    """Block health/tools RPC while an applicable engagement kill switch is active."""

    if server.engagement_id is not None:
        engagement = await db.get(Engagement, server.engagement_id)
        kill_switched = engagement is not None and engagement.kill_switched_at is not None
    else:
        # Global MCP servers have no single engagement; fail closed while any
        # engagement kill switch is latched so emergency stops hold all RPCs.
        kill_switched = (
            await db.execute(
                select(Engagement.id).where(Engagement.kill_switched_at.is_not(None)).limit(1)
            )
        ).first() is not None
    if kill_switched:
        raise AppError(
            "killswitch_active",
            "engagement kill switch is active",
            status_code=409,
        )


@router.get("", response_model=list[McpServerOut])
async def get_mcp_servers(
    engagement_id: uuid.UUID | None = Query(default=None),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[McpServerOut]:
    is_admin = Role.ADMIN in context.roles
    if engagement_id is not None:
        await require_engagement_read(db, engagement_id, context)
        servers = await list_mcp_servers(
            db, engagement_ids=frozenset({engagement_id}), include_global=is_admin
        )
    else:
        visible = await _visible_engagement_ids(db, context)
        servers = await list_mcp_servers(db, engagement_ids=visible, include_global=is_admin)
    output: list[McpServerOut] = []
    for server in servers:
        permissions = await get_tool_permissions(db, server.id)
        output.append(McpServerOut.from_server(server, permissions))
    return output


@router.post("", response_model=McpServerOut, status_code=status.HTTP_201_CREATED)
async def post_mcp_server(
    payload: McpServerCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> McpServerOut:
    _require_admin(context)
    server = await create_mcp_server(
        db,
        context=context,
        settings=request.app.state.settings,
        name=payload.name,
        transport=payload.transport,
        config=payload.config,
        image=payload.image,
        engagement_id=payload.engagement_id,
        tool_permissions=[item.model_dump() for item in payload.tool_permissions],
    )
    await write_audit_log(
        db,
        action="mcp_server.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=server.engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={
            "name": server.name,
            "transport": server.transport,
            "image": server.image,
            "tool_count": len(payload.tool_permissions),
        },
        ip=client_ip(request),
    )
    await db.commit()
    await db.refresh(server)
    permissions = await get_tool_permissions(db, server.id)
    return McpServerOut.from_server(server, permissions)


@router.get("/{server_id}", response_model=McpServerOut)
async def get_mcp_server_route(
    server_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> McpServerOut:
    server = await get_mcp_server(db, server_id)
    await _ensure_visible(db, server, context)
    permissions = await get_tool_permissions(db, server.id)
    return McpServerOut.from_server(server, permissions)


@router.patch("/{server_id}", response_model=McpServerOut)
async def patch_mcp_server(
    server_id: uuid.UUID,
    payload: McpServerUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> McpServerOut:
    _require_admin(context)
    server = await get_mcp_server(db, server_id)
    fields = payload.model_fields_set
    updated = await update_mcp_server(
        db,
        server=server,
        settings=request.app.state.settings,
        name=payload.name,
        transport=payload.transport,
        config=payload.config,
        image=payload.image,
        image_provided="image" in fields,
        tool_permissions=(
            [item.model_dump() for item in payload.tool_permissions]
            if payload.tool_permissions is not None
            else None
        ),
    )
    await write_audit_log(
        db,
        action="mcp_server.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=updated.engagement_id,
        subject_type="mcp_server",
        subject_id=str(updated.id),
        attrs={"fields": sorted(fields)},
        ip=client_ip(request),
    )
    await db.commit()
    await db.refresh(updated)
    permissions = await get_tool_permissions(db, updated.id)
    return McpServerOut.from_server(updated, permissions)


@router.delete("/{server_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_mcp_server(
    server_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    _require_admin(context)
    server = await get_mcp_server(db, server_id)
    await write_audit_log(
        db,
        action="mcp_server.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=server.engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={"name": server.name, "transport": server.transport},
        ip=client_ip(request),
    )
    await delete_mcp_server(db, server)
    await db.commit()


@router.post("/{server_id}/health", response_model=McpHealthOut)
async def check_mcp_server_health_route(
    server_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> McpHealthOut:
    _require_admin(context)
    server = await get_mcp_server(db, server_id)
    await _ensure_execution_allowed(db, server)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    result = await check_mcp_server_health(
        db,
        server=server,
        runtime=runtime,
        secret_store=request.app.state.secret_store,
        settings=request.app.state.settings,
        actor_type="user",
        actor_id=context.user.id,
    )
    await db.commit()
    return McpHealthOut.model_validate(result)


@router.get("/{server_id}/tools", response_model=list[dict[str, object]])
async def get_mcp_server_tools(
    server_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    _require_admin(context)
    server = await get_mcp_server(db, server_id)
    await _ensure_execution_allowed(db, server)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    tools = await list_mcp_tools(
        server=server,
        runtime=runtime,
        secret_store=request.app.state.secret_store,
        settings=request.app.state.settings,
    )
    await write_audit_log(
        db,
        action="mcp.tools_list",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=server.engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={"tool_count": len(tools)},
        ip=client_ip(request),
    )
    await db.commit()
    return [dict(item) for item in tools]
