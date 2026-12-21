"""Internal tools available to the planner-executor loop.

Phase 1 read-only tools remain unchanged. Phase 2 adds sandbox shell, C2
simulator, and MCP tools; every execution tool passes through the policy,
scope guard, kill-switch checks, and audit trail in the service layer. Tool
arguments are validated with strict Pydantic models (unknown keys rejected),
and the runtime records the call in ``tool_calls`` plus SSE
``tool.call``/``tool.result`` events before and after execution.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sekira_core.catalog import load_attack_catalog
from sekira_core.killchain import definition_for_stage
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.c2 import load_c2_session
from sekira.errors import AppError
from sekira.mcp_servers import call_mcp_tool, list_mcp_tools
from sekira.models import (
    C2Session,
    Company,
    Engagement,
    McpServer,
    Objective,
    ScopeRule,
    TargetAsset,
)
from sekira.shell import (
    close_shell_session,
    create_shell_session,
    execute_shell_command,
    load_shell_session,
)


class EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchTechniquesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tactic: str | None = Field(default=None, max_length=16)
    query: str | None = Field(default=None, max_length=128)
    limit: int = Field(default=10, ge=1, le=50)


class GetStageArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: str = Field(min_length=1, max_length=64)


class ShellOpenSessionArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    c2_session_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None


class ShellExecArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str | list[str]
    session_id: uuid.UUID | None = None
    cwd: str | None = Field(default=None, max_length=512)
    timeout_seconds: float | None = Field(default=None, gt=0, le=3600)
    # Optional explicit destination; network utilities are also parsed from
    # the command itself by the shell policy middleware.
    target: str | None = Field(default=None, max_length=1024)


class C2ListSessionsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str | None = Field(default=None, max_length=16)


class C2OpenShellArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    c2_session_id: uuid.UUID


class McpListToolsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: uuid.UUID


class McpCallToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: uuid.UUID
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Run-scoped identifiers and runtime services needed by tool handlers."""

    engagement_id: uuid.UUID
    run_id: uuid.UUID
    objective: Objective
    settings: Any = None
    secret_store: Any = None
    sandbox_runtime: Any = None


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    args_model: type[BaseModel]
    handler: Callable[[AsyncSession, ToolContext, Any], Awaitable[dict[str, Any]]]
    source: str = "internal"


async def _engagement_get_scope(
    db: AsyncSession, context: ToolContext, _args: EmptyArgs
) -> dict[str, Any]:
    companies = list(
        (
            await db.execute(
                select(Company)
                .where(Company.engagement_id == context.engagement_id)
                .order_by(Company.name)
                .limit(100)
            )
        ).scalars()
    )
    assets = list(
        (
            await db.execute(
                select(TargetAsset)
                .where(TargetAsset.engagement_id == context.engagement_id)
                .order_by(TargetAsset.kind, TargetAsset.value)
                .limit(100)
            )
        ).scalars()
    )
    rules = list(
        (
            await db.execute(
                select(ScopeRule)
                .where(ScopeRule.engagement_id == context.engagement_id)
                .order_by(ScopeRule.action, ScopeRule.target_pattern)
                .limit(100)
            )
        ).scalars()
    )
    return {
        "companies": [
            {"id": str(company.id), "name": company.name, "notes": company.notes}
            for company in companies
        ],
        "target_assets": [
            {
                "id": str(asset.id),
                "company_id": str(asset.company_id),
                "kind": asset.kind,
                "value": asset.value,
                "status": asset.status,
                "discovered": asset.discovered_at is not None,
                "tested": asset.tested_at is not None,
            }
            for asset in assets
        ],
        "scope_rules": [
            {
                "id": str(rule.id),
                "action": rule.action,
                "target_pattern": rule.target_pattern,
                "ports": rule.ports,
                "protocols": rule.protocols,
                "note": rule.note,
            }
            for rule in rules
        ],
    }


async def _objective_get(
    _db: AsyncSession, context: ToolContext, _args: EmptyArgs
) -> dict[str, Any]:
    objective = context.objective
    return {
        "id": str(objective.id),
        "title": objective.title,
        "description": objective.description,
        "target_stage": objective.target_stage.value,
        "attack_tactic": objective.attack_tactic,
        "attack_technique": objective.attack_technique,
        "success_criteria": objective.success_criteria,
        "constraints": objective.constraints,
        "risk_level": objective.risk_level,
        "status": objective.status,
    }


async def _attack_search_techniques(
    _db: AsyncSession, _context: ToolContext, args: SearchTechniquesArgs
) -> dict[str, Any]:
    catalog = load_attack_catalog()
    query = (args.query or "").strip().casefold()
    matches = []
    for item in catalog.techniques:
        if args.tactic is not None and item.tactic != args.tactic:
            continue
        if query and query not in item.technique.casefold() and query not in item.name.casefold():
            continue
        matches.append(
            {
                "tactic": item.tactic,
                "technique": item.technique,
                "name": item.name,
                "parent": item.parent,
                "url": item.url,
            }
        )
        if len(matches) >= args.limit:
            break
    return {"count": len(matches), "items": matches}


async def _killchain_get_stage(
    _db: AsyncSession, _context: ToolContext, args: GetStageArgs
) -> dict[str, Any]:
    definition = definition_for_stage(args.stage)
    return {
        "order": definition.order,
        "stage": definition.stage.value,
        "tactic": definition.tactic,
        "tactic_name": definition.tactic_name,
        "simulation_focus": definition.simulation_focus,
        "requires_critical_approval": definition.requires_critical_approval,
    }


async def _shell_open_session(
    db: AsyncSession, context: ToolContext, args: ShellOpenSessionArgs
) -> dict[str, Any]:
    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    session = await create_shell_session(
        db,
        engagement_id=context.engagement_id,
        runtime=context.sandbox_runtime,
        settings=context.settings,
        actor_type="agent",
        actor_id=str(context.run_id),
        mode="agent",
        run_id=context.run_id,
        c2_session_id=args.c2_session_id,
        target_asset_id=args.target_asset_id,
    )
    return {
        "session_id": str(session.id),
        "status": session.status,
        "mode": session.mode,
        "untrusted": False,
    }


async def _shell_exec(
    db: AsyncSession, context: ToolContext, args: ShellExecArgs
) -> dict[str, Any]:
    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    ephemeral = args.session_id is None
    if args.session_id is not None:
        session = await load_shell_session(db, args.session_id, engagement_id=context.engagement_id)
    else:
        session = await create_shell_session(
            db,
            engagement_id=context.engagement_id,
            runtime=context.sandbox_runtime,
            settings=context.settings,
            actor_type="agent",
            actor_id=str(context.run_id),
            mode="agent",
            run_id=context.run_id,
        )
    try:
        execution = await execute_shell_command(
            db,
            session=session,
            runtime=context.sandbox_runtime,
            settings=context.settings,
            command=args.command,
            cwd=args.cwd,
            timeout_seconds=args.timeout_seconds,
            actor_type="agent",
            actor_id=str(context.run_id),
            tool="shell.exec",
        )
        return {
            "session_id": str(session.id),
            "command_log_id": execution.log.id,
            "exit_code": execution.exit_code,
            "stdout": execution.stdout,
            "stderr": execution.stderr,
            "duration_ms": execution.duration_ms,
            "truncated": execution.truncated,
            "untrusted": True,
        }
    finally:
        if ephemeral:
            await close_shell_session(
                db,
                session=session,
                runtime=context.sandbox_runtime,
                actor_type="agent",
                actor_id=str(context.run_id),
                kill=False,
                reason="ephemeral agent shell completed",
            )


async def _c2_list_sessions(
    db: AsyncSession, context: ToolContext, args: C2ListSessionsArgs
) -> dict[str, Any]:
    query = select(C2Session).where(C2Session.engagement_id == context.engagement_id)
    if args.status is not None:
        query = query.where(C2Session.status == args.status)
    sessions = list((await db.execute(query.order_by(C2Session.created_at.desc()))).scalars())
    return {
        "count": len(sessions),
        "sessions": [
            {
                "id": str(session.id),
                "target_asset_id": str(session.target_asset_id),
                "protocol": session.protocol,
                "status": session.status,
                "last_checkin_at": (session.last_checkin_at or session.created_at)
                .astimezone(UTC)
                .isoformat(),
                "label": (session.session_metadata or {}).get("label"),
                "synthetic": True,
            }
            for session in sessions
        ],
        "untrusted": False,
    }


async def _c2_open_shell(
    db: AsyncSession, context: ToolContext, args: C2OpenShellArgs
) -> dict[str, Any]:
    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    c2_session = await load_c2_session(db, args.c2_session_id, engagement_id=context.engagement_id)
    if c2_session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    shell = await create_shell_session(
        db,
        engagement_id=context.engagement_id,
        runtime=context.sandbox_runtime,
        settings=context.settings,
        actor_type="agent",
        actor_id=str(context.run_id),
        mode="agent",
        run_id=context.run_id,
        c2_session_id=c2_session.id,
    )
    return {
        "session_id": str(shell.id),
        "c2_session_id": str(c2_session.id),
        "status": shell.status,
        "untrusted": False,
    }


async def _mcp_list_tools(
    db: AsyncSession, context: ToolContext, args: McpListToolsArgs
) -> dict[str, Any]:
    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    engagement = await db.get(Engagement, context.engagement_id)
    if engagement is not None and engagement.kill_switched_at is not None:
        raise AppError("killswitch_active", "engagement kill switch is active", status_code=409)
    server = (
        await db.execute(select(McpServer).where(McpServer.id == args.server_id))
    ).scalar_one_or_none()
    if server is None:
        raise AppError("not_found", "MCP server not found", status_code=404)
    if server.engagement_id is not None and server.engagement_id != context.engagement_id:
        raise AppError("not_found", "MCP server not found", status_code=404)
    tools = await list_mcp_tools(
        server=server,
        runtime=context.sandbox_runtime,
        secret_store=context.secret_store,
        settings=context.settings,
    )
    return {"server_id": str(server.id), "tools": tools, "untrusted": True}


async def _mcp_call_tool(
    db: AsyncSession, context: ToolContext, args: McpCallToolArgs
) -> dict[str, Any]:
    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    server = (
        await db.execute(select(McpServer).where(McpServer.id == args.server_id))
    ).scalar_one_or_none()
    if server is None:
        raise AppError("not_found", "MCP server not found", status_code=404)
    return await call_mcp_tool(
        db,
        engagement_id=context.engagement_id,
        server=server,
        tool_name=args.tool_name,
        arguments=args.arguments,
        runtime=context.sandbox_runtime,
        secret_store=context.secret_store,
        settings=context.settings,
        actor_type="agent",
        actor_id=str(context.run_id),
    )


TOOLS: dict[str, ToolDefinition] = {
    tool.name: tool
    for tool in (
        ToolDefinition(
            name="engagement.get_scope",
            description=(
                "Return companies, target assets, and allow/deny scope rules for the "
                "current engagement. Read-only."
            ),
            args_model=EmptyArgs,
            handler=_engagement_get_scope,
        ),
        ToolDefinition(
            name="objective.get",
            description="Return the current objective fields and success criteria. Read-only.",
            args_model=EmptyArgs,
            handler=_objective_get,
        ),
        ToolDefinition(
            name="attack.search_techniques",
            description=(
                "Search the bundled MITRE ATT&CK catalog by tactic and/or free-text query. "
                "Read-only."
            ),
            args_model=SearchTechniquesArgs,
            handler=_attack_search_techniques,
        ),
        ToolDefinition(
            name="killchain.get_stage",
            description=(
                "Return metadata for one canonical kill-chain stage (tactic, focus, "
                "approval requirement). Read-only."
            ),
            args_model=GetStageArgs,
            handler=_killchain_get_stage,
        ),
        ToolDefinition(
            name="shell.open_session",
            description=(
                "Open an ephemeral sandbox shell session for this engagement/run, optionally "
                "linked to a simulated C2 session or target asset. Policy-guarded."
            ),
            args_model=ShellOpenSessionArgs,
            handler=_shell_open_session,
            source="shell",
        ),
        ToolDefinition(
            name="shell.exec",
            description=(
                "Execute one allowlisted command in an isolated sandbox container (gVisor). "
                "Targets are scope-guarded, output is redacted, and every command is audited."
            ),
            args_model=ShellExecArgs,
            handler=_shell_exec,
            source="shell",
        ),
        ToolDefinition(
            name="c2.list_sessions",
            description="List simulated C2 sessions for the current engagement.",
            args_model=C2ListSessionsArgs,
            handler=_c2_list_sessions,
            source="c2",
        ),
        ToolDefinition(
            name="c2.open_shell",
            description=(
                "Spawn a policy-guarded sandbox shell linked to an active simulated C2 session."
            ),
            args_model=C2OpenShellArgs,
            handler=_c2_open_shell,
            source="c2",
        ),
        ToolDefinition(
            name="mcp.list_tools",
            description="List tools advertised by a registered MCP server (untrusted metadata).",
            args_model=McpListToolsArgs,
            handler=_mcp_list_tools,
            source="mcp",
        ),
        ToolDefinition(
            name="mcp.call_tool",
            description=(
                "Call one explicitly permitted MCP tool in its sandbox container. "
                "Arguments and targets are validated by the scope guard."
            ),
            args_model=McpCallToolArgs,
            handler=_mcp_call_tool,
            source="mcp",
        ),
    )
}


def tool_catalog_summary() -> list[dict[str, Any]]:
    """Return a prompt-friendly catalog of available tools and argument shapes."""

    summary: list[dict[str, Any]] = []
    for tool in TOOLS.values():
        schema = tool.args_model.model_json_schema()
        summary.append(
            {
                "name": tool.name,
                "description": tool.description,
                "arguments_schema": schema.get("properties", {}),
                "required_arguments": schema.get("required", []),
                "source": tool.source,
            }
        )
    return summary


def validate_tool_arguments(tool: ToolDefinition, arguments: dict[str, Any]) -> BaseModel:
    """Validate arguments strictly; raises ``ValidationError`` on bad input."""

    return tool.args_model.model_validate(arguments)


__all__ = [
    "TOOLS",
    "EmptyArgs",
    "ToolContext",
    "ToolDefinition",
    "ValidationError",
    "tool_catalog_summary",
    "validate_tool_arguments",
]
