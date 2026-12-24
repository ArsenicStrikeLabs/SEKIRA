"""Internal tools available to the planner-executor loop.

Read-only tools and internal workflow tools are exposed without approval,
except where the action itself is approval-gated (for example critical
kill-chain transitions or playbook steps). Sandbox shell, MCP, and real
C2/persistence execution tools are policy-guarded: they run inside isolated
sandbox containers, enforce scope and command policy, and C2/persistence
deployment requires explicit human approval. Every tool call passes through
kill-switch checks and is recorded in ``tool_calls``, the audit log, and SSE
``tool.call``/``tool.result`` events; arguments are validated with strict
Pydantic models (unknown keys rejected).
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import RiskLevel
from sekira_core.killchain import definition_for_stage
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.approvals import consume_approval, create_approval, load_approval
from sekira.artifacts import (
    ObjectStore,
    build_object_store,
    create_artifact,
    decode_artifact_content,
)
from sekira.c2 import (
    create_c2_session,
    execute_c2_command,
    install_persistence,
    load_c2_session,
    normalize_c2_command,
    normalize_c2_persistence_method,
    validate_c2_metadata,
)
from sekira.engagement_gates import (
    engagement_for_activity,
    ensure_engagement_ready_for_execution,
)
from sekira.errors import AppError
from sekira.findings import create_finding, load_finding, update_finding
from sekira.graph import (
    find_paths,
    graph_frontier,
    graph_neighbors,
    graph_subgraph,
    sync_objective_node,
    upsert_edge,
    upsert_node,
)
from sekira.killchain import transition_objective
from sekira.mcp_servers import call_mcp_tool, list_mcp_tools
from sekira.models import (
    AgentRun,
    C2Session,
    Company,
    Engagement,
    Finding,
    McpServer,
    Objective,
    ScopeRule,
    TargetAsset,
)
from sekira.playbooks import load_playbook_by_slug, start_playbook_run
from sekira.redaction import redact_text
from sekira.shell import (
    close_shell_session,
    create_shell_session,
    execute_shell_command,
    load_shell_session,
)
from sekira.skills import load_skill_by_slug, load_skill_version
from sekira.taxonomy import validate_stage_and_tactic
from sekira.traffic import create_traffic_record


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

    command: str | list[str] = Field(
        description=(
            "One allowlisted shell command string (preferred) or argv list; no piping or "
            "shell operators. Keep file paths under /tmp or /workspace (not /dev/null) and "
            "URL-encode values inside URLs."
        )
    )
    session_id: uuid.UUID | None = None
    cwd: str | None = Field(default=None, max_length=512)
    timeout_seconds: float | None = Field(
        default=None,
        gt=0,
        le=3600,
        description=(
            "Optional timeout in seconds; omit to use the server default. "
            "Values above the server shell_max_timeout_seconds (60 by default) are rejected."
        ),
    )
    # Optional explicit destination; network utilities are also parsed from
    # the command itself by the shell policy middleware.
    target: str | None = Field(default=None, max_length=1024)
    # A matching approved approval record authorizes a high-impact executable.
    approval_id: uuid.UUID | None = None


class C2ListSessionsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str | None = Field(default=None, max_length=16)


class C2DeployArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_asset_id: uuid.UUID
    provider: str = Field(default="external", min_length=1, max_length=64)
    action: Literal["plant", "connect"] = "plant"
    protocol: str = Field(default="tcp", max_length=16)
    command: str | list[str] = Field(
        description=(
            "Real external C2/backdoor command to plant or connect (for example an "
            "externally downloaded Sliver server/client or custom tool invocation)."
        )
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
    approval_id: uuid.UUID | None = None


class PersistencePlantArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    c2_session_id: uuid.UUID
    method: str = Field(min_length=1, max_length=64)
    command: str | list[str] = Field(
        description="Real persistence/backdoor deployment command executed in the C2 container."
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
    approval_id: uuid.UUID | None = None


class C2ExecArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    c2_session_id: uuid.UUID
    command: str | list[str] = Field(
        description=(
            "Approved post-exploitation command executed inside the active C2 session "
            "container (for example an external C2 client action, collection, or "
            "controlled impact validation)."
        )
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
    approval_id: uuid.UUID | None = None


class McpListToolsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: uuid.UUID


class McpCallToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: uuid.UUID
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    # Tools marked requires_approval need a matching approved approval record.
    approval_id: uuid.UUID | None = None


class SkillLoadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=64)


class PlaybookRunArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=128)
    inputs: dict[str, Any] = Field(default_factory=dict)
    objective_id: uuid.UUID | None = None


class FindingCreateArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=500)
    severity: str = Field(default="medium", max_length=16)
    status: str = Field(default="open", max_length=24)
    cvss: float | None = Field(default=None, ge=0, le=10)
    category: str | None = Field(default=None, max_length=128)
    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=64)
    killchain_stage: str | None = Field(default=None, max_length=64)
    attack_tactic: str | None = Field(default=None, max_length=16)
    attack_technique: str | None = Field(default=None, max_length=32)
    target_asset_id: uuid.UUID | None = None
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    reproduction_steps: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class FindingUpdateArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: uuid.UUID
    title: str | None = Field(default=None, min_length=1, max_length=500)
    severity: str | None = Field(default=None, max_length=16)
    status: str | None = Field(default=None, max_length=24)
    cvss: float | None = Field(default=None, ge=0, le=10)
    description: str | None = Field(default=None, max_length=16000)
    impact: str | None = Field(default=None, max_length=16000)
    remediation: str | None = Field(default=None, max_length=16000)
    evidence: list[dict[str, Any]] | None = None
    false_positive_reason: str | None = Field(default=None, max_length=4000)


class ArtifactStoreArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str = Field(min_length=1, max_length=8_000_000)


class TrafficRecordArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=16)
    method: str | None = Field(default=None, max_length=16)
    host: str | None = Field(default=None, max_length=253)
    path: str | None = Field(default=None, max_length=4096)
    status_code: int | None = Field(default=None, ge=100, le=599)
    request_size: int = Field(default=0, ge=0)
    response_size: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)
    request_headers: dict[str, Any] = Field(default_factory=dict)
    response_headers: dict[str, Any] = Field(default_factory=dict)
    request_preview: str | None = Field(default=None, max_length=64000)
    response_preview: str | None = Field(default=None, max_length=64000)
    c2_session_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    req_artifact_id: uuid.UUID | None = None
    resp_artifact_id: uuid.UUID | None = None
    pcap_artifact_id: uuid.UUID | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ApprovalRequestArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject_type: str = Field(min_length=1, max_length=64)
    subject_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    target: str | None = Field(default=None, max_length=1024)
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str | None = Field(default=None, max_length=4000)
    impact: str | None = Field(default=None, max_length=4000)
    risk_level: str = Field(default="high", max_length=16)


class KillchainTransitionArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to_stage: str = Field(min_length=1, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=2000)
    approval_id: uuid.UUID | None = None


class ObjectiveProgressArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    progress: float = Field(ge=0.0, le=1.0)
    status: str | None = Field(default=None, max_length=32)


class AttackMapTechniqueArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: str = Field(min_length=1, max_length=64)
    attack_technique: str | None = Field(default=None, max_length=32)


class GraphUpsertNodeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=32)
    label: str | None = Field(default=None, max_length=200)
    key: str | None = Field(default=None, max_length=256)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    company_id: uuid.UUID | None = None
    evidence_artifact_id: uuid.UUID | None = None
    lifecycle_status: str | None = Field(default=None, max_length=24)
    last_verified_at: datetime | None = None
    valid_until: datetime | None = None


class GraphUpsertEdgeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    kind: str = Field(min_length=1, max_length=32)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    evidence_artifact_id: uuid.UUID | None = None
    status: str | None = Field(default=None, max_length=16)
    last_verified_at: datetime | None = None


class GraphFindPathsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_node_id: uuid.UUID | None = None
    objective_node_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    max_depth: int = Field(default=10, ge=1, le=10)
    limit: int = Field(default=20, ge=1, le=100)


class GraphFrontierArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective_id: uuid.UUID | None = None
    limit: int = Field(default=50, ge=1, le=200)


class GraphNeighborsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: uuid.UUID
    depth: int = Field(default=1, ge=1, le=3)
    limit: int = Field(default=100, ge=1, le=200)


class GraphSubgraphArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_ids: list[uuid.UUID] = Field(min_length=1, max_length=20)
    depth: int = Field(default=1, ge=1, le=3)
    limit: int = Field(default=100, ge=1, le=200)


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Run-scoped identifiers and runtime services needed by tool handlers."""

    engagement_id: uuid.UUID
    run_id: uuid.UUID
    objective: Objective
    settings: Any = None
    secret_store: Any = None
    sandbox_runtime: Any = None
    object_store: Any = None


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    args_model: type[BaseModel]
    handler: Callable[[AsyncSession, ToolContext, Any], Awaitable[dict[str, Any]]]
    source: str = "internal"
    # Graph handlers enforce scope on their normalized target subset themselves;
    # skipping the generic argument middleware avoids false positives on node
    # metadata such as resolved IPs or URL paths.
    scope_middleware: bool = True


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
        try:
            session = await load_shell_session(
                db, args.session_id, engagement_id=context.engagement_id
            )
        except AppError as exc:
            if exc.code != "not_found":
                raise
            # A stale/hallucinated session id should not waste an agent turn;
            # run this one command in a fresh ephemeral sandbox session.
            ephemeral = True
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
            approval_id=args.approval_id,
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
                "mode": (session.session_metadata or {}).get("mode", "real"),
                "provider": (session.session_metadata or {}).get("provider"),
                "action": (session.session_metadata or {}).get("action"),
                "command": (session.session_metadata or {}).get("command"),
                "real": True,
            }
            for session in sessions
        ],
        "untrusted": False,
    }


def _approval_required_details(approval: Any) -> dict[str, Any]:
    """Return a bounded approval_required error detail payload."""

    expires = getattr(approval, "expires_at", None)
    return {
        "approval_id": str(approval.id),
        "approval_status": approval.status,
        "expires_at": expires.isoformat() if expires is not None else None,
    }


async def _c2_deploy(db: AsyncSession, context: ToolContext, args: C2DeployArgs) -> dict[str, Any]:
    """Request human approval then plant/connect a real external C2 session."""

    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    asset = await db.get(TargetAsset, args.target_asset_id)
    if asset is None or asset.engagement_id != context.engagement_id:
        raise AppError("not_found", "target asset not found in this engagement", status_code=404)
    argv = normalize_c2_command(args.command)
    metadata = validate_c2_metadata(args.metadata)
    subject_type = "target_asset"
    subject_id = str(asset.id)
    action_name = f"c2.{args.action}"
    scope_arguments = {
        "provider": args.provider,
        "action": args.action,
        "protocol": args.protocol,
        "command": list(argv),
        "metadata": metadata,
    }
    if args.approval_id is None:
        approval = await create_approval(
            db,
            engagement_id=context.engagement_id,
            subject_type=subject_type,
            subject_id=subject_id,
            action=action_name,
            target=asset.value,
            arguments=scope_arguments,
            rationale=(
                f"real C2 {args.action} requires human approval before executing an external "
                "C2/backdoor tool command"
            ),
            impact=(
                "agent may plant/connect C2 and run approval-gated c2.exec / persistence "
                "actions; interactive C2-linked PTY remains operator-only"
            ),
            risk_level=RiskLevel.CRITICAL.value,
            ttl_seconds=context.settings.approval_ttl_seconds,
            requested_by_actor=f"run:{context.run_id}",
        )
        raise AppError(
            "approval_required",
            f"real C2 {args.action} requires human approval",
            status_code=403,
            details=_approval_required_details(approval),
        )
    approval = await load_approval(db, args.approval_id, engagement_id=context.engagement_id)
    await consume_approval(
        db,
        approval=approval,
        subject_type=subject_type,
        subject_id=subject_id,
        action=action_name,
        target=asset.value,
        arguments=scope_arguments,
    )
    session = await create_c2_session(
        db,
        engagement_id=context.engagement_id,
        target_asset_id=asset.id,
        protocol=args.protocol,
        provider=args.provider,
        action=args.action,
        command=list(argv),
        metadata=metadata,
        settings=context.settings,
        runtime=context.sandbox_runtime,
        actor_type="agent",
        actor_id=str(context.run_id),
        approval_id=approval.id,
    )
    return {
        "c2_session_id": str(session.id),
        "status": session.status,
        "provider": args.provider,
        "action": args.action,
        "command": redact_text(" ".join(argv)),
        "operator_manual_only": False,
        "agent_followup_allowed": True,
        "untrusted": False,
    }


async def _persistence_plant(
    db: AsyncSession, context: ToolContext, args: PersistencePlantArgs
) -> dict[str, Any]:
    """Request human approval then deploy real persistence via an active C2 session."""

    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    session = await load_c2_session(db, args.c2_session_id, engagement_id=context.engagement_id)
    if session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    asset = await db.get(TargetAsset, session.target_asset_id)
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    argv = normalize_c2_command(args.command)
    method = normalize_c2_persistence_method(args.method)
    metadata = validate_c2_metadata(args.metadata)
    subject_type = "c2_session"
    subject_id = str(session.id)
    action_name = "persistence.plant"
    scope_arguments = {
        "method": method,
        "command": list(argv),
        "metadata": metadata,
    }
    if args.approval_id is None:
        approval = await create_approval(
            db,
            engagement_id=context.engagement_id,
            subject_type=subject_type,
            subject_id=subject_id,
            action=action_name,
            target=asset.value,
            arguments=scope_arguments,
            rationale=(
                "real persistence/backdoor deployment requires human approval; subsequent "
                "agent post-exploitation actions each remain approval-gated and interactive "
                "PTY sessions remain operator-only"
            ),
            impact="persistence/backdoor planting on the target via the active C2 session",
            risk_level=RiskLevel.CRITICAL.value,
            ttl_seconds=context.settings.approval_ttl_seconds,
            requested_by_actor=f"run:{context.run_id}",
        )
        raise AppError(
            "approval_required",
            "real persistence deployment requires human approval",
            status_code=403,
            details=_approval_required_details(approval),
        )
    approval = await load_approval(db, args.approval_id, engagement_id=context.engagement_id)
    await consume_approval(
        db,
        approval=approval,
        subject_type=subject_type,
        subject_id=subject_id,
        action=action_name,
        target=asset.value,
        arguments=scope_arguments,
    )
    result = await install_persistence(
        db,
        session=session,
        method=method,
        command=list(argv),
        metadata=metadata,
        runtime=context.sandbox_runtime,
        settings=context.settings,
        actor_type="agent",
        actor_id=str(context.run_id),
        approval_id=approval.id,
    )
    return {
        "event_id": result.event.id,
        "c2_session_id": str(session.id),
        "method": method,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "duration_ms": result.duration_ms,
        "approval_id": str(approval.id),
        "operator_manual_only": False,
        "agent_followup_allowed": True,
        "untrusted": True,
    }


async def _c2_exec(db: AsyncSession, context: ToolContext, args: C2ExecArgs) -> dict[str, Any]:
    """Execute an approval-gated post-exploitation command in an active C2 session."""

    if context.settings is None or context.sandbox_runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not available", status_code=503)
    session = await load_c2_session(db, args.c2_session_id, engagement_id=context.engagement_id)
    if session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    asset = await db.get(TargetAsset, session.target_asset_id)
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    argv = normalize_c2_command(args.command)
    metadata = validate_c2_metadata(args.metadata)
    subject_type = "c2_session"
    subject_id = str(session.id)
    action_name = "c2.exec"
    scope_arguments = {
        "command": list(argv),
        "metadata": metadata,
    }
    if args.approval_id is None:
        approval = await create_approval(
            db,
            engagement_id=context.engagement_id,
            subject_type=subject_type,
            subject_id=subject_id,
            action=action_name,
            target=asset.value,
            arguments=scope_arguments,
            rationale=("post-exploitation/C2 command execution requires explicit human approval"),
            impact=(
                "concrete execution inside the active C2 session for collection, "
                "persistence follow-up, or controlled impact validation"
            ),
            risk_level=RiskLevel.CRITICAL.value,
            ttl_seconds=context.settings.approval_ttl_seconds,
            requested_by_actor=f"run:{context.run_id}",
        )
        raise AppError(
            "approval_required",
            "C2 command execution requires human approval",
            status_code=403,
            details=_approval_required_details(approval),
        )
    approval = await load_approval(db, args.approval_id, engagement_id=context.engagement_id)
    await consume_approval(
        db,
        approval=approval,
        subject_type=subject_type,
        subject_id=subject_id,
        action=action_name,
        target=asset.value,
        arguments=scope_arguments,
    )
    result = await execute_c2_command(
        db,
        session=session,
        command=list(argv),
        runtime=context.sandbox_runtime,
        settings=context.settings,
        metadata=metadata,
        actor_type="agent",
        actor_id=str(context.run_id),
        approval_id=approval.id,
    )
    return {
        "event_id": result.event.id,
        "c2_session_id": str(session.id),
        "command": redact_text(" ".join(argv)),
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "duration_ms": result.duration_ms,
        "approval_id": str(approval.id),
        "untrusted": True,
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
        approval_id=args.approval_id,
    )


async def _skill_load(
    db: AsyncSession, _context: ToolContext, args: SkillLoadArgs
) -> dict[str, Any]:
    skill = await load_skill_by_slug(db, args.slug)
    version = await load_skill_version(db, skill.id, args.version)
    return {
        "skill_id": str(skill.id),
        "slug": skill.slug,
        "name": skill.name,
        "risk_level": skill.risk_level,
        "version": version.version,
        "checksum": version.checksum,
        "manifest": version.manifest,
        "content": version.content,
        "untrusted": False,
    }


async def _playbook_run(
    db: AsyncSession, context: ToolContext, args: PlaybookRunArgs
) -> dict[str, Any]:
    if context.settings is None:
        raise AppError("service_unavailable", "settings are not available", status_code=503)
    engagement = await engagement_for_activity(db, context.engagement_id)
    await ensure_engagement_ready_for_execution(db, engagement)
    playbook = await load_playbook_by_slug(db, args.slug)
    objective_id = args.objective_id or context.objective.id
    if objective_id != context.objective.id:
        raise AppError(
            "validation_error",
            "playbook runs are limited to the current objective",
            status_code=422,
        )
    run = await start_playbook_run(
        db,
        playbook=playbook,
        engagement_id=context.engagement_id,
        inputs=args.inputs,
        objective_id=objective_id,
        created_by=None,
        settings=context.settings,
    )
    agent_run = await db.get(AgentRun, context.run_id)
    if agent_run is not None and agent_run.playbook_run_id is None:
        agent_run.playbook_run_id = run.id
    return {
        "playbook_run_id": str(run.id),
        "playbook": playbook.slug,
        "status": run.status,
        "error": run.error,
        "untrusted": False,
    }


async def _finding_create(
    db: AsyncSession, context: ToolContext, args: FindingCreateArgs
) -> dict[str, Any]:
    finding = await create_finding(
        db,
        engagement_id=context.engagement_id,
        title=args.title,
        severity=args.severity,
        status=args.status,
        cvss=args.cvss,
        category=args.category,
        cwe=args.cwe,
        owasp=args.owasp,
        killchain_stage=args.killchain_stage,
        attack_tactic=args.attack_tactic,
        attack_technique=args.attack_technique,
        objective_id=context.objective.id,
        target_asset_id=args.target_asset_id,
        description=args.description,
        impact=args.impact,
        remediation=args.remediation,
        reproduction_steps=args.reproduction_steps,
        evidence=args.evidence,
        source="agent",
    )
    return {
        "finding_id": str(finding.id),
        "node_id": str(finding.node_id) if finding.node_id is not None else None,
        "severity": finding.severity,
        "status": finding.status,
        "untrusted": False,
    }


async def _finding_update(
    db: AsyncSession, context: ToolContext, args: FindingUpdateArgs
) -> dict[str, Any]:
    finding: Finding = await load_finding(db, args.finding_id)
    if finding.engagement_id != context.engagement_id:
        raise AppError("not_found", "finding not found", status_code=404)
    fields = args.model_fields_set
    updated = await update_finding(
        db,
        finding=finding,
        title=args.title,
        severity=args.severity,
        cvss=args.cvss,
        cvss_provided="cvss" in fields,
        status=args.status,
        description=args.description,
        description_provided="description" in fields,
        impact=args.impact,
        impact_provided="impact" in fields,
        remediation=args.remediation,
        remediation_provided="remediation" in fields,
        evidence=args.evidence,
        evidence_provided="evidence" in fields,
        false_positive_reason=args.false_positive_reason,
        false_positive_reason_provided="false_positive_reason" in fields,
        source="agent",
    )
    return {
        "finding_id": str(updated.id),
        "severity": updated.severity,
        "status": updated.status,
        "untrusted": False,
    }


async def _artifact_store(
    db: AsyncSession, context: ToolContext, args: ArtifactStoreArgs
) -> dict[str, Any]:
    if context.settings is None:
        raise AppError("service_unavailable", "artifact store is not available", status_code=503)
    store: ObjectStore = context.object_store or build_object_store(context.settings)
    max_bytes = int(getattr(context.settings, "artifact_max_bytes", 524_288))
    data = decode_artifact_content(args.content_base64, max_bytes=max_bytes)
    artifact = await create_artifact(
        db,
        engagement_id=context.engagement_id,
        filename=args.filename,
        content_type=args.content_type,
        data=data,
        store=store,
        max_bytes=max_bytes,
    )
    return {
        "artifact_id": str(artifact.id),
        "filename": artifact.filename,
        "size_bytes": artifact.size_bytes,
        "sha256": artifact.sha256,
        "untrusted": False,
    }


async def _traffic_record(
    db: AsyncSession, context: ToolContext, args: TrafficRecordArgs
) -> dict[str, Any]:
    if context.settings is None:
        raise AppError("service_unavailable", "settings are not available", status_code=503)
    record = await create_traffic_record(
        db,
        engagement_id=context.engagement_id,
        kind=args.kind,
        method=args.method,
        host=args.host,
        path=args.path,
        status_code=args.status_code,
        request_size=args.request_size,
        response_size=args.response_size,
        duration_ms=args.duration_ms,
        request_headers=args.request_headers,
        response_headers=args.response_headers,
        request_preview=args.request_preview,
        response_preview=args.response_preview,
        run_id=context.run_id,
        c2_session_id=args.c2_session_id,
        finding_id=args.finding_id,
        req_artifact_id=args.req_artifact_id,
        resp_artifact_id=args.resp_artifact_id,
        pcap_artifact_id=args.pcap_artifact_id,
        metadata=args.metadata,
        settings=context.settings,
    )
    return {
        "traffic_id": record.id,
        "kind": record.kind,
        "host": record.host,
        "method": record.method,
        "untrusted": True,
    }


async def _approval_request(
    db: AsyncSession, context: ToolContext, args: ApprovalRequestArgs
) -> dict[str, Any]:
    approval = await create_approval(
        db,
        engagement_id=context.engagement_id,
        subject_type=args.subject_type,
        subject_id=args.subject_id,
        action=args.action,
        target=args.target,
        arguments=args.arguments,
        rationale=args.rationale,
        impact=args.impact,
        risk_level=args.risk_level,
        requested_by_actor=f"run:{context.run_id}",
    )
    return {
        "approval_id": str(approval.id),
        "status": approval.status,
        "expires_at": approval.expires_at.astimezone(UTC).isoformat(),
        "untrusted": False,
    }


async def _killchain_transition(
    db: AsyncSession, context: ToolContext, args: KillchainTransitionArgs
) -> dict[str, Any]:
    objective = context.objective
    previous_stage = objective.target_stage
    event = await transition_objective(
        db,
        objective=objective,
        to_stage=args.to_stage,
        attack_technique=args.attack_technique,
        run_id=context.run_id,
        reason=args.reason,
        approval_id=args.approval_id,
        settings=context.settings,
        actor_type="agent",
        actor_id=str(context.run_id),
    )
    return {
        "objective_id": str(objective.id),
        "killchain_event_id": str(event.id),
        "from_stage": previous_stage.value,
        "to_stage": objective.target_stage.value,
        "tactic": objective.attack_tactic,
        "technique": objective.attack_technique,
        "status": event.status,
        "untrusted": False,
    }


async def _attack_map_technique(
    _db: AsyncSession, _context: ToolContext, args: AttackMapTechniqueArgs
) -> dict[str, Any]:
    stage, tactic, technique = validate_stage_and_tactic(args.stage, None, args.attack_technique)
    definition = definition_for_stage(stage)
    return {
        "stage": stage.value,
        "tactic": tactic,
        "technique": technique,
        "tactic_name": definition.tactic_name,
        "simulation_focus": definition.simulation_focus,
        "requires_critical_approval": definition.requires_critical_approval,
        "untrusted": False,
    }


async def _graph_upsert_node(
    db: AsyncSession, context: ToolContext, args: GraphUpsertNodeArgs
) -> dict[str, Any]:
    properties = dict(args.properties)
    if args.key is not None:
        properties.setdefault("key", args.key)
    if args.kind.strip().lower() == "target" and not properties.get("value"):
        if isinstance(properties.get("asset_value"), str):
            properties["value"] = properties["asset_value"]
        elif isinstance(properties.get("key"), str) and ":" in str(properties["key"]):
            key_prefix, _, key_suffix = str(properties["key"]).partition(":")
            if key_prefix in {"target", "asset"} and key_suffix.strip():
                properties["value"] = key_suffix.strip()
        if not properties.get("value") and isinstance(properties.get("target_asset_id"), str):
            try:
                asset_id = uuid.UUID(str(properties["target_asset_id"]))
            except ValueError:
                asset_id = None
            if asset_id is not None:
                asset = await db.get(TargetAsset, asset_id)
                if asset is not None and asset.engagement_id == context.engagement_id:
                    properties["value"] = asset.value
                    properties.setdefault("asset_id", str(asset.id))
    freshness: dict[str, Any] = {}
    if "last_verified_at" in args.model_fields_set:
        freshness["last_verified_at"] = args.last_verified_at
    if "valid_until" in args.model_fields_set:
        freshness["valid_until"] = args.valid_until
    node = await upsert_node(
        db,
        engagement_id=context.engagement_id,
        kind=args.kind,
        label=args.label,
        properties=properties,
        confidence=args.confidence,
        source="agent",
        company_id=args.company_id,
        evidence_artifact_id=args.evidence_artifact_id,
        lifecycle_status=args.lifecycle_status,
        settings=context.settings,
        enforce_scope=True,
        actor_type="agent",
        actor_id=str(context.run_id),
        **freshness,
    )
    return {
        "node_id": str(node.id),
        "kind": node.kind,
        "key": (node.properties or {}).get("key"),
        "lifecycle_status": node.lifecycle_status,
        "scope_status": node.scope_status,
        "scope_reason": node.scope_reason,
        "untrusted": False,
    }


async def _graph_upsert_edge(
    db: AsyncSession, context: ToolContext, args: GraphUpsertEdgeArgs
) -> dict[str, Any]:
    freshness: dict[str, Any] = {}
    if "last_verified_at" in args.model_fields_set:
        freshness["last_verified_at"] = args.last_verified_at
    edge = await upsert_edge(
        db,
        engagement_id=context.engagement_id,
        src_node_id=args.src_node_id,
        dst_node_id=args.dst_node_id,
        kind=args.kind,
        properties=args.properties,
        confidence=args.confidence,
        source="agent",
        evidence_artifact_id=args.evidence_artifact_id,
        status=args.status,
        settings=context.settings,
        enforce_scope=True,
        actor_type="agent",
        actor_id=str(context.run_id),
        **freshness,
    )
    return {
        "edge_id": str(edge.id),
        "kind": edge.kind,
        "status": edge.status,
        "scope_status": edge.scope_status,
        "scope_reason": edge.scope_reason,
        "src_node_id": str(edge.src_node_id),
        "dst_node_id": str(edge.dst_node_id),
        "untrusted": False,
    }


async def _graph_find_paths(
    db: AsyncSession, context: ToolContext, args: GraphFindPathsArgs
) -> dict[str, Any]:
    paths = await find_paths(
        db,
        engagement_id=context.engagement_id,
        start_node_id=args.start_node_id,
        objective_node_id=args.objective_node_id,
        company_id=args.company_id,
        max_depth=args.max_depth,
        limit=args.limit,
        settings=context.settings,
    )
    return {"count": len(paths), "paths": paths, "untrusted": False}


async def _graph_get_frontier(
    db: AsyncSession, context: ToolContext, args: GraphFrontierArgs
) -> dict[str, Any]:
    result = await graph_frontier(
        db,
        engagement_id=context.engagement_id,
        objective_id=args.objective_id,
        limit=args.limit,
    )
    return {**result, "untrusted": False}


async def _graph_neighbors(
    db: AsyncSession, context: ToolContext, args: GraphNeighborsArgs
) -> dict[str, Any]:
    result = await graph_neighbors(
        db,
        engagement_id=context.engagement_id,
        node_id=args.node_id,
        depth=args.depth,
        limit=args.limit,
    )
    return {**result, "untrusted": False}


async def _graph_subgraph(
    db: AsyncSession, context: ToolContext, args: GraphSubgraphArgs
) -> dict[str, Any]:
    result = await graph_subgraph(
        db,
        engagement_id=context.engagement_id,
        node_ids=list(args.node_ids),
        depth=args.depth,
        limit=args.limit,
    )
    return {**result, "untrusted": False}


async def _objective_update_progress(
    db: AsyncSession, context: ToolContext, args: ObjectiveProgressArgs
) -> dict[str, Any]:
    objective = context.objective
    from sekira.objectives import publish_objective_updated

    if args.status is not None:
        from sekira_core.domain import OBJECTIVE_STATUS_VALUES, ObjectiveStatus

        normalized_status = args.status.strip().lower()
        normalized_status = {
            "completed": ObjectiveStatus.ACHIEVED.value,
            "done": ObjectiveStatus.ACHIEVED.value,
            "partial": ObjectiveStatus.PARTIALLY_ACHIEVED.value,
            "failed": ObjectiveStatus.NOT_ACHIEVED.value,
        }.get(normalized_status, normalized_status)
        try:
            objective.status = ObjectiveStatus(normalized_status).value
        except ValueError as exc:
            raise AppError(
                "validation_error",
                f"invalid objective status: {args.status!r}",
                status_code=422,
                details={"allowed": list(OBJECTIVE_STATUS_VALUES)},
            ) from exc
    await db.flush()
    await sync_objective_node(db, objective, source="agent")
    await publish_objective_updated(db, objective, progress=args.progress)
    return {
        "objective_id": str(objective.id),
        "status": objective.status,
        "progress": args.progress,
        "untrusted": False,
    }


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
            name="attack.map_technique",
            description=(
                "Validate a kill-chain stage and optional ATT&CK technique, returning the "
                "canonical tactic and simulation focus. Read-only."
            ),
            args_model=AttackMapTechniqueArgs,
            handler=_attack_map_technique,
        ),
        ToolDefinition(
            name="graph.upsert_node",
            description=(
                "Create or refresh an engagement attack-graph node with a stable key, "
                "confidence, provenance, and optional stage/technique metadata. Allowed "
                "kinds and required identity properties: target(value), host(host|hostname|ip), "
                "service(port), vulnerability(finding_id|cve|cwe), credential(type), "
                "access_session(session_id|c2_session_id|shell_session_id), "
                "action(tool_call_id|playbook_step|action), objective(objective_id), "
                "entry_point(asset_id|target). When properties include attack_tactic or "
                "attack_technique, also include killchain_stage. Use host/value/target "
                "properties with the in-scope domain; resolved IP metadata alone is not a "
                "substitute for the hostname."
            ),
            args_model=GraphUpsertNodeArgs,
            handler=_graph_upsert_node,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="graph.upsert_edge",
            description=(
                "Create or refresh a directed attack-graph edge between two engagement nodes."
            ),
            args_model=GraphUpsertEdgeArgs,
            handler=_graph_upsert_edge,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="graph.find_paths",
            description=(
                "Find cycle-free entry-point-to-objective attack paths and return their "
                "confidence scores, stages, and ATT&CK techniques. Read-only."
            ),
            args_model=GraphFindPathsArgs,
            handler=_graph_find_paths,
            source="internal",
        ),
        ToolDefinition(
            name="graph.get_frontier",
            description=(
                "Return a bounded Living Attack Graph frontier (discovered/targeted nodes "
                "and incident non-stale edges) for the current engagement. Read-only."
            ),
            args_model=GraphFrontierArgs,
            handler=_graph_get_frontier,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="graph.neighbors",
            description=(
                "Return a bounded graph neighborhood around one node, with non-stale edges. "
                "Read-only."
            ),
            args_model=GraphNeighborsArgs,
            handler=_graph_neighbors,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="graph.subgraph",
            description=(
                "Return a bounded union subgraph around selected node ids using non-stale, "
                "in-scope nodes/edges. Read-only."
            ),
            args_model=GraphSubgraphArgs,
            handler=_graph_subgraph,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="shell.open_session",
            description=(
                "Open an ephemeral sandbox shell session for this engagement/run, optionally "
                "bound to a target asset. C2-linked shells are operator-only."
            ),
            args_model=ShellOpenSessionArgs,
            handler=_shell_open_session,
            source="shell",
        ),
        ToolDefinition(
            name="shell.exec",
            description=(
                "Execute one allowlisted command in an isolated sandbox container (gVisor). "
                "Omit session_id for one-shot commands; only reuse a session_id returned by "
                "shell.open_session. Targets are scope-guarded, output is redacted, and "
                "every command is audited."
            ),
            args_model=ShellExecArgs,
            handler=_shell_exec,
            source="shell",
        ),
        ToolDefinition(
            name="c2.list_sessions",
            description="List real C2 sessions for the current engagement (read-only).",
            args_model=C2ListSessionsArgs,
            handler=_c2_list_sessions,
            source="c2",
        ),
        ToolDefinition(
            name="c2.deploy",
            description=(
                "With explicit human approval, plant or connect a real external C2/backdoor "
                "command (for example an externally downloaded Sliver or custom tool) inside a "
                "sandbox container. First call without approval_id returns approval_required "
                "with an approval_id; after approval retry with that approval_id. Then use "
                "c2.exec/persistence.plant for approved post-exploitation follow-up."
            ),
            args_model=C2DeployArgs,
            handler=_c2_deploy,
            source="c2",
        ),
        ToolDefinition(
            name="persistence.plant",
            description=(
                "With explicit human approval, deploy real persistence/backdoor inside an "
                "active C2 session container. First call without approval_id returns "
                "approval_required; after approval retry with approval_id. Follow up with "
                "c2.exec for approved execution/collection/impact validation."
            ),
            args_model=PersistencePlantArgs,
            handler=_persistence_plant,
            source="c2",
        ),
        ToolDefinition(
            name="c2.exec",
            description=(
                "With explicit human approval, execute a post-exploitation command inside an "
                "active C2 session container (execution, persistence follow-up, collection, or "
                "controlled impact validation). First call without approval_id returns "
                "approval_required; after approval retry with the matching approval_id."
            ),
            args_model=C2ExecArgs,
            handler=_c2_exec,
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
        ToolDefinition(
            name="skill.load",
            description=(
                "Load one immutable skill version (manifest, checksum, and guidance). "
                "Skills provide guidance only; execution still uses policy-guarded tools."
            ),
            args_model=SkillLoadArgs,
            handler=_skill_load,
            source="skill",
        ),
        ToolDefinition(
            name="playbook.run",
            description=(
                "Start a validated playbook run for the current objective. Approval-gated "
                "steps pause the run as waiting_approval."
            ),
            args_model=PlaybookRunArgs,
            handler=_playbook_run,
            source="playbook",
        ),
        ToolDefinition(
            name="finding.create",
            description=(
                "Record a validated security finding for this engagement with evidence "
                "references and ATT&CK metadata."
            ),
            args_model=FindingCreateArgs,
            handler=_finding_create,
            source="internal",
            # Evidence/description payloads are recorded data, not execution
            # destinations; ownership checks validate linked assets separately.
            scope_middleware=False,
        ),
        ToolDefinition(
            name="finding.update",
            description="Update one finding's status, severity, or evidence in this engagement.",
            args_model=FindingUpdateArgs,
            handler=_finding_update,
            source="internal",
            scope_middleware=False,
        ),
        ToolDefinition(
            name="artifact.store",
            description=(
                "Store bounded base64 evidence in the S3-compatible artifact store and "
                "return its immutable SHA-256 metadata."
            ),
            args_model=ArtifactStoreArgs,
            handler=_artifact_store,
            source="artifact",
        ),
        ToolDefinition(
            name="traffic.record",
            description=(
                "Append one redacted HTTP(S)/DNS/PCAP traffic record for this engagement."
            ),
            args_model=TrafficRecordArgs,
            handler=_traffic_record,
            source="traffic",
        ),
        ToolDefinition(
            name="approval.request",
            description=(
                "Open a human-in-the-loop approval request for a high-impact action. The "
                "approved record is single-use and bound to the exact action."
            ),
            args_model=ApprovalRequestArgs,
            handler=_approval_request,
            source="internal",
        ),
        ToolDefinition(
            name="killchain.transition",
            description=(
                "Advance the current objective's kill-chain stage with validated ATT&CK "
                "metadata, persist a killchain_event, and publish killchain.updated. "
                "Critical stages require an approved approval_id."
            ),
            args_model=KillchainTransitionArgs,
            handler=_killchain_transition,
            source="internal",
        ),
        ToolDefinition(
            name="objective.update_progress",
            description="Report objective progress/status and publish objective.updated.",
            args_model=ObjectiveProgressArgs,
            handler=_objective_update_progress,
            source="internal",
        ),
    )
}


def _compact_property_schema(schema: dict[str, Any]) -> str:
    """Render a prompt-sized type description for one JSON-schema property."""

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        parts = [
            _compact_property_schema(item) for item in schema["anyOf"] if isinstance(item, dict)
        ]
        unique = list(dict.fromkeys(part for part in parts if part))
        return "|".join(unique) if unique else "any"
    if "enum" in schema and isinstance(schema["enum"], list):
        return "|".join(str(value) for value in schema["enum"])[:80]
    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        unique_types = [str(item) for item in schema_type]
        return "|".join(dict.fromkeys(unique_types))
    if schema_type == "array":
        item = schema.get("items")
        item_type = _compact_property_schema(item) if isinstance(item, dict) else "any"
        return f"{item_type}[]"
    if schema_type == "string":
        fmt = schema.get("format")
        if fmt == "uuid":
            return "uuid"
        if fmt == "date-time":
            return "datetime"
        return "string"
    if schema_type == "integer":
        low = schema.get("minimum")
        high = schema.get("maximum")
        if low is not None and high is not None:
            return f"int({low}..{high})"
        return "int"
    if schema_type == "number":
        return "number"
    if schema_type == "boolean":
        return "bool"
    if schema_type == "object":
        return "object"
    return str(schema_type or "any")


def tool_catalog_summary() -> list[dict[str, Any]]:
    """Return a compact prompt-friendly catalog of tools and argument shapes.

    The full Pydantic JSON schema is intentionally compressed to short type
    strings because the executor prompt repeats it on every model call; this
    keeps the stable cached prefix small while preserving every tool contract.
    """

    summary: list[dict[str, Any]] = []
    for tool in TOOLS.values():
        schema = tool.args_model.model_json_schema()
        properties = schema.get("properties", {})
        compact_properties = {
            str(name): _compact_property_schema(value)
            for name, value in properties.items()
            if isinstance(value, dict)
        }
        description = " ".join(tool.description.split())
        summary.append(
            {
                "name": tool.name,
                "description": description[:140],
                "arguments": compact_properties,
                "required": schema.get("required", []),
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
