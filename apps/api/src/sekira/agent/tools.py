"""Read-only internal tools available to the Phase 1 planner-executor loop.

Every handler only reads control-plane data. Tool arguments are validated with
strict Pydantic models (unknown keys are rejected), and the runtime records the
call in ``tool_calls`` plus SSE ``tool.call``/``tool.result`` events before and
after execution.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sekira_core.catalog import load_attack_catalog
from sekira_core.killchain import definition_for_stage
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.models import Company, Objective, ScopeRule, TargetAsset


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


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Run-scoped identifiers needed by read-only handlers."""

    engagement_id: uuid.UUID
    run_id: uuid.UUID
    objective: Objective


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    args_model: type[BaseModel]
    handler: Callable[[AsyncSession, ToolContext, Any], Awaitable[dict[str, Any]]]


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
