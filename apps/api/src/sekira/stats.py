"""LLM statistics and company coverage queries for Phase 1."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import (
    ACTIVE_RUN_STATUSES,
    KILLCHAIN_EVENT_STATUS_VALUES,
    RUN_STATUS_VALUES,
    RunStatus,
)
from sekira_core.killchain import (
    STAGE_DEFINITIONS,
    KillChainStage,
    definition_for_stage,
    tactic_for_stage,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.models import (
    AgentRun,
    Company,
    Finding,
    KillchainEvent,
    LlmCall,
    MetricDaily,
    Objective,
    TargetAsset,
)

COVERED_ASSET_STATUSES: frozenset[str] = frozenset({"finding", "clean", "not_applicable"})


@dataclass(frozen=True, slots=True)
class StatsFilters:
    date_from: datetime | None = None
    date_to: datetime | None = None
    company_id: uuid.UUID | None = None
    stage: KillChainStage | None = None
    tactic: str | None = None
    model: str | None = None
    role: str | None = None
    profile_id: uuid.UUID | None = None


def _llm_conditions(engagement_id: uuid.UUID, filters: StatsFilters) -> list[Any]:
    conditions: list[Any] = [LlmCall.engagement_id == engagement_id]
    if filters.date_from is not None:
        conditions.append(LlmCall.created_at >= filters.date_from)
    if filters.date_to is not None:
        conditions.append(LlmCall.created_at <= filters.date_to)
    if filters.company_id is not None:
        conditions.append(Objective.company_id == filters.company_id)
    if filters.stage is not None:
        conditions.append(
            func.coalesce(AgentRun.stage, Objective.target_stage) == filters.stage.value
        )
    if filters.tactic is not None:
        conditions.append(Objective.attack_tactic == filters.tactic)
    if filters.model is not None:
        conditions.append(LlmCall.model == filters.model)
    if filters.role is not None:
        conditions.append(LlmCall.role == filters.role)
    if filters.profile_id is not None:
        conditions.append(LlmCall.profile_id == filters.profile_id)
    return conditions


def _base_llm_select(*columns: Any) -> Any:
    selected = columns or (LlmCall,)
    return (
        select(*selected)
        .select_from(LlmCall)
        .outerjoin(AgentRun, AgentRun.id == LlmCall.run_id)
        .outerjoin(Objective, Objective.id == AgentRun.objective_id)
    )


def _aggregate_columns() -> tuple[Any, ...]:
    return (
        func.count(LlmCall.id).label("request_count"),
        func.count(LlmCall.id).filter(LlmCall.status == "success").label("successes"),
        func.count(LlmCall.id)
        .filter(LlmCall.status.in_(["error", "timeout", "budget_exhausted"]))
        .label("failures"),
        func.count(LlmCall.id).filter(LlmCall.is_fallback.is_(True)).label("fallbacks"),
        func.coalesce(func.sum(LlmCall.request_tokens), 0).label("input_tokens"),
        func.coalesce(func.sum(LlmCall.response_tokens), 0).label("output_tokens"),
        func.coalesce(func.sum(LlmCall.cache_tokens), 0).label("cache_tokens"),
        func.coalesce(func.sum(LlmCall.cost_usd), 0.0).label("cost_usd"),
        func.coalesce(func.avg(LlmCall.latency_ms), 0.0).label("avg_latency_ms"),
        func.percentile_cont(0.5).within_group(LlmCall.latency_ms.asc()).label("p50_latency_ms"),
        func.percentile_cont(0.95).within_group(LlmCall.latency_ms.asc()).label("p95_latency_ms"),
        func.coalesce(func.avg(LlmCall.first_token_ms), 0.0).label("avg_first_token_ms"),
        func.percentile_cont(0.5)
        .within_group(LlmCall.first_token_ms.asc())
        .label("p50_first_token_ms"),
        func.percentile_cont(0.95)
        .within_group(LlmCall.first_token_ms.asc())
        .label("p95_first_token_ms"),
    )


def _row_to_metrics(row: Any) -> dict[str, Any]:
    mapping = row._mapping if hasattr(row, "_mapping") else row
    data = dict(mapping)
    request_count = int(data.get("request_count") or 0)
    successes = int(data.get("successes") or 0)
    failures = int(data.get("failures") or 0)
    fallbacks = int(data.get("fallbacks") or 0)
    input_tokens = int(data.get("input_tokens") or 0)
    output_tokens = int(data.get("output_tokens") or 0)
    cache_tokens = int(data.get("cache_tokens") or 0)
    cost_usd = float(data.get("cost_usd") or 0.0)
    return {
        "request_count": request_count,
        "successes": successes,
        "failures": failures,
        "fallbacks": fallbacks,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_tokens": cache_tokens,
        "total_tokens": input_tokens + output_tokens,
        "cost_usd": round(cost_usd, 8),
        "avg_latency_ms": round(float(data.get("avg_latency_ms") or 0.0), 2),
        "p50_latency_ms": round(float(data.get("p50_latency_ms") or 0.0), 2),
        "p95_latency_ms": round(float(data.get("p95_latency_ms") or 0.0), 2),
        "avg_first_token_ms": round(float(data.get("avg_first_token_ms") or 0.0), 2),
        "p50_first_token_ms": round(float(data.get("p50_first_token_ms") or 0.0), 2),
        "p95_first_token_ms": round(float(data.get("p95_first_token_ms") or 0.0), 2),
        "error_rate": round(failures / request_count, 4) if request_count else 0.0,
        "retry_rate": round(fallbacks / request_count, 4) if request_count else 0.0,
        "success_rate": round(successes / request_count, 4) if request_count else 0.0,
    }


async def llm_statistics(
    db: AsyncSession, engagement_id: uuid.UUID, filters: StatsFilters
) -> dict[str, Any]:
    """Aggregate LLM calls, per-model/per-role breakdowns, run stats, daily rollup."""

    conditions = _llm_conditions(engagement_id, filters)
    aggregates = _aggregate_columns()

    totals_row = (await db.execute(_base_llm_select(*aggregates).where(*conditions))).first()
    totals = _row_to_metrics(totals_row) if totals_row is not None else _row_to_metrics({})

    model_rows = (
        await db.execute(
            _base_llm_select(LlmCall.model, LlmCall.provider, *aggregates)
            .where(*conditions)
            .group_by(LlmCall.model, LlmCall.provider)
            .order_by(func.count(LlmCall.id).desc(), LlmCall.model.asc())
        )
    ).all()
    by_model = [
        {
            "model": row.model,
            "provider": row.provider,
            **_row_to_metrics(row),
        }
        for row in model_rows
    ]

    role_rows = (
        await db.execute(
            _base_llm_select(LlmCall.role, *aggregates)
            .where(*conditions)
            .group_by(LlmCall.role)
            .order_by(LlmCall.role.asc())
        )
    ).all()
    by_role = [{"role": row.role, **_row_to_metrics(row)} for row in role_rows]

    runs = await _run_statistics(db, engagement_id, filters)
    daily = await _daily_statistics(db, engagement_id, filters)
    return {
        "totals": totals,
        "by_model": by_model,
        "by_role": by_role,
        "runs": runs,
        "daily": daily,
    }


async def _run_statistics(
    db: AsyncSession, engagement_id: uuid.UUID, filters: StatsFilters
) -> dict[str, Any]:
    statement = (
        select(AgentRun.status, AgentRun.usage, AgentRun.started_at, AgentRun.ended_at)
        .select_from(AgentRun)
        .outerjoin(Objective, Objective.id == AgentRun.objective_id)
        .where(AgentRun.engagement_id == engagement_id)
    )
    if filters.date_from is not None:
        statement = statement.where(AgentRun.created_at >= filters.date_from)
    if filters.date_to is not None:
        statement = statement.where(AgentRun.created_at <= filters.date_to)
    if filters.company_id is not None:
        statement = statement.where(Objective.company_id == filters.company_id)
    if filters.stage is not None:
        statement = statement.where(
            func.coalesce(AgentRun.stage, Objective.target_stage) == filters.stage.value
        )
    if filters.tactic is not None:
        statement = statement.where(Objective.attack_tactic == filters.tactic)
    rows = (await db.execute(statement)).all()

    by_status = {status: 0 for status in RUN_STATUS_VALUES}
    tool_calls_total = 0
    iterations_total = 0
    llm_calls_total = 0
    tokens_total = 0
    cost_total = 0.0
    for status, usage, _started, _ended in rows:
        by_status[status] = by_status.get(status, 0) + 1
        usage = usage or {}
        tool_calls_total += int(usage.get("tool_calls", 0) or 0)
        iterations_total += int(usage.get("iterations", 0) or 0)
        llm_calls_total += int(usage.get("llm_calls", 0) or 0)
        tokens_total += int(usage.get("total_tokens", 0) or 0)
        cost_total += float(usage.get("cost_usd", 0.0) or 0.0)
    total_runs = len(rows)
    active_runs = sum(by_status.get(status.value, 0) for status in ACTIVE_RUN_STATUSES)
    return {
        "total_runs": total_runs,
        "active_runs": active_runs,
        "by_status": by_status,
        "stop_reasons": {
            status.value: by_status.get(status.value, 0)
            for status in (
                RunStatus.COMPLETED,
                RunStatus.FAILED,
                RunStatus.BUDGET_EXHAUSTED,
                RunStatus.CANCELLED,
            )
        },
        "tool_calls_total": tool_calls_total,
        "tool_calls_per_run": round(tool_calls_total / total_runs, 4) if total_runs else 0.0,
        "llm_calls_total": llm_calls_total,
        "avg_iterations": round(iterations_total / total_runs, 4) if total_runs else 0.0,
        "total_tokens": tokens_total,
        "cost_usd": round(cost_total, 8),
    }


async def _daily_statistics(
    db: AsyncSession, engagement_id: uuid.UUID, filters: StatsFilters
) -> list[dict[str, Any]]:
    if filters.role is None:
        statement = (
            select(
                MetricDaily.day,
                func.coalesce(func.sum(MetricDaily.llm_calls), 0).label("llm_calls"),
                func.coalesce(func.sum(MetricDaily.input_tokens), 0).label("input_tokens"),
                func.coalesce(func.sum(MetricDaily.output_tokens), 0).label("output_tokens"),
                func.coalesce(func.sum(MetricDaily.cost_usd), 0.0).label("cost_usd"),
            )
            .where(MetricDaily.engagement_id == engagement_id)
            .group_by(MetricDaily.day)
            .order_by(MetricDaily.day.asc())
        )
        if filters.date_from is not None:
            statement = statement.where(MetricDaily.day >= filters.date_from.date())
        if filters.date_to is not None:
            statement = statement.where(MetricDaily.day <= filters.date_to.date())
        if filters.company_id is not None:
            statement = statement.where(MetricDaily.company_id == filters.company_id)
        if filters.stage is not None:
            statement = statement.where(MetricDaily.stage == filters.stage)
        if filters.tactic is not None:
            statement = statement.where(MetricDaily.tactic == filters.tactic)
        if filters.model is not None:
            statement = statement.where(MetricDaily.model == filters.model)
        if filters.profile_id is not None:
            statement = statement.where(MetricDaily.profile_id == filters.profile_id)
        rows = (await db.execute(statement)).all()
        return [
            {
                "day": row.day.isoformat(),
                "llm_calls": int(row.llm_calls or 0),
                "input_tokens": int(row.input_tokens or 0),
                "output_tokens": int(row.output_tokens or 0),
                "cost_usd": round(float(row.cost_usd or 0.0), 8),
            }
            for row in rows
        ]

    # Role is not a metrics_daily dimension; derive the daily series from
    # llm_calls so role-filtered dashboards remain accurate.
    conditions = _llm_conditions(engagement_id, filters)
    day_expr = func.date(LlmCall.created_at)
    statement = (
        _base_llm_select(
            day_expr.label("day"),
            func.count(LlmCall.id).label("llm_calls"),
            func.coalesce(func.sum(LlmCall.request_tokens), 0).label("input_tokens"),
            func.coalesce(func.sum(LlmCall.response_tokens), 0).label("output_tokens"),
            func.coalesce(func.sum(LlmCall.cost_usd), 0.0).label("cost_usd"),
        )
        .where(*conditions)
        .group_by(day_expr)
        .order_by(day_expr.asc())
    )
    rows = (await db.execute(statement)).all()
    return [
        {
            "day": row.day.isoformat(),
            "llm_calls": int(row.llm_calls or 0),
            "input_tokens": int(row.input_tokens or 0),
            "output_tokens": int(row.output_tokens or 0),
            "cost_usd": round(float(row.cost_usd or 0.0), 8),
        }
        for row in rows
    ]


async def engagement_coverage(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    """Compute company coverage and gap lists from target assets."""

    companies = list(
        (
            await db.execute(
                select(Company)
                .where(Company.engagement_id == engagement_id)
                .order_by(Company.name.asc())
            )
        ).scalars()
    )
    assets = list(
        (
            await db.execute(
                select(TargetAsset)
                .where(TargetAsset.engagement_id == engagement_id)
                .order_by(TargetAsset.value.asc())
            )
        ).scalars()
    )
    by_company: dict[uuid.UUID, list[TargetAsset]] = {}
    for asset in assets:
        by_company.setdefault(asset.company_id, []).append(asset)

    company_rows: list[dict[str, Any]] = []
    total_in_scope = 0
    total_tested = 0
    total_covered = 0
    for company in companies:
        company_assets = by_company.get(company.id, [])
        total = len(company_assets)
        discovered = sum(1 for asset in company_assets if asset.discovered_at is not None)
        tested = sum(1 for asset in company_assets if asset.tested_at is not None)
        covered_ids = {
            asset.id
            for asset in company_assets
            if asset.discovered_at is not None
            and asset.tested_at is not None
            and asset.status in COVERED_ASSET_STATUSES
        }
        covered = len(covered_ids)
        total_in_scope += total
        total_tested += tested
        total_covered += covered
        gaps = [
            {
                "id": str(asset.id),
                "kind": asset.kind,
                "value": asset.value,
                "status": asset.status,
                "discovered": asset.discovered_at is not None,
                "tested": asset.tested_at is not None,
            }
            for asset in company_assets
            if asset.id not in covered_ids
        ]
        company_rows.append(
            {
                "company_id": str(company.id),
                "company_name": company.name,
                "total_assets": total,
                "discovered_assets": discovered,
                "tested_assets": tested,
                "covered_assets": covered,
                "coverage_pct": round(100.0 * covered / total, 1) if total else 0.0,
                "gaps": gaps,
            }
        )
    return {
        "companies": company_rows,
        "totals": {
            "total_assets": total_in_scope,
            "tested_assets": total_tested,
            "covered_assets": total_covered,
            "coverage_pct": (
                round(100.0 * total_covered / total_in_scope, 1) if total_in_scope else 0.0
            ),
        },
    }


def objective_tactic_default(stage: KillChainStage) -> str:
    """Small helper used by routes/tests to derive the canonical tactic."""

    return tactic_for_stage(stage)


async def killchain_coverage(db: AsyncSession, engagement_id: uuid.UUID) -> list[dict[str, Any]]:
    """Return the 14 canonical stages with objective and event coverage."""

    objective_rows = (
        await db.execute(
            select(Objective.target_stage, func.count(Objective.id))
            .where(Objective.engagement_id == engagement_id)
            .group_by(Objective.target_stage)
        )
    ).all()
    objective_counts = {
        (stage.value if hasattr(stage, "value") else str(stage)): int(count)
        for stage, count in objective_rows
    }
    event_rows = (
        await db.execute(
            select(
                KillchainEvent.to_stage,
                KillchainEvent.status,
                func.count(KillchainEvent.id),
                func.max(KillchainEvent.created_at),
            )
            .where(KillchainEvent.engagement_id == engagement_id)
            .group_by(KillchainEvent.to_stage, KillchainEvent.status)
        )
    ).all()
    status_counts: dict[str, dict[str, int]] = {}
    latest_event_at: dict[str, Any] = {}
    for stage, status, count, latest in event_rows:
        stage_value = stage.value if hasattr(stage, "value") else str(stage)
        bucket = status_counts.setdefault(
            stage_value, {value: 0 for value in KILLCHAIN_EVENT_STATUS_VALUES}
        )
        bucket[status] = int(count)
        if latest is not None:
            current = latest_event_at.get(stage_value)
            if current is None or latest > current:
                latest_event_at[stage_value] = latest
    return [
        {
            "order": definition.order,
            "stage": definition.stage.value,
            "tactic": definition.tactic,
            "tactic_name": definition.tactic_name,
            "requires_critical_approval": definition.requires_critical_approval,
            "objective_count": objective_counts.get(definition.stage.value, 0),
            "event_count": sum(status_counts.get(definition.stage.value, {}).values()),
            "succeeded": status_counts.get(definition.stage.value, {}).get("succeeded", 0),
            "failed": status_counts.get(definition.stage.value, {}).get("failed", 0),
            "planned": status_counts.get(definition.stage.value, {}).get("planned", 0),
            "running": status_counts.get(definition.stage.value, {}).get("running", 0),
            "blocked": status_counts.get(definition.stage.value, {}).get("blocked", 0),
            "skipped": status_counts.get(definition.stage.value, {}).get("skipped", 0),
            "latest_event_at": latest_event_at.get(definition.stage.value),
        }
        for definition in STAGE_DEFINITIONS
    ]


async def attack_coverage(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    """Return tactic/technique objective counts derived from objective metadata."""

    rows = (
        await db.execute(
            select(
                Objective.target_stage,
                Objective.attack_tactic,
                Objective.attack_technique,
                func.count(Objective.id),
            )
            .where(Objective.engagement_id == engagement_id)
            .group_by(
                Objective.target_stage,
                Objective.attack_tactic,
                Objective.attack_technique,
            )
        )
    ).all()
    tactic_counts: dict[str, dict[str, Any]] = {}
    technique_counts: dict[tuple[str, str], int] = {}
    for stage, tactic, technique, count in rows:
        stage_value = stage.value if hasattr(stage, "value") else str(stage)
        definition = definition_for_stage(stage_value)
        tactic_entry = tactic_counts.setdefault(
            tactic,
            {
                "tactic": tactic,
                "tactic_name": definition.tactic_name,
                "objective_count": 0,
            },
        )
        tactic_entry["objective_count"] += int(count)
        if technique:
            key = (tactic, technique)
            technique_counts[key] = technique_counts.get(key, 0) + int(count)
    return {
        "tactics": sorted(tactic_counts.values(), key=lambda item: item["tactic"]),
        "techniques": [
            {"tactic": tactic, "technique": technique, "objective_count": count}
            for (tactic, technique), count in sorted(technique_counts.items())
        ],
    }


async def attack_matrix(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    """Build the full ATT&CK coverage matrix from objectives/events/findings.

    ``techniques`` includes every bundled catalog technique, including
    ``not_tested`` rows, so the SPA can render a complete matrix rather than
    only techniques that already have activity.
    """

    objective_rows = (
        await db.execute(
            select(
                Objective.attack_tactic,
                Objective.attack_technique,
                func.count(Objective.id),
            )
            .where(Objective.engagement_id == engagement_id)
            .group_by(Objective.attack_tactic, Objective.attack_technique)
        )
    ).all()
    objective_counts: dict[tuple[str, str], int] = {}
    for tactic, technique, count in objective_rows:
        if technique:
            objective_counts[(tactic, technique)] = int(count)

    event_rows = (
        await db.execute(
            select(
                KillchainEvent.tactic,
                KillchainEvent.technique,
                KillchainEvent.status,
                func.count(KillchainEvent.id),
            )
            .where(
                KillchainEvent.engagement_id == engagement_id,
                KillchainEvent.technique.is_not(None),
            )
            .group_by(KillchainEvent.tactic, KillchainEvent.technique, KillchainEvent.status)
        )
    ).all()
    event_counts: dict[tuple[str, str], dict[str, int]] = {}
    for tactic, technique, status, count in event_rows:
        if not technique:
            continue
        bucket = event_counts.setdefault(
            (tactic, technique), {value: 0 for value in KILLCHAIN_EVENT_STATUS_VALUES}
        )
        bucket[status] = int(count)

    finding_rows = (
        await db.execute(
            select(
                Finding.attack_tactic,
                Finding.attack_technique,
                Finding.status,
                func.count(Finding.id),
            )
            .where(
                Finding.engagement_id == engagement_id,
                Finding.attack_technique.is_not(None),
            )
            .group_by(Finding.attack_tactic, Finding.attack_technique, Finding.status)
        )
    ).all()
    finding_counts: dict[tuple[str, str], dict[str, int]] = {}
    for tactic, technique, status, count in finding_rows:
        if not tactic or not technique:
            continue
        bucket = finding_counts.setdefault((tactic, technique), {})
        bucket[status] = int(count)

    catalog = load_attack_catalog()
    by_tactic: dict[str, list[dict[str, Any]]] = {}
    for item in catalog.techniques:
        statuses = event_counts.get((item.tactic, item.technique), {})
        findings = finding_counts.get((item.tactic, item.technique), {})
        succeeded = statuses.get("succeeded", 0) + findings.get("confirmed", 0)
        failed = statuses.get("failed", 0)
        running = statuses.get("running", 0)
        blocked = statuses.get("blocked", 0)
        skipped = statuses.get("skipped", 0)
        planned = statuses.get("planned", 0)
        tested = succeeded + failed + running + blocked + skipped
        by_tactic.setdefault(item.tactic, []).append(
            {
                "tactic": item.tactic,
                "technique": item.technique,
                "name": item.name,
                "parent": item.parent,
                "url": item.url,
                "objective_count": objective_counts.get((item.tactic, item.technique), 0),
                "finding_count": sum(findings.values()),
                "planned": planned,
                "running": running,
                "succeeded": succeeded,
                "failed": failed,
                "blocked": blocked,
                "skipped": skipped,
                "tested": tested,
                "not_tested": tested == 0,
            }
        )

    tactics: list[dict[str, Any]] = []
    for definition in STAGE_DEFINITIONS:
        techniques = sorted(
            by_tactic.get(definition.tactic, []),
            key=lambda item: str(item["technique"]),
        )
        tactics.append(
            {
                "order": definition.order,
                "stage": definition.stage.value,
                "tactic": definition.tactic,
                "tactic_name": definition.tactic_name,
                "requires_critical_approval": definition.requires_critical_approval,
                "technique_count": len(techniques),
                "tested_count": sum(1 for item in techniques if int(item["tested"]) > 0),
                "succeeded": sum(int(item["succeeded"]) for item in techniques),
                "failed": sum(int(item["failed"]) for item in techniques),
                "objective_count": sum(int(item["objective_count"]) for item in techniques),
                "techniques": techniques,
            }
        )
    return {
        "tactics": tactics,
        "totals": {
            "techniques": sum(int(item["technique_count"]) for item in tactics),
            "tested": sum(int(item["tested_count"]) for item in tactics),
            "succeeded": sum(int(item["succeeded"]) for item in tactics),
            "failed": sum(int(item["failed"]) for item in tactics),
        },
    }
