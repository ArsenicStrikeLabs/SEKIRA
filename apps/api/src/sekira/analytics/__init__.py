"""Derived ADR-0008 read models: attack paths, heatmap, Sankey flow, metrics."""

from __future__ import annotations

import itertools
import uuid
from typing import Any

from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import GraphLifecycleStatus
from sekira_core.killchain import STAGE_DEFINITIONS, definition_for_stage
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.graph import find_paths
from sekira.models import (
    AgentDecision,
    Finding,
    GraphEdge,
    GraphNode,
    KillchainEvent,
    Objective,
)


async def attack_path_dag(
    db: AsyncSession, engagement_id: uuid.UUID, *, settings: Any = None
) -> dict[str, Any]:
    """Build an attack-path DAG from LAG nodes marked targeted/compromised."""

    allowed_statuses = {
        GraphLifecycleStatus.TARGETED.value,
        GraphLifecycleStatus.COMPROMISED.value,
    }
    nodes = list(
        (
            await db.execute(
                select(GraphNode)
                .where(
                    GraphNode.engagement_id == engagement_id,
                    GraphNode.lifecycle_status.in_(allowed_statuses),
                    GraphNode.scope_status != "out_of_scope",
                )
                .order_by(GraphNode.first_seen.asc(), GraphNode.id.asc())
            )
        ).scalars()
    )
    node_ids = {node.id for node in nodes}
    edges = list(
        (
            await db.execute(
                select(GraphEdge)
                .where(
                    GraphEdge.engagement_id == engagement_id,
                    GraphEdge.status != "stale",
                    GraphEdge.scope_status != "out_of_scope",
                    GraphEdge.src_node_id.in_(node_ids),
                    GraphEdge.dst_node_id.in_(node_ids),
                )
                .order_by(GraphEdge.first_seen.asc(), GraphEdge.id.asc())
            )
        ).scalars()
    )
    paths = await find_paths(db, engagement_id=engagement_id, settings=settings, limit=100)
    out_degree: dict[uuid.UUID, int] = {}
    for edge in edges:
        out_degree[edge.src_node_id] = out_degree.get(edge.src_node_id, 0) + 1
    dead_end_ids = [str(node.id) for node in nodes if out_degree.get(node.id, 0) == 0]
    return {
        "nodes": [
            {
                "id": str(node.id),
                "kind": node.kind,
                "label": node.label,
                "lifecycle_status": node.lifecycle_status,
                "confidence": node.confidence,
                "company_id": str(node.company_id) if node.company_id else None,
                "properties": node.properties or {},
            }
            for node in nodes
        ],
        "edges": [
            {
                "id": str(edge.id),
                "src_node_id": str(edge.src_node_id),
                "dst_node_id": str(edge.dst_node_id),
                "kind": edge.kind,
                "status": edge.status,
                "confidence": edge.confidence,
                "properties": edge.properties or {},
            }
            for edge in edges
        ],
        "paths": paths,
        "dead_end_node_ids": dead_end_ids,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "paths": len(paths),
            "dead_ends": len(dead_end_ids),
        },
    }


async def attack_heatmap(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    """Build a full ATT&CK heatmap with execution outcomes per technique."""

    catalog = load_attack_catalog()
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
    objective_counts: dict[str, int] = {}
    for _tactic, technique, count in objective_rows:
        if technique:
            objective_counts[technique] = objective_counts.get(technique, 0) + int(count)
    finding_rows = (
        await db.execute(
            select(Finding.attack_technique, func.count(Finding.id))
            .where(
                Finding.engagement_id == engagement_id,
                Finding.attack_technique.is_not(None),
            )
            .group_by(Finding.attack_technique)
        )
    ).all()
    finding_counts = {str(technique): int(count) for technique, count in finding_rows if technique}
    event_rows = (
        await db.execute(
            select(KillchainEvent.technique, KillchainEvent.status, func.count(KillchainEvent.id))
            .where(
                KillchainEvent.engagement_id == engagement_id,
                KillchainEvent.technique.is_not(None),
            )
            .group_by(KillchainEvent.technique, KillchainEvent.status)
        )
    ).all()
    decision_rows = (
        await db.execute(
            select(AgentDecision.technique, AgentDecision.outcome, func.count(AgentDecision.id))
            .where(
                AgentDecision.engagement_id == engagement_id,
                AgentDecision.technique.is_not(None),
            )
            .group_by(AgentDecision.technique, AgentDecision.outcome)
        )
    ).all()
    outcomes: dict[str, dict[str, int]] = {}
    for technique, status, count in event_rows:
        if not technique:
            continue
        bucket = outcomes.setdefault(technique, {"success": 0, "failed": 0, "blocked": 0})
        if status == "succeeded":
            bucket["success"] += int(count)
        elif status == "failed":
            bucket["failed"] += int(count)
        elif status == "blocked":
            bucket["blocked"] += int(count)
    for technique, outcome, count in decision_rows:
        if not technique:
            continue
        bucket = outcomes.setdefault(technique, {"success": 0, "failed": 0, "blocked": 0})
        if outcome == "success":
            bucket["success"] += int(count)
        elif outcome == "error":
            bucket["failed"] += int(count)
        elif outcome in {"denied", "blocked"}:
            bucket["blocked"] += int(count)
    techniques_by_tactic: dict[str, list[dict[str, Any]]] = {}
    for item in catalog.techniques:
        bucket = outcomes.get(item.technique, {"success": 0, "failed": 0, "blocked": 0})
        tested = bool(
            bucket["success"] + bucket["failed"] + bucket["blocked"]
            or objective_counts.get(item.technique, 0)
            or finding_counts.get(item.technique, 0)
        )
        techniques_by_tactic.setdefault(item.tactic, []).append(
            {
                "tactic": item.tactic,
                "technique": item.technique,
                "name": item.name,
                "outcomes": {**bucket, "untested": 0 if tested else 1},
                "tested": tested,
                "untested": not tested,
                "objective_count": objective_counts.get(item.technique, 0),
                "finding_count": finding_counts.get(item.technique, 0),
            }
        )
    tactics: list[dict[str, Any]] = []
    for definition in STAGE_DEFINITIONS:
        items = techniques_by_tactic.get(definition.tactic, [])
        tactics.append(
            {
                "order": definition.order,
                "stage": definition.stage.value,
                "tactic": definition.tactic,
                "tactic_name": definition.tactic_name,
                "techniques": items,
                "totals": {
                    "techniques": len(items),
                    "tested": sum(1 for item in items if item["tested"]),
                    "success": sum(item["outcomes"]["success"] for item in items),
                    "failed": sum(item["outcomes"]["failed"] for item in items),
                    "blocked": sum(item["outcomes"]["blocked"] for item in items),
                },
            }
        )
    return {
        "tactics": tactics,
        "totals": {
            "techniques": len(catalog.techniques),
            "tested": sum(
                1 for items in techniques_by_tactic.values() for item in items if item["tested"]
            ),
            "success": sum(bucket["success"] for bucket in outcomes.values()),
            "failed": sum(bucket["failed"] for bucket in outcomes.values()),
            "blocked": sum(bucket["blocked"] for bucket in outcomes.values()),
        },
    }


async def killchain_flow(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    """Aggregate kill-chain transition flow and decision outcomes per stage."""

    rows = (
        await db.execute(
            select(
                KillchainEvent.from_stage,
                KillchainEvent.to_stage,
                KillchainEvent.status,
                func.count(KillchainEvent.id),
            )
            .where(KillchainEvent.engagement_id == engagement_id)
            .group_by(KillchainEvent.from_stage, KillchainEvent.to_stage, KillchainEvent.status)
        )
    ).all()
    links_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for from_stage, to_stage, status, count in rows:
        source = from_stage.value if hasattr(from_stage, "value") else str(from_stage)
        target = to_stage.value if hasattr(to_stage, "value") else str(to_stage)
        link = links_by_key.setdefault(
            (source, target),
            {
                "source": source,
                "target": target,
                "count": 0,
                "succeeded": 0,
                "failed": 0,
                "blocked": 0,
                "planned": 0,
                "running": 0,
                "skipped": 0,
            },
        )
        link["count"] += int(count)
        if status in link:
            link[status] += int(count)
    outgoing_totals: dict[str, int] = {}
    for link in links_by_key.values():
        outgoing_totals[link["source"]] = outgoing_totals.get(link["source"], 0) + int(
            link["count"]
        )
    for link in links_by_key.values():
        total = outgoing_totals.get(link["source"], 0)
        link["probability"] = round(int(link["count"]) / total, 4) if total else 0.0
    decision_rows = (
        await db.execute(
            select(AgentDecision.stage, AgentDecision.outcome, func.count(AgentDecision.id))
            .where(AgentDecision.engagement_id == engagement_id)
            .group_by(AgentDecision.stage, AgentDecision.outcome)
        )
    ).all()
    decision_outcomes: dict[str, dict[str, int]] = {}
    for stage, outcome, count in decision_rows:
        stage_value = stage.value if hasattr(stage, "value") else str(stage) if stage else "unknown"
        bucket = decision_outcomes.setdefault(stage_value, {})
        key = outcome or "unknown"
        bucket[key] = bucket.get(key, 0) + int(count)
    return {
        "nodes": [
            {
                "order": definition.order,
                "stage": definition.stage.value,
                "tactic": definition.tactic,
                "tactic_name": definition.tactic_name,
                "requires_critical_approval": definition.requires_critical_approval,
            }
            for definition in STAGE_DEFINITIONS
        ],
        "links": sorted(links_by_key.values(), key=lambda item: (item["source"], item["target"])),
        "decision_outcomes": [
            {"stage": stage, "outcomes": outcomes}
            for stage, outcomes in sorted(decision_outcomes.items())
        ],
    }


def _average_seconds(deltas: list[float]) -> float | None:
    if not deltas:
        return None
    return round(sum(deltas) / len(deltas), 3)


async def agent_performance_metrics(
    db: AsyncSession, engagement_id: uuid.UUID, *, settings: Any = None
) -> dict[str, Any]:
    """Compute derived agent performance/efficiency metrics."""

    decisions = list(
        (
            await db.execute(
                select(AgentDecision)
                .where(AgentDecision.engagement_id == engagement_id)
                .order_by(AgentDecision.created_at.asc(), AgentDecision.id.asc())
            )
        ).scalars()
    )
    events = list(
        (
            await db.execute(
                select(KillchainEvent)
                .where(KillchainEvent.engagement_id == engagement_id)
                .order_by(KillchainEvent.created_at.asc(), KillchainEvent.id.asc())
            )
        ).scalars()
    )
    technique_counts: dict[str, dict[str, int]] = {}
    for decision in decisions:
        if not decision.technique:
            continue
        bucket = technique_counts.setdefault(
            decision.technique, {"success": 0, "failed": 0, "blocked": 0}
        )
        if decision.outcome == "success":
            bucket["success"] += 1
        elif decision.outcome == "error":
            bucket["failed"] += 1
        elif decision.outcome in {"denied", "blocked"}:
            bucket["blocked"] += 1
    for event in events:
        if not event.technique:
            continue
        bucket = technique_counts.setdefault(
            event.technique, {"success": 0, "failed": 0, "blocked": 0}
        )
        if event.status == "succeeded":
            bucket["success"] += 1
        elif event.status == "failed":
            bucket["failed"] += 1
        elif event.status == "blocked":
            bucket["blocked"] += 1
    tsr: list[dict[str, Any]] = []
    for technique, bucket in sorted(technique_counts.items()):
        total = bucket["success"] + bucket["failed"] + bucket["blocked"]
        tsr.append(
            {
                "technique": technique,
                "success": bucket["success"],
                "failed": bucket["failed"],
                "blocked": bucket["blocked"],
                "total": total,
                "success_rate": round(bucket["success"] / total, 4) if total else None,
            }
        )

    events_by_objective: dict[uuid.UUID, list[KillchainEvent]] = {}
    for event in events:
        key = event.objective_id or uuid.UUID(int=0)
        events_by_objective.setdefault(key, []).append(event)
    ttc_values: list[float] = []
    pivot_values: list[float] = []
    for objective_events in events_by_objective.values():
        if len(objective_events) < 2:
            continue
        first = objective_events[0].created_at
        last = objective_events[-1].created_at
        ttc_values.append(max(0.0, (last - first).total_seconds()))
        for previous, current in itertools.pairwise(objective_events):
            if previous.to_stage != current.to_stage:
                pivot_values.append(
                    max(0.0, (current.created_at - previous.created_at).total_seconds())
                )

    total_decisions = len(decisions)
    dead_end = sum(
        1
        for decision in decisions
        if decision.outcome in {"error", "denied", "blocked"} or decision.reward < 0
    )
    fallback = sum(
        1
        for decision in decisions
        if isinstance(decision.reward_breakdown, dict)
        and float(decision.reward_breakdown.get("repeat_penalty", 0.0) or 0.0) < 0
    )
    total_reward = round(sum(float(decision.reward) for decision in decisions), 6)
    detection_signal_available = any(event.status == "blocked" for event in events) or any(
        decision.outcome == "blocked" for decision in decisions
    )
    successes = sum(item["success"] for item in tsr)
    blocked = sum(item["blocked"] for item in tsr)
    stealth_score = (
        round(successes / (successes + blocked), 4)
        if detection_signal_available and (successes + blocked) > 0
        else None
    )

    tactic_map: dict[str, dict[str, Any]] = {}
    for decision in decisions:
        if not decision.tactic:
            continue
        entry: dict[str, Any] = tactic_map.setdefault(
            decision.tactic,
            {"tactic": decision.tactic, "techniques": set(), "attempts": 0, "successes": 0},
        )
        entry["attempts"] += 1
        if decision.technique:
            entry["techniques"].add(decision.technique)
        if decision.outcome == "success":
            entry["successes"] += 1
    for event in events:
        definition = definition_for_stage(event.to_stage)
        entry = tactic_map.setdefault(
            definition.tactic,
            {"tactic": definition.tactic, "techniques": set(), "attempts": 0, "successes": 0},
        )
        entry["attempts"] += 1
        if event.technique:
            entry["techniques"].add(event.technique)
        if event.status == "succeeded":
            entry["successes"] += 1
    tactic_coverage = [
        {
            "tactic": entry["tactic"],
            "technique_count": len(entry["techniques"]),
            "techniques": sorted(entry["techniques"]),
            "attempts": entry["attempts"],
            "successes": entry["successes"],
        }
        for entry in sorted(tactic_map.values(), key=lambda item: item["tactic"])
    ]
    compromised_assets = int(
        (
            await db.execute(
                select(func.count(GraphNode.id)).where(
                    GraphNode.engagement_id == engagement_id,
                    GraphNode.lifecycle_status == GraphLifecycleStatus.COMPROMISED.value,
                    GraphNode.scope_status != "out_of_scope",
                )
            )
        ).scalar_one()
    )
    paths = await find_paths(db, engagement_id=engagement_id, settings=settings, limit=100)
    max_depth = max((int(path["depth"]) for path in paths), default=0)
    return {
        "technique_success_rate": tsr,
        "overall_success_rate": (
            round(successes / (successes + sum(item["failed"] for item in tsr)), 4)
            if (successes + sum(item["failed"] for item in tsr)) > 0
            else None
        ),
        "time_to_compromise_seconds": _average_seconds(ttc_values),
        "time_to_pivot_seconds": _average_seconds(pivot_values),
        "stealth_evasion_score": stealth_score,
        "detection_signal_available": detection_signal_available,
        "stealth_unavailable_reason": (
            None if detection_signal_available else "no_detection_signal_in_current_telemetry"
        ),
        "tactic_coverage": tactic_coverage,
        "max_attack_path_depth": max_depth,
        "compromised_assets": compromised_assets,
        "total_decisions": total_decisions,
        "dead_end_count": dead_end,
        "dead_end_rate": round(dead_end / total_decisions, 4) if total_decisions else 0.0,
        "fallback_count": fallback,
        "fallback_rate": round(fallback / total_decisions, 4) if total_decisions else 0.0,
        "total_reward": total_reward,
        "average_reward": (round(total_reward / total_decisions, 6) if total_decisions else 0.0),
    }


__all__ = [
    "agent_performance_metrics",
    "attack_heatmap",
    "attack_path_dag",
    "killchain_flow",
]
