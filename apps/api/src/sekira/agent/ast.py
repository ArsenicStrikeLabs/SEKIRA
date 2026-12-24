"""AST-lite candidate scoring and grounded reward for the bounded executor."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sekira_core.domain import AgentDecisionOutcome

from sekira.agent.prompts import ExecutorDecision
from sekira.agent.tools import TOOLS, validate_tool_arguments
from sekira.models import ObjectiveTask, ScopeRule
from sekira.scope import evaluate_scope, extract_targets_from_arguments

READ_TOOLS = frozenset(
    {
        "engagement.get_scope",
        "objective.get",
        "attack.search_techniques",
        "killchain.get_stage",
        "attack.map_technique",
        "graph.find_paths",
        "graph.get_frontier",
        "graph.neighbors",
        "graph.subgraph",
        "c2.list_sessions",
        "mcp.list_tools",
        "skill.load",
    }
)
EXEC_TOOLS = frozenset(
    {
        "shell.open_session",
        "shell.exec",
        "mcp.call_tool",
        "c2.deploy",
        "persistence.plant",
        "c2.exec",
    }
)
RECORD_TOOLS = frozenset(
    {
        "graph.upsert_node",
        "graph.upsert_edge",
        "finding.create",
        "finding.update",
        "artifact.store",
        "traffic.record",
        "approval.request",
        "killchain.transition",
        "objective.update_progress",
        "playbook.run",
    }
)
APPROVAL_GATED_TOOLS = frozenset({"c2.deploy", "persistence.plant", "c2.exec"})
EARLY_STAGES = frozenset({"reconnaissance", "resource_development", "discovery"})
LATE_CRITICAL_STAGES = frozenset({"command_and_control", "persistence", "exfiltration", "impact"})


@dataclass(frozen=True, slots=True)
class CandidateScore:
    index: int
    decision: ExecutorDecision | None
    score: float
    breakdown: dict[str, Any]


def candidate_action_hash(tool: str | None, arguments: dict[str, Any]) -> str:
    payload = json.dumps(
        {"tool": tool or "", "arguments": arguments or {}},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode()).hexdigest()[:24]


def score_candidate(
    *,
    index: int,
    decision: ExecutorDecision | None,
    active_task: ObjectiveTask | None,
    lag_context: dict[str, Any],
    prior_stats: dict[str, Any] | None = None,
    repeated_actions: set[str] | None = None,
    observations_count: int = 0,
) -> CandidateScore:
    """Deterministically score one executor candidate without executing it."""

    if decision is None:
        return CandidateScore(
            index=index,
            decision=None,
            score=-1000.0,
            breakdown={"parse_error": True},
        )
    stats = prior_stats or {}
    effects = {str(key): bool(value) for key, value in (lag_context.get("effects") or {}).items()}
    repeated = repeated_actions or set()
    tool_name = decision.tool
    breakdown: dict[str, Any] = {
        "tool": tool_name,
        "known_tool": True,
        "arguments_valid": True,
        "scope_valid": True,
        "htn_alignment": 0.0,
        "information_gain": 0.0,
        "risk_penalty": 0.0,
        "repeat_penalty": 0.0,
        "prior_success": 0.0,
        "final_adjustment": 0.0,
    }
    if tool_name is None:
        # Finishing is only attractive once HTN tasks are complete or no task
        # is available; otherwise prefer a concrete next action.
        final_adjustment = 0.35 if active_task is None else -0.25
        if active_task is None and observations_count == 0:
            final_adjustment = 0.0
        breakdown["final_adjustment"] = final_adjustment
        return CandidateScore(
            index=index,
            decision=decision,
            score=round(final_adjustment, 6),
            breakdown=breakdown,
        )

    tool = TOOLS.get(tool_name)
    if tool is None:
        breakdown["known_tool"] = False
        return CandidateScore(
            index=index,
            decision=decision,
            score=-100.0,
            breakdown=breakdown,
        )
    try:
        validate_tool_arguments(tool, decision.arguments)
    except Exception:
        breakdown["arguments_valid"] = False
        return CandidateScore(
            index=index,
            decision=decision,
            score=-50.0,
            breakdown=breakdown,
        )

    score = 0.15  # known tool + valid arguments baseline
    scope_valid = True
    if tool.scope_middleware:
        raw_rules = lag_context.get("scope_rules") or []
        rules = [
            ScopeRule(
                action=str(item.get("action", "deny")),
                target_pattern=str(item.get("target_pattern", "")),
                ports=list(item.get("ports") or []),
                protocols=list(item.get("protocols") or []),
            )
            for item in raw_rules
            if isinstance(item, dict)
        ]
        try:
            targets = extract_targets_from_arguments(decision.arguments)
        except Exception:
            targets = []
        for entry in targets:
            decision_result = evaluate_scope(
                rules,
                str(entry.get("target", "")),
                port=entry.get("port") if isinstance(entry.get("port"), int) else None,
                protocol=(
                    entry.get("protocol") if isinstance(entry.get("protocol"), str) else None
                ),
            )
            if not decision_result.allowed:
                scope_valid = False
                break
    breakdown["scope_valid"] = scope_valid
    if not scope_valid:
        score -= 20.0
    active_stage = (
        active_task.stage.value
        if active_task is not None and active_task.stage is not None
        else None
    )
    if active_task is not None:
        if tool_name in RECORD_TOOLS:
            alignment = 0.2
        elif active_stage in EARLY_STAGES:
            alignment = 0.25 if tool_name in READ_TOOLS else 0.1 if tool_name in EXEC_TOOLS else 0.0
        else:
            alignment = (
                0.3 if tool_name in EXEC_TOOLS else 0.2 if tool_name in RECORD_TOOLS else 0.05
            )
        if tool_name == "killchain.transition":
            target_stage = decision.arguments.get("to_stage")
            if active_stage and target_stage == active_stage:
                alignment += 0.5
            else:
                alignment -= 0.1
        if tool_name == "objective.update_progress":
            alignment += 0.1
    else:
        alignment = 0.0
    breakdown["htn_alignment"] = round(alignment, 6)

    if tool_name in READ_TOOLS or tool_name in RECORD_TOOLS:
        information_gain = 0.15
    elif tool_name in EXEC_TOOLS:
        information_gain = 0.1
    else:
        information_gain = 0.0
    if tool_name in READ_TOOLS and not effects.get("service_discovered", False):
        information_gain += 0.1
    if tool_name in EXEC_TOOLS and not effects.get("access_obtained", False):
        information_gain -= 0.1
    breakdown["information_gain"] = round(information_gain, 6)

    risk_penalty = 0.0
    if tool_name in APPROVAL_GATED_TOOLS and active_stage not in LATE_CRITICAL_STAGES:
        risk_penalty = 0.2
    breakdown["risk_penalty"] = risk_penalty

    action_hash = candidate_action_hash(tool_name, decision.arguments)
    repeat_penalty = 0.6 if action_hash in repeated else 0.0
    tool_counts = stats.get("tool_counts") or {}
    attempts = int(tool_counts.get(tool_name, 0))
    repeat_penalty += min(0.15, attempts * 0.03)
    breakdown["repeat_penalty"] = round(repeat_penalty, 6)

    tool_stats = (stats.get("by_tool") or {}).get(tool_name)
    prior_success = 0.0
    if isinstance(tool_stats, dict) and int(tool_stats.get("total", 0)) > 0:
        rate = float(tool_stats.get("success", 0)) / max(1, int(tool_stats["total"]))
        prior_success = (rate - 0.5) * 0.2
    breakdown["prior_success"] = round(prior_success, 6)

    score += alignment + information_gain - risk_penalty - repeat_penalty + prior_success
    return CandidateScore(
        index=index,
        decision=decision,
        score=round(score, 6),
        breakdown=breakdown,
    )


def select_best_candidate(scores: list[CandidateScore]) -> CandidateScore | None:
    """Pick the highest-scoring parsed candidate; ties break by index."""

    valid = [item for item in scores if item.decision is not None]
    if not valid:
        return None
    return max(valid, key=lambda item: (item.score, -item.index))


def compute_grounded_reward(
    *,
    outcome: str,
    tool: str | None,
    result: dict[str, Any] | None,
    active_task: ObjectiveTask | None,
    repeated: bool,
) -> tuple[float, dict[str, Any]]:
    """Compute a server-side reward from structured observation/outcome data."""

    payload = result or {}
    breakdown: dict[str, Any] = {
        "base_outcome": 0.0,
        "structured_progress": 0.0,
        "error_penalty": 0.0,
        "repeat_penalty": 0.0,
        "task_bonus": 0.0,
    }
    if outcome == AgentDecisionOutcome.SUCCESS.value:
        breakdown["base_outcome"] = 0.1
    elif outcome == AgentDecisionOutcome.ERROR.value:
        breakdown["base_outcome"] = -0.05
    elif outcome in {
        AgentDecisionOutcome.DENIED.value,
        AgentDecisionOutcome.BLOCKED.value,
    }:
        breakdown["base_outcome"] = -0.1
    elif outcome in {
        AgentDecisionOutcome.FINAL.value,
        AgentDecisionOutcome.COMPLETED.value,
    }:
        breakdown["base_outcome"] = 0.0

    progress = 0.0
    if isinstance(payload, dict):
        if payload.get("error"):
            breakdown["error_penalty"] = -0.15 if payload.get("error") == "scope_denied" else -0.05
        if payload.get("node_id"):
            progress += 0.5
        if payload.get("edge_id"):
            progress += 0.25
        if payload.get("finding_id"):
            progress += 0.5 if payload.get("status") == "confirmed" else 0.25
        if payload.get("killchain_event_id"):
            progress += 1.5
        if payload.get("c2_session_id") and tool == "c2.deploy":
            progress += 1.0
        if tool == "c2.exec" and payload.get("exit_code") == 0:
            progress += 0.5
        if payload.get("approval_id"):
            progress += 0.05
        if tool == "objective.update_progress":
            raw_progress = payload.get("progress")
            if isinstance(raw_progress, int | float):
                progress += 0.5 * min(1.0, max(0.0, float(raw_progress)))
    breakdown["structured_progress"] = progress

    if repeated:
        breakdown["repeat_penalty"] = (
            -0.3 if outcome != AgentDecisionOutcome.SUCCESS.value else -0.15
        )
    if active_task is not None and outcome == AgentDecisionOutcome.SUCCESS.value and tool:
        breakdown["task_bonus"] = 0.05 if tool in RECORD_TOOLS else 0.0

    reward = round(
        float(breakdown["base_outcome"])
        + float(breakdown["structured_progress"])
        + float(breakdown["error_penalty"])
        + float(breakdown["repeat_penalty"])
        + float(breakdown["task_bonus"]),
        6,
    )
    return reward, breakdown


__all__ = [
    "CandidateScore",
    "candidate_action_hash",
    "compute_grounded_reward",
    "score_candidate",
    "select_best_candidate",
]
