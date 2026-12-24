"""Response schemas for ADR-0008 derived analytics read models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class AttackPathDagOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    paths: list[dict[str, Any]]
    dead_end_node_ids: list[str]
    stats: dict[str, int]


class AttackHeatmapOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tactics: list[dict[str, Any]]
    totals: dict[str, int]


class KillchainFlowOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nodes: list[dict[str, Any]]
    links: list[dict[str, Any]]
    decision_outcomes: list[dict[str, Any]]


class AgentPerformanceMetricsOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_success_rate: list[dict[str, Any]]
    overall_success_rate: float | None
    time_to_compromise_seconds: float | None
    time_to_pivot_seconds: float | None
    stealth_evasion_score: float | None
    detection_signal_available: bool
    stealth_unavailable_reason: str | None
    tactic_coverage: list[dict[str, Any]]
    max_attack_path_depth: int
    compromised_assets: int
    total_decisions: int
    dead_end_count: int
    dead_end_rate: float
    fallback_count: int
    fallback_rate: float
    total_reward: float
    average_reward: float
