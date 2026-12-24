"""Request/response schemas for the graph module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from sekira.models import (
    GraphEdge,
    GraphNode,
    GraphSnapshot,
)


class GraphNodeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=32)
    label: str | None = Field(default=None, max_length=200)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    source: str = Field(default="manual", max_length=16)
    company_id: uuid.UUID | None = None
    evidence_artifact_id: uuid.UUID | None = None
    lifecycle_status: str | None = Field(default=None, max_length=24)
    last_verified_at: datetime | None = None
    valid_until: datetime | None = None


class GraphEdgeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    kind: str = Field(min_length=1, max_length=32)
    properties: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0, le=1)
    source: str = Field(default="manual", max_length=16)
    evidence_artifact_id: uuid.UUID | None = None
    status: str | None = Field(default=None, max_length=16)
    last_verified_at: datetime | None = None


class GraphNodeOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID | None
    kind: str
    label: str
    properties: dict[str, Any]
    confidence: float
    source: str
    evidence_artifact_id: uuid.UUID | None
    first_seen: datetime
    last_seen: datetime
    lifecycle_status: str = "discovered"
    scope_status: str = "not_applicable"
    scope_reason: str | None = None
    last_verified_at: datetime | None = None
    valid_until: datetime | None = None

    @classmethod
    def from_node(cls, node: GraphNode) -> Self:
        return cls(
            id=node.id,
            engagement_id=node.engagement_id,
            company_id=node.company_id,
            kind=node.kind,
            label=node.label,
            properties=node.properties or {},
            confidence=node.confidence,
            source=node.source,
            evidence_artifact_id=node.evidence_artifact_id,
            first_seen=node.first_seen,
            last_seen=node.last_seen,
            lifecycle_status=node.lifecycle_status,
            scope_status=node.scope_status,
            scope_reason=node.scope_reason,
            last_verified_at=node.last_verified_at,
            valid_until=node.valid_until,
        )


class GraphEdgeOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    kind: str
    properties: dict[str, Any]
    confidence: float
    source: str
    evidence_artifact_id: uuid.UUID | None
    first_seen: datetime
    last_seen: datetime
    status: str = "verified"
    scope_status: str = "not_applicable"
    scope_reason: str | None = None
    last_verified_at: datetime | None = None

    @classmethod
    def from_edge(cls, edge: GraphEdge) -> Self:
        return cls(
            id=edge.id,
            engagement_id=edge.engagement_id,
            src_node_id=edge.src_node_id,
            dst_node_id=edge.dst_node_id,
            kind=edge.kind,
            properties=edge.properties or {},
            confidence=edge.confidence,
            source=edge.source,
            evidence_artifact_id=edge.evidence_artifact_id,
            first_seen=edge.first_seen,
            last_seen=edge.last_seen,
            status=edge.status,
            scope_status=edge.scope_status,
            scope_reason=edge.scope_reason,
            last_verified_at=edge.last_verified_at,
        )


class GraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    stats: dict[str, int]
    total_nodes: int = 0
    truncated: bool = False


class GraphNeighborhoodOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]


class GraphSubgraphRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_ids: list[uuid.UUID] = Field(min_length=1, max_length=20)
    depth: int = Field(default=1, ge=1, le=3)
    limit: int = Field(default=100, ge=1, le=200)


class GraphPathOut(BaseModel):
    start_node_id: str
    objective_node_id: str
    node_ids: list[str]
    edge_ids: list[str]
    depth: int
    confidence: float
    score: float
    stages: list[str]
    techniques: list[str]
    hypothesis: bool


class GraphPathsOut(BaseModel):
    paths: list[GraphPathOut]
    max_depth: int
    start_node_id: uuid.UUID | None
    objective_node_id: uuid.UUID | None
    company_id: uuid.UUID | None = None


class GraphSnapshotCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=200)


class GraphSnapshotOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    reason: str
    stats: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: datetime

    @classmethod
    def from_snapshot(cls, snapshot: GraphSnapshot) -> Self:
        return cls(
            id=snapshot.id,
            engagement_id=snapshot.engagement_id,
            reason=snapshot.reason,
            stats=snapshot.stats or {},
            created_by=snapshot.created_by,
            created_at=snapshot.created_at,
        )


class GraphSnapshotDiffOut(BaseModel):
    snapshot_id: str
    against_snapshot_id: str | None
    nodes: dict[str, Any]
    edges: dict[str, Any]
    stats: dict[str, Any]
