"""Attack-graph, path, and snapshot endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.graph import (
    MAX_PATH_DEPTH,
    MAX_PATHS,
    create_snapshot,
    diff_snapshot,
    find_paths,
    graph_frontier,
    graph_neighbors,
    graph_subgraph,
    list_graph,
    list_snapshots,
    load_snapshot,
    upsert_edge,
    upsert_node,
)
from sekira.graph.schemas import (
    GraphEdgeCreateRequest,
    GraphEdgeOut,
    GraphNeighborhoodOut,
    GraphNodeCreateRequest,
    GraphNodeOut,
    GraphOut,
    GraphPathsOut,
    GraphSnapshotCreateRequest,
    GraphSnapshotDiffOut,
    GraphSnapshotOut,
    GraphSubgraphRequest,
)

router = APIRouter(tags=["graph"])


@router.get("/engagements/{engagement_id}/graph", response_model=GraphOut)
async def get_graph(
    engagement_id: uuid.UUID,
    kind: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=16),
    min_confidence: float | None = Query(default=None, ge=0, le=1),
    stage: str | None = Query(default=None, max_length=64),
    technique: str | None = Query(default=None, max_length=32),
    company_id: uuid.UUID | None = Query(default=None),
    lifecycle_status: str | None = Query(default=None, max_length=24),
    edge_status: str | None = Query(default=None, max_length=16),
    scope_status: str | None = Query(default=None, max_length=24),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphOut:
    await require_engagement_read(db, engagement_id, context)
    nodes, edges, total_nodes, truncated = await list_graph(
        db,
        engagement_id=engagement_id,
        kind=kind,
        source=source,
        min_confidence=min_confidence,
        stage=stage,
        technique=technique,
        company_id=company_id,
        lifecycle_status=lifecycle_status,
        edge_status=edge_status,
        scope_status=scope_status,
    )
    return GraphOut(
        nodes=[GraphNodeOut.from_node(node) for node in nodes],
        edges=[GraphEdgeOut.from_edge(edge) for edge in edges],
        stats={"nodes": len(nodes), "edges": len(edges)},
        total_nodes=total_nodes,
        truncated=truncated,
    )


@router.post(
    "/engagements/{engagement_id}/graph/nodes",
    response_model=GraphNodeOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_graph_node(
    engagement_id: uuid.UUID,
    payload: GraphNodeCreateRequest,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> GraphNodeOut:
    await require_engagement_write(db, engagement_id, context)
    freshness: dict[str, Any] = {}
    if "last_verified_at" in payload.model_fields_set:
        freshness["last_verified_at"] = payload.last_verified_at
    if "valid_until" in payload.model_fields_set:
        freshness["valid_until"] = payload.valid_until
    node = await upsert_node(
        db,
        engagement_id=engagement_id,
        kind=payload.kind,
        label=payload.label,
        properties=payload.properties,
        confidence=payload.confidence,
        source=payload.source,
        company_id=payload.company_id,
        evidence_artifact_id=payload.evidence_artifact_id,
        lifecycle_status=payload.lifecycle_status,
        settings=settings,
        enforce_scope=True,
        actor_type="user",
        actor_id=context.user.id,
        **freshness,
    )
    await db.commit()
    return GraphNodeOut.from_node(node)


@router.post(
    "/engagements/{engagement_id}/graph/edges",
    response_model=GraphEdgeOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_graph_edge(
    engagement_id: uuid.UUID,
    payload: GraphEdgeCreateRequest,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> GraphEdgeOut:
    await require_engagement_write(db, engagement_id, context)
    freshness: dict[str, Any] = {}
    if "last_verified_at" in payload.model_fields_set:
        freshness["last_verified_at"] = payload.last_verified_at
    edge = await upsert_edge(
        db,
        engagement_id=engagement_id,
        src_node_id=payload.src_node_id,
        dst_node_id=payload.dst_node_id,
        kind=payload.kind,
        properties=payload.properties,
        confidence=payload.confidence,
        source=payload.source,
        evidence_artifact_id=payload.evidence_artifact_id,
        status=payload.status,
        settings=settings,
        enforce_scope=True,
        actor_type="user",
        actor_id=context.user.id,
        **freshness,
    )
    await db.commit()
    return GraphEdgeOut.from_edge(edge)


@router.get("/engagements/{engagement_id}/graph/paths", response_model=GraphPathsOut)
async def get_graph_paths(
    engagement_id: uuid.UUID,
    start: uuid.UUID | None = Query(default=None),
    objective: uuid.UUID | None = Query(default=None),
    company_id: uuid.UUID | None = Query(default=None),
    max_depth: int = Query(default=10, ge=1, le=MAX_PATH_DEPTH),
    limit: int = Query(default=MAX_PATHS, ge=1, le=MAX_PATHS),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> GraphPathsOut:
    await require_engagement_read(db, engagement_id, context)
    paths = await find_paths(
        db,
        engagement_id=engagement_id,
        start_node_id=start,
        objective_node_id=objective,
        company_id=company_id,
        max_depth=max_depth,
        limit=limit,
        settings=settings,
    )
    return GraphPathsOut(
        paths=paths,
        max_depth=max_depth,
        start_node_id=start,
        objective_node_id=objective,
        company_id=company_id,
    )


@router.get(
    "/engagements/{engagement_id}/graph/frontier",
    response_model=GraphNeighborhoodOut,
)
async def get_graph_frontier(
    engagement_id: uuid.UUID,
    objective_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphNeighborhoodOut:
    await require_engagement_read(db, engagement_id, context)
    result = await graph_frontier(
        db, engagement_id=engagement_id, objective_id=objective_id, limit=limit
    )
    return GraphNeighborhoodOut(
        nodes=[GraphNodeOut.model_validate(node) for node in result["nodes"]],
        edges=[GraphEdgeOut.model_validate(edge) for edge in result["edges"]],
    )


@router.get(
    "/engagements/{engagement_id}/graph/nodes/{node_id}/neighbors",
    response_model=GraphNeighborhoodOut,
)
async def get_graph_neighbors(
    engagement_id: uuid.UUID,
    node_id: uuid.UUID,
    depth: int = Query(default=1, ge=1, le=3),
    limit: int = Query(default=100, ge=1, le=200),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphNeighborhoodOut:
    await require_engagement_read(db, engagement_id, context)
    result = await graph_neighbors(
        db,
        engagement_id=engagement_id,
        node_id=node_id,
        depth=depth,
        limit=limit,
    )
    return GraphNeighborhoodOut(
        nodes=[GraphNodeOut.model_validate(node) for node in result["nodes"]],
        edges=[GraphEdgeOut.model_validate(edge) for edge in result["edges"]],
    )


@router.post(
    "/engagements/{engagement_id}/graph/subgraph",
    response_model=GraphNeighborhoodOut,
)
async def post_graph_subgraph(
    engagement_id: uuid.UUID,
    payload: GraphSubgraphRequest,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphNeighborhoodOut:
    await require_engagement_read(db, engagement_id, context)
    result = await graph_subgraph(
        db,
        engagement_id=engagement_id,
        node_ids=list(payload.node_ids),
        depth=payload.depth,
        limit=payload.limit,
    )
    return GraphNeighborhoodOut(
        nodes=[GraphNodeOut.model_validate(node) for node in result["nodes"]],
        edges=[GraphEdgeOut.model_validate(edge) for edge in result["edges"]],
    )


@router.get(
    "/engagements/{engagement_id}/graph/snapshots",
    response_model=list[GraphSnapshotOut],
)
async def get_graph_snapshots(
    engagement_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[GraphSnapshotOut]:
    await require_engagement_read(db, engagement_id, context)
    snapshots = await list_snapshots(db, engagement_id, limit=limit)
    return [GraphSnapshotOut.from_snapshot(snapshot) for snapshot in snapshots]


@router.post(
    "/engagements/{engagement_id}/graph/snapshots",
    response_model=GraphSnapshotOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_graph_snapshot(
    engagement_id: uuid.UUID,
    payload: GraphSnapshotCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphSnapshotOut:
    await require_engagement_write(db, engagement_id, context)
    snapshot = await create_snapshot(
        db,
        engagement_id=engagement_id,
        reason=payload.reason,
        created_by=context.user.id,
    )
    await write_audit_log(
        db,
        action="graph.snapshot",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="graph_snapshot",
        subject_id=str(snapshot.id),
        attrs={"reason": snapshot.reason, "stats": snapshot.stats},
        ip=client_ip(request),
    )
    await db.commit()
    return GraphSnapshotOut.from_snapshot(snapshot)


@router.get(
    "/engagements/{engagement_id}/graph/snapshots/{snapshot_id}/diff",
    response_model=GraphSnapshotDiffOut,
)
async def get_graph_snapshot_diff(
    engagement_id: uuid.UUID,
    snapshot_id: uuid.UUID,
    against: uuid.UUID | None = Query(default=None),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphSnapshotDiffOut:
    await require_engagement_read(db, engagement_id, context)
    snapshot = await load_snapshot(db, snapshot_id, engagement_id=engagement_id)
    diff = await diff_snapshot(db, snapshot=snapshot, against_snapshot_id=against)
    return GraphSnapshotDiffOut.model_validate(diff)
