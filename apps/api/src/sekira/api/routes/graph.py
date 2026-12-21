"""Phase 4 attack-graph, path, and snapshot endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.api.schemas import (
    GraphEdgeCreateRequest,
    GraphEdgeOut,
    GraphNodeCreateRequest,
    GraphNodeOut,
    GraphOut,
    GraphPathsOut,
    GraphSnapshotCreateRequest,
    GraphSnapshotDiffOut,
    GraphSnapshotOut,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.graph import (
    MAX_PATHS,
    create_snapshot,
    diff_snapshot,
    find_paths,
    list_graph,
    list_snapshots,
    load_snapshot,
    upsert_edge,
    upsert_node,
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
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphOut:
    await require_engagement_read(db, engagement_id, context)
    nodes, edges = await list_graph(
        db,
        engagement_id=engagement_id,
        kind=kind,
        source=source,
        min_confidence=min_confidence,
        stage=stage,
        technique=technique,
        company_id=company_id,
    )
    return GraphOut(
        nodes=[GraphNodeOut.from_node(node) for node in nodes],
        edges=[GraphEdgeOut.from_edge(edge) for edge in edges],
        stats={"nodes": len(nodes), "edges": len(edges)},
    )


@router.post(
    "/engagements/{engagement_id}/graph/nodes",
    response_model=GraphNodeOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_graph_node(
    engagement_id: uuid.UUID,
    payload: GraphNodeCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> GraphNodeOut:
    await require_engagement_write(db, engagement_id, context)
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
        settings=settings,
        enforce_scope=True,
    )
    await write_audit_log(
        db,
        action="graph.upsert_node",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="graph_node",
        subject_id=str(node.id),
        attrs={"kind": node.kind, "key": (node.properties or {}).get("key")},
        ip=client_ip(request),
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
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphEdgeOut:
    await require_engagement_write(db, engagement_id, context)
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
    )
    await write_audit_log(
        db,
        action="graph.upsert_edge",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="graph_edge",
        subject_id=str(edge.id),
        attrs={"kind": edge.kind},
        ip=client_ip(request),
    )
    await db.commit()
    return GraphEdgeOut.from_edge(edge)


@router.get("/engagements/{engagement_id}/graph/paths", response_model=GraphPathsOut)
async def get_graph_paths(
    engagement_id: uuid.UUID,
    start: uuid.UUID | None = Query(default=None),
    objective: uuid.UUID | None = Query(default=None),
    max_depth: int = Query(default=10, ge=1, le=20),
    limit: int = Query(default=MAX_PATHS, ge=1, le=MAX_PATHS),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GraphPathsOut:
    await require_engagement_read(db, engagement_id, context)
    paths = await find_paths(
        db,
        engagement_id=engagement_id,
        start_node_id=start,
        objective_node_id=objective,
        max_depth=max_depth,
        limit=limit,
    )
    return GraphPathsOut(
        paths=paths,
        max_depth=max_depth,
        start_node_id=start,
        objective_node_id=objective,
    )


@router.get(
    "/engagements/{engagement_id}/graph/snapshots",
    response_model=list[GraphSnapshotOut],
)
async def get_graph_snapshots(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[GraphSnapshotOut]:
    await require_engagement_read(db, engagement_id, context)
    snapshots = await list_snapshots(db, engagement_id)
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
