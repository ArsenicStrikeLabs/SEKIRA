"""Phase 4 attack graph, attack paths, and snapshot diffs.

The graph is relational PostgreSQL state: ``graph_nodes`` and ``graph_edges``
hold the current engagement view, ``graph_snapshots`` stores immutable
point-in-time payloads for diffs, and ``killchain_events`` records adaptive
stage transitions. Every graph mutation publishes ``graph.updated`` in the
caller's transaction.

Node/edge updates are idempotent. A node's natural identity is
``(engagement_id, kind, properties.key)`` and an edge's identity is
``(engagement_id, src_node_id, dst_node_id, kind)``.
"""

from __future__ import annotations

import json
import math
import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.domain import (
    GRAPH_EDGE_KIND_VALUES,
    GRAPH_NODE_KIND_VALUES,
    GRAPH_SOURCE_VALUES,
    GraphEdgeKind,
    GraphNodeKind,
    GraphSource,
)
from sekira_core.events import EventType
from sekira_core.killchain import KillChainStage
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.audit import write_audit_log
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.models import (
    Artifact,
    C2Session,
    Company,
    Finding,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    Objective,
    ShellSession,
    TargetAsset,
)
from sekira.redaction import redact_data, redact_text
from sekira.scope import enforce_target_scope
from sekira.taxonomy import validate_stage_and_tactic
from sekira.validation import ensure_json_safe, ensure_no_nul

MAX_LABEL_LENGTH = 200
MAX_KEY_LENGTH = 256
MAX_PROPERTIES_BYTES = 16_000
MAX_SNAPSHOT_REASON_LENGTH = 200
MAX_GRAPH_NODES = 500
MAX_PATH_DEPTH = 20
MAX_PATHS = 100
_SCOPE_NODE_KINDS = frozenset(
    {
        GraphNodeKind.TARGET.value,
        GraphNodeKind.HOST.value,
        GraphNodeKind.SERVICE.value,
        GraphNodeKind.ENTRY_POINT.value,
    }
)


def _validate_node_kind(value: str) -> str:
    try:
        return GraphNodeKind(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid graph node kind: {value!r}",
            status_code=422,
            details={"allowed": list(GRAPH_NODE_KIND_VALUES)},
        ) from exc


def _validate_edge_kind(value: str) -> str:
    try:
        return GraphEdgeKind(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid graph edge kind: {value!r}",
            status_code=422,
            details={"allowed": list(GRAPH_EDGE_KIND_VALUES)},
        ) from exc


def _validate_source(value: str) -> str:
    try:
        return GraphSource(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid graph source: {value!r}",
            status_code=422,
            details={"allowed": list(GRAPH_SOURCE_VALUES)},
        ) from exc


def _validate_confidence(value: float) -> float:
    if not math.isfinite(value) or value < 0.0 or value > 1.0:
        raise AppError("validation_error", "confidence must be between 0 and 1", status_code=422)
    return float(value)


def _clean_text(value: str | None, field: str, *, limit: int) -> str | None:
    if value is None:
        return None
    normalized = redact_text(ensure_no_nul(value, field)).strip()
    if not normalized:
        return None
    if len(normalized) > limit:
        raise AppError(
            "validation_error", f"{field} must be at most {limit} characters", status_code=422
        )
    return normalized


def _derive_key(kind: str, properties: dict[str, Any], label: str | None) -> str:
    explicit = properties.get("key")
    if isinstance(explicit, str) and explicit.strip():
        return _clean_text(explicit, "properties.key", limit=MAX_KEY_LENGTH) or ""
    for field in (
        "objective_id",
        "finding_id",
        "c2_session_id",
        "shell_session_id",
        "asset_id",
        "run_id",
        "host",
        "ip",
        "value",
    ):
        candidate = properties.get(field)
        if isinstance(candidate, str) and candidate.strip():
            return f"{field}:{candidate.strip()}"[:MAX_KEY_LENGTH]
    if label:
        return f"{kind}:{label}"[:MAX_KEY_LENGTH]
    raise AppError(
        "validation_error",
        "graph node properties must include 'key' or an identifying reference",
        status_code=422,
    )


def _clean_properties(value: dict[str, Any] | None, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AppError("validation_error", f"{field} must be an object", status_code=422)
    safe = ensure_json_safe(value, field)
    redacted = redact_data(safe)
    if not isinstance(redacted, dict):
        raise AppError("validation_error", f"{field} must be an object", status_code=422)
    encoded = json.dumps(redacted, sort_keys=True, allow_nan=False)
    if len(encoded.encode("utf-8")) > MAX_PROPERTIES_BYTES:
        raise AppError("validation_error", f"{field} is too large", status_code=422)
    return redacted


def _normalize_stage_metadata(properties: dict[str, Any]) -> None:
    """Validate optional stage/tactic/technique metadata in node properties."""

    stage_value = properties.get("killchain_stage")
    tactic = properties.get("attack_tactic")
    technique = properties.get("attack_technique")
    if stage_value is None:
        if tactic is not None or technique is not None:
            raise AppError(
                "validation_error",
                "killchain_stage is required when attack metadata is supplied",
                status_code=422,
            )
        return
    if not isinstance(stage_value, str):
        raise AppError("validation_error", "killchain_stage must be a string", status_code=422)
    if tactic is not None and not isinstance(tactic, str):
        raise AppError("validation_error", "attack_tactic must be a string", status_code=422)
    if technique is not None and not isinstance(technique, str):
        raise AppError("validation_error", "attack_technique must be a string", status_code=422)
    stage, normalized_tactic, normalized_technique = validate_stage_and_tactic(
        stage_value, tactic, technique
    )
    properties["killchain_stage"] = stage.value
    properties["attack_tactic"] = normalized_tactic
    properties["attack_technique"] = normalized_technique


async def _validate_company(
    db: AsyncSession, *, engagement_id: uuid.UUID, company_id: uuid.UUID | None
) -> None:
    if company_id is None:
        return
    exists = (
        await db.execute(
            select(Company.id).where(
                Company.id == company_id, Company.engagement_id == engagement_id
            )
        )
    ).scalar_one_or_none()
    if exists is None:
        raise AppError("not_found", "company not found in this engagement", status_code=404)


async def _validate_artifact(
    db: AsyncSession, *, engagement_id: uuid.UUID, artifact_id: uuid.UUID | None
) -> None:
    if artifact_id is None:
        return
    exists = (
        await db.execute(
            select(Artifact.id).where(
                Artifact.id == artifact_id, Artifact.engagement_id == engagement_id
            )
        )
    ).scalar_one_or_none()
    if exists is None:
        raise AppError(
            "not_found", "evidence artifact not found in this engagement", status_code=404
        )


def _scope_target(kind: str, properties: dict[str, Any]) -> str | None:
    if kind not in _SCOPE_NODE_KINDS:
        return None
    for field in ("target", "value", "host", "ip"):
        candidate = properties.get(field)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


async def load_node(
    db: AsyncSession, node_id: uuid.UUID, *, engagement_id: uuid.UUID | None = None
) -> GraphNode:
    query = select(GraphNode).where(GraphNode.id == node_id)
    if engagement_id is not None:
        query = query.where(GraphNode.engagement_id == engagement_id)
    node = (await db.execute(query)).scalar_one_or_none()
    if node is None:
        raise AppError("not_found", "graph node not found", status_code=404)
    return node


async def upsert_node(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    kind: str,
    label: str | None = None,
    properties: dict[str, Any] | None = None,
    confidence: float = 1.0,
    source: str = GraphSource.MANUAL.value,
    company_id: uuid.UUID | None = None,
    evidence_artifact_id: uuid.UUID | None = None,
    settings: Settings | None = None,
    enforce_scope: bool = False,
    actor_type: str | None = None,
    actor_id: uuid.UUID | str | None = None,
) -> GraphNode:
    """Create or refresh one graph node using its natural key."""

    normalized_kind = _validate_node_kind(kind)
    normalized_source = _validate_source(source)
    normalized_confidence = _validate_confidence(confidence)
    clean_properties = _clean_properties(properties, "properties")
    normalized_label = _clean_text(label, "label", limit=MAX_LABEL_LENGTH)
    key = _derive_key(normalized_kind, clean_properties, normalized_label)
    if not key:
        raise AppError("validation_error", "graph node key must not be empty", status_code=422)
    clean_properties["key"] = key
    _normalize_stage_metadata(clean_properties)
    await _validate_company(db, engagement_id=engagement_id, company_id=company_id)
    await _validate_artifact(db, engagement_id=engagement_id, artifact_id=evidence_artifact_id)
    if enforce_scope and settings is not None:
        target = _scope_target(normalized_kind, clean_properties)
        if target is not None:
            await enforce_target_scope(
                db,
                engagement_id=engagement_id,
                target=target,
                tool="graph.upsert_node",
                settings=settings,
                actor_type=actor_type or "system",
                actor_id=actor_id,
            )
    now = datetime.now(UTC)
    existing = (
        await db.execute(
            select(GraphNode)
            .where(
                GraphNode.engagement_id == engagement_id,
                GraphNode.kind == normalized_kind,
                GraphNode.properties["key"].astext == key,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if existing is None:
        node = GraphNode(
            id=uuid.uuid4(),
            engagement_id=engagement_id,
            company_id=company_id,
            kind=normalized_kind,
            label=normalized_label or key,
            properties=clean_properties,
            confidence=normalized_confidence,
            source=normalized_source,
            evidence_artifact_id=evidence_artifact_id,
            first_seen=now,
            last_seen=now,
        )
        db.add(node)
    else:
        node = existing
        node.company_id = company_id
        node.label = normalized_label or key
        node.properties = clean_properties
        node.confidence = normalized_confidence
        node.source = normalized_source
        node.evidence_artifact_id = evidence_artifact_id
        node.last_seen = now
    await db.flush()
    await publish_event(
        db,
        EventType.GRAPH_UPDATED,
        {
            "node_ids": [str(node.id)],
            "edge_ids": [],
            "stage": clean_properties.get("killchain_stage"),
            "technique": clean_properties.get("attack_technique"),
        },
        engagement_id=engagement_id,
    )
    if actor_type is not None:
        await write_audit_log(
            db,
            action="graph.upsert_node",
            actor_type=actor_type,
            actor_id=actor_id,
            engagement_id=engagement_id,
            subject_type="graph_node",
            subject_id=str(node.id),
            attrs={"kind": node.kind, "key": key},
        )
    return node


async def upsert_edge(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    src_node_id: uuid.UUID,
    dst_node_id: uuid.UUID,
    kind: str,
    properties: dict[str, Any] | None = None,
    confidence: float = 1.0,
    source: str = GraphSource.MANUAL.value,
    evidence_artifact_id: uuid.UUID | None = None,
    actor_type: str | None = None,
    actor_id: uuid.UUID | str | None = None,
) -> GraphEdge:
    """Create or refresh one directed graph edge."""

    normalized_kind = _validate_edge_kind(kind)
    normalized_source = _validate_source(source)
    normalized_confidence = _validate_confidence(confidence)
    if src_node_id == dst_node_id:
        raise AppError("validation_error", "graph edge endpoints must differ", status_code=422)
    clean_properties = _clean_properties(properties, "properties")
    await load_node(db, src_node_id, engagement_id=engagement_id)
    await load_node(db, dst_node_id, engagement_id=engagement_id)
    await _validate_artifact(db, engagement_id=engagement_id, artifact_id=evidence_artifact_id)
    now = datetime.now(UTC)
    existing = (
        await db.execute(
            select(GraphEdge)
            .where(
                GraphEdge.engagement_id == engagement_id,
                GraphEdge.src_node_id == src_node_id,
                GraphEdge.dst_node_id == dst_node_id,
                GraphEdge.kind == normalized_kind,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if existing is None:
        edge = GraphEdge(
            id=uuid.uuid4(),
            engagement_id=engagement_id,
            src_node_id=src_node_id,
            dst_node_id=dst_node_id,
            kind=normalized_kind,
            properties=clean_properties,
            confidence=normalized_confidence,
            source=normalized_source,
            evidence_artifact_id=evidence_artifact_id,
            first_seen=now,
            last_seen=now,
        )
        db.add(edge)
    else:
        edge = existing
        edge.properties = clean_properties
        edge.confidence = normalized_confidence
        edge.source = normalized_source
        edge.evidence_artifact_id = evidence_artifact_id
        edge.last_seen = now
    await db.flush()
    await publish_event(
        db,
        EventType.GRAPH_UPDATED,
        {
            "node_ids": [str(src_node_id), str(dst_node_id)],
            "edge_ids": [str(edge.id)],
            "stage": clean_properties.get("killchain_stage"),
            "technique": clean_properties.get("attack_technique"),
        },
        engagement_id=engagement_id,
    )
    if actor_type is not None:
        await write_audit_log(
            db,
            action="graph.upsert_edge",
            actor_type=actor_type,
            actor_id=actor_id,
            engagement_id=engagement_id,
            subject_type="graph_edge",
            subject_id=str(edge.id),
            attrs={"kind": edge.kind},
        )
    return edge


async def list_graph(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    kind: str | None = None,
    source: str | None = None,
    min_confidence: float | None = None,
    stage: str | None = None,
    technique: str | None = None,
    company_id: uuid.UUID | None = None,
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Return the current graph, applying node filters before edge inclusion."""

    query = select(GraphNode).where(GraphNode.engagement_id == engagement_id)
    if kind is not None:
        query = query.where(GraphNode.kind == _validate_node_kind(kind))
    if source is not None:
        query = query.where(GraphNode.source == _validate_source(source))
    if min_confidence is not None:
        query = query.where(GraphNode.confidence >= _validate_confidence(min_confidence))
    if stage is not None:
        try:
            normalized_stage = KillChainStage(stage).value
        except ValueError as exc:
            raise AppError(
                "validation_error", f"invalid stage: {stage!r}", status_code=422
            ) from exc
        query = query.where(GraphNode.properties["killchain_stage"].astext == normalized_stage)
    if technique is not None:
        query = query.where(GraphNode.properties["attack_technique"].astext == technique.strip())
    if company_id is not None:
        query = query.where(GraphNode.company_id == company_id)
    nodes = list(
        (
            await db.execute(
                query.order_by(GraphNode.first_seen.asc(), GraphNode.id.asc()).limit(
                    MAX_GRAPH_NODES
                )
            )
        ).scalars()
    )
    node_ids = {node.id for node in nodes}
    if not node_ids:
        return [], []
    edges = list(
        (
            await db.execute(
                select(GraphEdge)
                .where(
                    GraphEdge.engagement_id == engagement_id,
                    GraphEdge.src_node_id.in_(node_ids),
                    GraphEdge.dst_node_id.in_(node_ids),
                )
                .order_by(GraphEdge.first_seen.asc(), GraphEdge.id.asc())
            )
        ).scalars()
    )
    return nodes, edges


def _serialize_node(node: GraphNode) -> dict[str, Any]:
    return {
        "id": str(node.id),
        "kind": node.kind,
        "label": node.label,
        "properties": node.properties or {},
        "confidence": node.confidence,
        "source": node.source,
        "company_id": str(node.company_id) if node.company_id else None,
        "evidence_artifact_id": (
            str(node.evidence_artifact_id) if node.evidence_artifact_id else None
        ),
        "first_seen": node.first_seen.isoformat(),
        "last_seen": node.last_seen.isoformat(),
    }


def _serialize_edge(edge: GraphEdge) -> dict[str, Any]:
    return {
        "id": str(edge.id),
        "src_node_id": str(edge.src_node_id),
        "dst_node_id": str(edge.dst_node_id),
        "kind": edge.kind,
        "properties": edge.properties or {},
        "confidence": edge.confidence,
        "source": edge.source,
        "evidence_artifact_id": (
            str(edge.evidence_artifact_id) if edge.evidence_artifact_id else None
        ),
        "first_seen": edge.first_seen.isoformat(),
        "last_seen": edge.last_seen.isoformat(),
    }


async def _current_graph_data(db: AsyncSession, engagement_id: uuid.UUID) -> dict[str, Any]:
    nodes = list(
        (
            await db.execute(
                select(GraphNode)
                .where(GraphNode.engagement_id == engagement_id)
                .order_by(GraphNode.first_seen.asc(), GraphNode.id.asc())
            )
        ).scalars()
    )
    edges = list(
        (
            await db.execute(
                select(GraphEdge)
                .where(GraphEdge.engagement_id == engagement_id)
                .order_by(GraphEdge.first_seen.asc(), GraphEdge.id.asc())
            )
        ).scalars()
    )
    return {
        "nodes": [_serialize_node(node) for node in nodes],
        "edges": [_serialize_edge(edge) for edge in edges],
    }


async def create_snapshot(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    reason: str,
    created_by: uuid.UUID | None = None,
) -> GraphSnapshot:
    """Persist a point-in-time graph payload for later diffs."""

    normalized_reason = _clean_text(reason, "reason", limit=MAX_SNAPSHOT_REASON_LENGTH)
    if not normalized_reason:
        raise AppError("validation_error", "reason must not be empty", status_code=422)
    data = await _current_graph_data(db, engagement_id)
    snapshot = GraphSnapshot(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        reason=normalized_reason,
        stats={"nodes": len(data["nodes"]), "edges": len(data["edges"])},
        snapshot_data=data,
        created_by=created_by,
        created_at=datetime.now(UTC),
    )
    db.add(snapshot)
    await db.flush()
    return snapshot


async def list_snapshots(db: AsyncSession, engagement_id: uuid.UUID) -> list[GraphSnapshot]:
    rows = await db.execute(
        select(GraphSnapshot)
        .where(GraphSnapshot.engagement_id == engagement_id)
        .order_by(GraphSnapshot.created_at.desc(), GraphSnapshot.id.desc())
    )
    return list(rows.scalars())


async def load_snapshot(
    db: AsyncSession, snapshot_id: uuid.UUID, *, engagement_id: uuid.UUID
) -> GraphSnapshot:
    snapshot = (
        await db.execute(
            select(GraphSnapshot).where(
                GraphSnapshot.id == snapshot_id,
                GraphSnapshot.engagement_id == engagement_id,
            )
        )
    ).scalar_one_or_none()
    if snapshot is None:
        raise AppError("not_found", "graph snapshot not found", status_code=404)
    return snapshot


def _changed_nodes(base: list[dict[str, Any]], target: list[dict[str, Any]]) -> list[str]:
    base_by_id = {item["id"]: item for item in base if isinstance(item.get("id"), str)}
    changed: list[str] = []
    for item in target:
        node_id = item.get("id")
        if not isinstance(node_id, str) or node_id not in base_by_id:
            continue
        previous = base_by_id[node_id]
        if any(
            json.dumps(previous.get(field), sort_keys=True, default=str)
            != json.dumps(item.get(field), sort_keys=True, default=str)
            for field in ("kind", "label", "properties", "confidence", "source")
        ):
            changed.append(node_id)
    return changed


async def diff_snapshot(
    db: AsyncSession,
    *,
    snapshot: GraphSnapshot,
    against_snapshot_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Diff a snapshot against another snapshot or the current graph."""

    if against_snapshot_id is None:
        target_data = await _current_graph_data(db, snapshot.engagement_id)
        target_id: str | None = None
    else:
        against = await load_snapshot(db, against_snapshot_id, engagement_id=snapshot.engagement_id)
        target_data = against.snapshot_data
        target_id = str(against.id)
    base_data = snapshot.snapshot_data
    base_nodes = base_data.get("nodes", [])
    target_nodes = target_data.get("nodes", [])
    base_edges = base_data.get("edges", [])
    target_edges = target_data.get("edges", [])
    if not isinstance(base_nodes, list):
        base_nodes = []
    if not isinstance(target_nodes, list):
        target_nodes = []
    if not isinstance(base_edges, list):
        base_edges = []
    if not isinstance(target_edges, list):
        target_edges = []

    base_node_ids = {item.get("id") for item in base_nodes if isinstance(item, dict)}
    target_node_ids = {item.get("id") for item in target_nodes if isinstance(item, dict)}
    base_edge_ids = {item.get("id") for item in base_edges if isinstance(item, dict)}
    target_edge_ids = {item.get("id") for item in target_edges if isinstance(item, dict)}

    return {
        "snapshot_id": str(snapshot.id),
        "against_snapshot_id": target_id,
        "nodes": {
            "added": [
                item
                for item in target_nodes
                if isinstance(item, dict) and item.get("id") not in base_node_ids
            ],
            "removed": [
                item
                for item in base_nodes
                if isinstance(item, dict) and item.get("id") not in target_node_ids
            ],
            "changed": _changed_nodes(base_nodes, target_nodes),
        },
        "edges": {
            "added": [
                item
                for item in target_edges
                if isinstance(item, dict) and item.get("id") not in base_edge_ids
            ],
            "removed": [
                item
                for item in base_edges
                if isinstance(item, dict) and item.get("id") not in target_edge_ids
            ],
            "changed": [],
        },
        "stats": {
            "nodes": {"base": len(base_nodes), "target": len(target_nodes)},
            "edges": {"base": len(base_edges), "target": len(target_edges)},
        },
    }


async def find_paths(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    start_node_id: uuid.UUID | None = None,
    objective_node_id: uuid.UUID | None = None,
    max_depth: int = 10,
    limit: int = MAX_PATHS,
) -> list[dict[str, Any]]:
    """Return simple entry-point-to-objective paths with confidence scores.

    Paths start from ``start_node_id`` when provided, otherwise from every
    ``entry_point`` node. Only paths that end at an ``objective`` node are
    returned, are cycle-free, and respect the depth/limit bounds.
    """

    if max_depth < 1 or max_depth > MAX_PATH_DEPTH:
        raise AppError(
            "validation_error", f"max_depth must be between 1 and {MAX_PATH_DEPTH}", status_code=422
        )
    if limit < 1:
        raise AppError("validation_error", "limit must be positive", status_code=422)
    if start_node_id is not None:
        await load_node(db, start_node_id, engagement_id=engagement_id)
    if objective_node_id is not None:
        await load_node(db, objective_node_id, engagement_id=engagement_id)

    query = text(
        """
        WITH RECURSIVE paths AS (
            SELECT e.src_node_id AS start_id,
                   e.dst_node_id AS node_id,
                   ARRAY[e.src_node_id, e.dst_node_id] AS path,
                   ARRAY[e.id] AS edge_ids,
                   0 AS depth,
                   e.confidence AS min_conf
            FROM graph_edges e
            WHERE e.engagement_id = :engagement_id
              AND (
                    (CAST(:start_id AS uuid) IS NOT NULL
                     AND e.src_node_id = CAST(:start_id AS uuid))
                 OR (CAST(:start_id AS uuid) IS NULL
                     AND e.src_node_id IN (
                         SELECT id FROM graph_nodes
                         WHERE engagement_id = :engagement_id AND kind = 'entry_point'
                     ))
              )
            UNION ALL
            SELECT p.start_id,
                   e.dst_node_id,
                   p.path || e.dst_node_id,
                   p.edge_ids || e.id,
                   p.depth + 1,
                   LEAST(p.min_conf, e.confidence)
            FROM paths p
            JOIN graph_edges e
              ON e.engagement_id = :engagement_id
             AND e.src_node_id = p.node_id
            WHERE NOT e.dst_node_id = ANY(p.path)
              AND p.depth + 1 <= :max_depth
        )
        SELECT p.node_id, p.path, p.edge_ids, p.depth, p.min_conf
        FROM paths p
        JOIN graph_nodes n ON n.id = p.node_id
        WHERE n.engagement_id = :engagement_id
          AND n.kind = 'objective'
          AND (
                CAST(:objective_id AS uuid) IS NULL
             OR p.node_id = CAST(:objective_id AS uuid)
          )
        ORDER BY p.min_conf DESC, p.depth ASC
        LIMIT :limit
        """
    )
    rows = (
        await db.execute(
            query,
            {
                "engagement_id": engagement_id,
                "start_id": start_node_id,
                "objective_id": objective_node_id,
                "max_depth": max_depth,
                "limit": min(limit, MAX_PATHS),
            },
        )
    ).all()
    if not rows:
        return []
    all_node_ids: set[uuid.UUID] = set()
    all_edge_ids: set[uuid.UUID] = set()
    for row in rows:
        all_node_ids.update(row.path)
        all_edge_ids.update(row.edge_ids)
    nodes = {
        node.id: node
        for node in (
            await db.execute(select(GraphNode).where(GraphNode.id.in_(all_node_ids)))
        ).scalars()
    }
    edges = {
        edge.id: edge
        for edge in (
            await db.execute(select(GraphEdge).where(GraphEdge.id.in_(all_edge_ids)))
        ).scalars()
    }

    results: list[dict[str, Any]] = []
    for row in rows:
        path_nodes = [nodes.get(node_id) for node_id in row.path]
        path_edges = [edges.get(edge_id) for edge_id in row.edge_ids]
        if any(node is None for node in path_nodes) or any(edge is None for edge in path_edges):
            continue
        typed_nodes = [node for node in path_nodes if node is not None]
        typed_edges = [edge for edge in path_edges if edge is not None]
        weights: list[float] = []
        for node in typed_nodes:
            raw_weight = (node.properties or {}).get("weight", 1.0)
            weight = float(raw_weight) if isinstance(raw_weight, int | float) else 1.0
            weights.append(min(max(weight, 0.0), 1.0))
        objective_weight = weights[-1] if weights else 1.0
        product = math.prod(weights[:-1]) if len(weights) > 1 else 1.0
        score = float(row.min_conf) * product * objective_weight
        stages = [
            str((node.properties or {}).get("killchain_stage"))
            for node in typed_nodes
            if (node.properties or {}).get("killchain_stage")
        ]
        techniques = [
            str((node.properties or {}).get("attack_technique"))
            for node in typed_nodes
            if (node.properties or {}).get("attack_technique")
        ]
        hypothesis = any(
            (edge.properties or {}).get("status") == "hypothesis" for edge in typed_edges
        )
        results.append(
            {
                "start_node_id": str(typed_nodes[0].id),
                "objective_node_id": str(typed_nodes[-1].id),
                "node_ids": [str(node.id) for node in typed_nodes],
                "edge_ids": [str(edge.id) for edge in typed_edges],
                "depth": int(row.depth),
                "confidence": round(float(row.min_conf), 6),
                "score": round(score, 6),
                "stages": list(dict.fromkeys(stages)),
                "techniques": list(dict.fromkeys(techniques)),
                "hypothesis": hypothesis,
            }
        )
    return results


async def sync_objective_node(
    db: AsyncSession, objective: Objective, *, source: str = GraphSource.MANUAL.value
) -> GraphNode:
    """Create/refresh the graph node representing an objective."""

    properties: dict[str, Any] = {
        "key": f"objective:{objective.id}",
        "objective_id": str(objective.id),
        "target_stage": objective.target_stage.value,
        "killchain_stage": objective.target_stage.value,
        "attack_tactic": objective.attack_tactic,
        "attack_technique": objective.attack_technique,
        "status": objective.status,
        "risk_level": objective.risk_level,
    }
    return await upsert_node(
        db,
        engagement_id=objective.engagement_id,
        kind=GraphNodeKind.OBJECTIVE.value,
        label=objective.title,
        properties=properties,
        confidence=1.0,
        source=source,
        company_id=objective.company_id,
    )


async def sync_target_asset_node(
    db: AsyncSession, asset: TargetAsset, *, source: str = GraphSource.MANUAL.value
) -> GraphNode:
    """Create/refresh a target graph node for an engagement asset."""

    return await upsert_node(
        db,
        engagement_id=asset.engagement_id,
        kind=GraphNodeKind.TARGET.value,
        label=asset.value,
        properties={
            "key": f"asset:{asset.id}",
            "asset_id": str(asset.id),
            "kind": asset.kind,
            "value": asset.value,
            "status": asset.status,
        },
        confidence=1.0,
        source=source,
        company_id=asset.company_id,
    )


async def sync_c2_session_node(
    db: AsyncSession, session: C2Session, *, source: str = GraphSource.MANUAL.value
) -> GraphNode:
    """Create/refresh the access-session node and its target/check-in edge."""

    asset = await db.get(TargetAsset, session.target_asset_id)
    if asset is None:
        raise AppError("not_found", "C2 target asset not found", status_code=404)
    target_node = await sync_target_asset_node(db, asset, source=source)
    session_node = await upsert_node(
        db,
        engagement_id=session.engagement_id,
        kind=GraphNodeKind.ACCESS_SESSION.value,
        label=f"C2 {session.protocol} {str(session.id)[:8]}",
        properties={
            "key": f"c2_session:{session.id}",
            "c2_session_id": str(session.id),
            "protocol": session.protocol,
            "status": session.status,
            "killchain_stage": KillChainStage.COMMAND_AND_CONTROL.value,
            "attack_tactic": "TA0011",
        },
        confidence=1.0,
        source=source,
        company_id=asset.company_id,
    )
    await upsert_edge(
        db,
        engagement_id=session.engagement_id,
        src_node_id=session_node.id,
        dst_node_id=target_node.id,
        kind=GraphEdgeKind.C2_CHECKIN.value,
        properties={"c2_session_id": str(session.id)},
        confidence=1.0,
        source=source,
    )
    return session_node


async def sync_shell_session_node(
    db: AsyncSession, session: ShellSession, *, source: str = GraphSource.MANUAL.value
) -> GraphNode:
    """Create/refresh a shell access-session node and C2 spawn edge."""

    shell_node = await upsert_node(
        db,
        engagement_id=session.engagement_id,
        kind=GraphNodeKind.ACCESS_SESSION.value,
        label=f"shell {session.mode} {str(session.id)[:8]}",
        properties={
            "key": f"shell_session:{session.id}",
            "shell_session_id": str(session.id),
            "mode": session.mode,
            "status": session.status,
            "killchain_stage": KillChainStage.EXECUTION.value,
            "attack_tactic": "TA0002",
        },
        confidence=1.0,
        source=source,
    )
    if session.c2_session_id is not None:
        c2_session = await db.get(C2Session, session.c2_session_id)
        if c2_session is not None:
            c2_node = await sync_c2_session_node(db, c2_session, source=source)
            await upsert_edge(
                db,
                engagement_id=session.engagement_id,
                src_node_id=c2_node.id,
                dst_node_id=shell_node.id,
                kind=GraphEdgeKind.SPAWNED_SHELL.value,
                properties={"shell_session_id": str(session.id)},
                confidence=1.0,
                source=source,
            )
    return shell_node


async def sync_finding_node(
    db: AsyncSession, finding: Finding, *, source: str = GraphSource.MANUAL.value
) -> GraphNode:
    """Create/refresh a vulnerability node and optional objective edge."""

    properties: dict[str, Any] = {
        "key": f"finding:{finding.id}",
        "finding_id": str(finding.id),
        "severity": finding.severity,
        "status": finding.status,
    }
    if finding.killchain_stage is not None:
        properties["killchain_stage"] = finding.killchain_stage.value
    if finding.attack_tactic is not None:
        properties["attack_tactic"] = finding.attack_tactic
    if finding.attack_technique is not None:
        properties["attack_technique"] = finding.attack_technique
    node = await upsert_node(
        db,
        engagement_id=finding.engagement_id,
        kind=GraphNodeKind.VULNERABILITY.value,
        label=finding.title,
        properties=properties,
        confidence=1.0 if finding.status == "confirmed" else 0.6,
        source=source,
        company_id=finding.company_id,
    )
    if finding.objective_id is not None:
        objective = await db.get(Objective, finding.objective_id)
        if objective is not None and objective.engagement_id == finding.engagement_id:
            objective_node = await sync_objective_node(db, objective, source=source)
            await upsert_edge(
                db,
                engagement_id=finding.engagement_id,
                src_node_id=node.id,
                dst_node_id=objective_node.id,
                kind=GraphEdgeKind.SUPPORTS_OBJECTIVE.value,
                properties={"finding_id": str(finding.id)},
                confidence=node.confidence,
                source=source,
            )
    return node


__all__ = [
    "MAX_GRAPH_NODES",
    "MAX_PATHS",
    "MAX_PATH_DEPTH",
    "create_snapshot",
    "diff_snapshot",
    "find_paths",
    "list_graph",
    "list_snapshots",
    "load_node",
    "load_snapshot",
    "sync_c2_session_node",
    "sync_finding_node",
    "sync_objective_node",
    "sync_shell_session_node",
    "sync_target_asset_node",
    "upsert_edge",
    "upsert_node",
]
