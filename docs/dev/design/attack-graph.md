# Attack Graph & Attack Path

> **Status:** Current · **Audience:** Developer · **Phase:** 4 · **Last verified:** 2026-12-21

Phase 4 is implemented: graph tables/API, `graph.updated` events, bounded
attack-path traversal, snapshots/diffs, and the React Flow + dagre SPA pages.
Implementation details and the audit follow-up are summarized at the end.

## Purpose

- Present the simulation state as a traceable graph: from the entry point to the
  objective, with evidence and confidence for each step.
- Produce **Attack Paths** ranked by priority for reporting and operator
  decision-making.
- Map every node and edge to a kill-chain stage and MITRE ATT&CK technique.
- Preserve provenance: every node/edge knows its creator (agent, playbook, tool,
  operator) and its evidence artifact.

The graph is a representation of authorized simulation results within an
engagement. The graph is not a recommendation for real-world attacks.

## Node & Edge Model

### Nodes (`graph_nodes.kind`)

The service and database enforce a minimal identity group per kind so malformed
nodes cannot dodge scope extraction:

| Kind | Meaning | Required property (at least one per listed group) |
| --- | --- | --- |
| `target` | In-scope asset/company | `value` |
| `host` | Discovered host | `host`, `hostname`, or `ip` |
| `service` | Service/port/protocol | `port` |
| `vulnerability` | Validated weakness | `finding_id`, `cve`, or `cwe` |
| `credential` | Credential/simulated session reference | `type` |
| `access_session` | Simulated shell or C2 session | `session_id`, `c2_session_id`, or `shell_session_id` |
| `action` | Executed step | `tool_call_id`, `playbook_step`, or `action` |
| `objective` | Goal and success criteria | `objective_id` |
| `entry_point` | Simulation starting point | `asset_id` or `target` |

Nodes may carry `properties.killchain_stage`, `properties.attack_tactic`, and
`properties.attack_technique`; supplied stage metadata is validated against the
catalog. Stage values use the enum in
[`../architecture/kill-chain.md`](../architecture/kill-chain.md).

### Edges (`graph_edges.kind`)

- `resolves_to`
- `runs_service`
- `exposes`
- `reaches`
- `exploitable_via`
- `requires`
- `yields_access`
- `supports_objective`
- `leads_to`
- `related_to`
- `spawned_shell`
- `c2_checkin`

Nodes and edges have `confidence` (0–1), `source` (`agent`, `playbook`,
`tool`, `manual`), `evidence_artifact_id`, `first_seen`, and `last_seen`.
`evidence_artifact_id` is `NULL` when evidence is not yet available.

Updates are idempotent. A node's natural identity is
(`engagement_id`, `kind`, `properties.key`) backed by a unique expression
index; edges are unique on (`engagement_id`, `src_node_id`, `dst_node_id`,
`kind`). Concurrent upserts recover from the unique-index race inside a
savepoint and update the winning row.

## Attack Path

Definition: a simple, cycle-free path from an `entry_point` node (or an explicit
start node) to an `objective` node.

```text
path_score = min(edge.confidence) * product(node.weight) * objective_weight
```

Rules:

- Edges with properties `status: "hypothesis"` are marked as hypothesis paths.
- Out-of-scope nodes and nodes outside the requested `company_id` are excluded
  before traversal; target-like properties on nodes and edges are scope-checked
  when written.
- Default depth limit is 10 (hard maximum 10). The UI displays at most 100
  paths. Path `depth` is the edge count.
- Traversal is bounded by `MAX_PATH_EXPLORATIONS` (20,000) and
  `MAX_PATH_CANDIDATES` (500) so dense graphs cannot cause unbounded recursive
  fan-out. Results are sorted by score and truncated to the requested limit.
- Each path includes node/edge IDs, stages, ATT&CK techniques, confidence,
  score, and the hypothesis flag.

Required indexes are created in migration `0009_phase4_graph_killchain`:

```sql
CREATE UNIQUE INDEX uq_graph_nodes_natural_key
  ON graph_nodes (engagement_id, kind, (properties->>'key'))
  WHERE properties ? 'key';
CREATE INDEX ix_graph_edges_src ON graph_edges(engagement_id, src_node_id);
CREATE INDEX ix_graph_edges_dst ON graph_edges(engagement_id, dst_node_id);
```

## Events & Updates

- Internal tools, REST writes, and automatic sync call `graph.upsert_node` /
  `graph.upsert_edge` with scope validation and attribution.
- Every change writes an `events` row of type `graph.updated` containing
  `{node_ids, edge_ids, stage, technique}` and SSE forwards it to the SPA.
- Snapshots are created through the operator REST endpoint
  (`POST /engagements/{id}/graph/snapshots`), capped at 1,000 nodes/5,000 edges,
  and store the serialized nodes/edges in `graph_snapshots.data`.
- Snapshot diffs compare added/removed nodes and edges plus changed node/edge
  fields (including properties, confidence, source, company/evidence links, and
  timestamps) against the current graph or another snapshot (`?against=`).

## Visualization

The fixed visualization stack is used:

- **@xyflow/react 12** to render the graph.
- **dagre 1** for left-to-right layout.
- **React 19**; graph filter/selection state uses local component state (Zustand
  remains available for other ephemeral UI state).

UI features implemented:

- Filters: kind, source, minimum confidence, kill-chain stage, and ATT&CK
  technique.
- Actions: select any start/objective node to compute paths, highlight the
  selected path, inspect node properties, capture snapshots, and diff snapshots
  against the current graph or another snapshot.
- Render limit is 500 nodes with a visible truncation warning
  (`truncated`/`total_nodes` in the API response). Collapsible grouping and
  above-500-node clustering are not implemented yet.
- Snapshot capture is hidden for read-only viewer accounts; graph and query
  errors render in the page.

## Integration with Other Features

- **Findings** link `finding.node_id` to a graph node. Creating a finding
  creates/links a `vulnerability` node and a `supports_objective` edge when an
  objective is linked; changing or clearing `objective_id` removes stale
  `supports_objective` edges; unlinking or deleting a finding removes the
  auto-created node.
- **Objectives** become `objective` nodes and are refreshed on transitions;
  deleting a draft objective removes its node.
- **C2 sessions** become `access_session` nodes with `c2_checkin` and
  `spawned_shell` edges.
- **Playbooks and agents** use graph tools; agents also have
  `attack.map_technique` and `graph.find_paths`.
- **Reports** include the attack-path graph summary and computed paths in the
  shared report context and artifact appendix (Phase 5 reports).
- **ATT&CK coverage** is computed from kill-chain events, confirmed findings,
  and objective metadata across the full bundled catalog
  (`GET /engagements/{id}/attack-matrix`).

## Implementation Notes (Current)

- Migration `0009_phase4_graph_killchain` creates `graph_nodes`, `graph_edges`,
  `graph_snapshots`, and `killchain_events`; migration `0010_phase4_audit_fixes`
  adds append-only triggers for snapshots/events, integrity constraints, and
  runtime `DELETE` grants for graph node/edge cleanup.
- All target-like properties on graph nodes/edges are scope-checked (not only
  the first matching field), including `hostname`; node kinds enforce minimal
  required property groups in service and database constraints.
- Graph writes and scope decisions record actor attribution (user/agent);
  read-only viewers can read graph/coverage but cannot mutate or capture
  snapshots.
- `GET /engagements/{id}/graph/paths` uses bounded in-service traversal after
  loading and scope/company-filtering engagement nodes/edges instead of the
  original unbounded recursive CTE. Path depth is the edge count and
  `max_depth=1` allows only one-edge paths.
- Snapshot payloads live in `data`; diffs cover node and edge changes. Snapshot
  listing is bounded (`limit`, default 50/max 200).
- The SPA uses the fixed `@xyflow/react` 12 + dagre 1 stack with lazy-loaded
  routes (code splitting), non-draggable controlled nodes, path highlighting,
  node detail JSON, snapshot diff details, and live SSE invalidation.
- See [ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md) for the
  implementation decisions and audit follow-up.
