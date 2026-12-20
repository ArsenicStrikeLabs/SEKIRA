# Attack Graph & Attack Path

> **Status:** Planned · **Audience:** Developer · **Phase:** 4 · **Last verified:** 2026-12-20

> This is a target design for Phase 4. The graph tables, APIs, SSE
> `graph.updated` publisher, and React Flow UI are **not implemented** in the
> current codebase.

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

| Kind | Meaning | Required properties |
| --- | --- | --- |
| `target` | In-scope asset/company | `asset_id`, `kind`, `value` |
| `host` | Discovered host | `ip`, `hostname`, `os` |
| `service` | Service/port/protocol | `port`, `protocol`, `banner` |
| `vulnerability` | Validated weakness | `cve`, `cwe`, `cvss` |
| `credential` | Credential/simulated session reference | `type`, `scope` |
| `access_session` | Simulated shell or C2 session | `session_id`, `protocol` |
| `action` | Executed step | `tool_call_id`, `playbook_step` |
| `objective` | Goal and success criteria | `objective_id`, `target_stage` |
| `entry_point` | Simulation starting point | `asset_id` |

Every node has `properties.killchain_stage` and
`properties.attack_technique`. Stage values use the enum in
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

Nodes and edges must have `confidence` (0–1), `source` (`agent`, `playbook`,
`tool`, `manual`), `evidence_artifact_id`, `first_seen`, and `last_seen`.
`evidence_artifact_id` is `NULL` when evidence is not yet available.

Updates are idempotent. The natural key uses
(`engagement_id`, `kind`, `properties->>'key'`) and a hash to prevent
duplicates when a tool reports the same thing repeatedly.

## Attack Path

Definition: a simple, cycle-free path from an `entry_point` node to an
`objective` node.

```text
path_score = min(edge.confidence) * product(node.weight) * objective_weight
```

Rules:

- Edges with status `hypothesis` are marked and are not reported as `confirmed`
  without validation.
- Paths that violate scope are never displayed. Queries filter by `company_id`
  and allowlist.
- Default depth limit is 10. The UI displays at most 100 paths.
- Paths passing through an `access_session` display a C2 or shell label.
- Each path includes the list of stages and ATT&CK techniques traversed.

The recursive CTE query is in
[`../architecture/data-model.md`](../architecture/data-model.md). Required indexes:

```sql
CREATE INDEX idx_graph_edges_src ON graph_edges(engagement_id, src_node_id);
CREATE INDEX idx_graph_edges_dst ON graph_edges(engagement_id, dst_node_id);
```

## Events & Updates

- Internal tools and playbooks call `graph.upsert_node` and `graph.upsert_edge`
  with scope validation.
- Every change writes an `events` row of type `graph.updated` containing
  `{node_ids, edge_ids, reason, run_id, stage, technique}`.
- SSE forwards the event to the SPA.
- `graph_snapshots` snapshots are created at run end, before and after large
  playbooks, and when the operator requests a manual snapshot.
- The UI shows diffs between snapshots: new, changed, and removed nodes/edges.

## Visualization

Fixed visualization stack:

- **@xyflow/react 12** to render the graph.
- **dagre 1** for left-to-right layout.
- **React 19** and **Zustand 5** for position and filter state.

UI features:

- Nodes are grouped by company, target, or kind with collapsible groups.
- Filters: kind, minimum confidence, source, finding status, kill-chain stage,
  ATT&CK tactic, ATT&CK technique, and paths to the selected objective.
- Actions: select start/end to compute paths, highlight paths, and open the node
  detail panel.
- The detail panel displays properties, evidence, related findings, related
  commands/logs, and related C2 sessions.
- Render limit is 500 nodes. Above that limit, the UI uses clustering and
  level-of-detail.
- Severity and confidence colors use an accessible palette with labels and
  icons.

## Integration with Other Features

- **Findings** link `finding.node_id` to a graph node. Creating a finding
  automatically creates a `supports_objective` edge when relevant.
- **Objectives** become `objective` nodes. Progress is computed from paths that
  reach the node and from verified findings.
- **C2 sessions** become `access_session` nodes with `c2_checkin` and
  `spawned_shell` edges.
- **Playbooks and agents** use graph tools. The agent does not write SQL
  directly.
- **Reports** export the relevant Attack Path subgraph as JSON and SVG into a
  object-store appendix.
- **ATT&CK coverage** is computed from `action` and `objective` nodes that have
  an `attack_technique`.