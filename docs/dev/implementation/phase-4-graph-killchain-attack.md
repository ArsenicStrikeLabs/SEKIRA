# Phase 4 — Graph, Kill Chain & ATT&CK: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 4 · **Last verified:** 2026-12-21

Record status: **complete**

Date: 2026-12-21
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/) and
> [`../design/attack-graph.md`](../design/attack-graph.md).

This note records how each Phase 4 roadmap requirement is implemented, the
audit decisions made to keep the new surfaces consistent and testable, and the
verification performed. Integration decisions are recorded in
[ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md).

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Node/edge graph with stage and technique | Migration `0009_phase4_graph_killchain` creates `graph_nodes`, `graph_edges`, `graph_snapshots`, and `killchain_events`; `sekira.graph` validates node/edge kinds, confidence, provenance, redacted/size-bounded properties, stage/tactic/technique metadata, company/artifact references, and scope targets; idempotent natural-key upserts publish `graph.updated`; objectives, findings, C2 sessions, and shells auto-sync graph state; REST endpoints under `/engagements/{id}/graph/nodes` and `/graph/edges` | `test_phase4.py::test_phase4_graph_paths_snapshots_and_rbac`, `test_phase4.py::test_phase4_c2_finding_and_shell_graph_integration` |
| Attack paths, snapshots, and diffs | `sekira.graph.find_paths` uses bounded cycle-free traversal (depth/result/exploration caps, scope and company filtering, objective-only termination, confidence/weight scoring, stage/technique lists, hypothesis marking); topology snapshots store serialized payloads and diffs cover added/removed/changed nodes and edges against the current graph or another snapshot | `test_phase4.py::test_phase4_graph_paths_snapshots_and_rbac`, `test_phase4.py::test_phase4_audit_paths_snapshots_killchain_validation_and_coverage` |
| React Flow + dagre viewer with filters and path highlighting | SPA `/engagements/$engagementId/graph` uses the fixed `@xyflow/react` 12 + `dagre` layout with kind/source/stage/technique/confidence filters, path selection/highlighting, node detail JSON, snapshot capture, and snapshot diff summary; live `graph.updated`/`killchain.updated` SSE refreshes | `npm --prefix apps/web run typecheck`, `npm --prefix apps/web test`, `npm --prefix apps/web run build` |
| Adaptive kill-chain board and ATT&CK coverage matrix | `sekira.killchain` persists transitions in `killchain_events`, requires matching single-use critical approvals for `persistence`/`exfiltration`/`impact`, publishes `killchain.updated`, and refreshes the objective graph node; `killchain_coverage` adds event counts/statuses/latest timestamp; `stats.attack_matrix` returns the full bundled ATT&CK catalog with objective/finding/event counts; endpoints `GET /engagements/{id}/killchain/events` and `/attack-matrix`; SPA `/engagements/$engagementId/killchain` renders the board, event timeline, and tactic/technique matrix | `test_phase4.py::test_phase4_killchain_events_critical_approval_and_attack_matrix` |
| Objective-driven backward planning and forward execution | Existing Phase 1 planner–executor flow remains the planning/execution engine; Phase 4 adds graph tools (`graph.upsert_node`, `graph.upsert_edge`, `graph.find_paths`, `attack.map_technique`), persists kill-chain transitions, lets plans include critical stages while execution stays approval-gated, and links objectives/findings/C2/shells into the graph so plans and evidence share one traceable model | `test_phase4.py::test_phase4_killchain_events_critical_approval_and_attack_matrix`, `test_phase4.py::test_phase4_audit_planner_allows_critical_stage_and_cost_fallback` |

## Audit hardening

- **RBAC and audit:** graph reads require engagement read access; node/edge and
  snapshot writes require engagement write access and write audit rows.
  Viewer accounts cannot mutate the graph.
- **Untrusted data:** graph labels/properties and kill-chain evidence are
  redacted and JSON-safe/finite; node property payloads are bounded to 16 KB;
  node/edge enums and confidence bounds are enforced in both service and
  database check constraints.
- **Scope:** target-like graph node writes run through the runtime scope guard;
  agent tool arguments also pass the shared target-extraction middleware.
- **Idempotency and provenance:** nodes upsert on
  `(engagement_id, kind, properties.key)` via a unique expression index; edges
  are unique on `(engagement_id, src_node_id, dst_node_id, kind)`; updates
  preserve `first_seen` and refresh `last_seen`.
- **Path safety:** recursive traversal prevents cycles, restricts termination to
  `objective` nodes, enforces depth/result limits, and returns only engagement
  nodes/edges.
- **Failure safety:** critical transitions are fail-closed until an approved,
  unexpired, single-use approval matches the exact transition scope; replays
  and mismatches are rejected. `sekira_app` cannot update snapshots or
  kill-chain events.
- **Frontend:** the graph viewer uses only the fixed stack, renders bounded
  results, and reacts to server SSE events rather than trusting local state.

## Audit follow-up (2026-12-21)

A Phase 4 audit found and fixed gating, graph, frontend, and documentation gaps:

- **Objective PATCH / operator transitions:** stage changes through
  `PATCH /objectives/{id}` and new operator endpoint
  `POST /engagements/{id}/killchain/transition` use `transition_objective`, so
  critical approval gating and `killchain_events` cannot be bypassed.
- **Scope and validation:** every target-like node/edge property (including
  `hostname`) is scope-checked; minimal per-kind identity properties are
  enforced in service and database constraints; edges are scope-validated.
- **Paths and upserts:** path depth is the edge count with bounded traversal
  (20,000 explorations / 500 candidates) preventing dense-graph fan-out; node
  and edge upserts recover from concurrent unique-key races via savepoints.
- **Snapshots and cleanup:** diffs include node/edge provenance/timestamp
  changes; snapshots are capped and listings bounded; finding/objective
  mutations and deletes remove stale edges/nodes; explicit `node_id: null`
  unlinks without auto-resync.
- **Kill-chain integrity:** evidence size/format and tactic/technique is
  validated; coverage includes `running`; DB constraints and append-only
  triggers protect snapshots/events; `sekira_app` gains delete only for
  node/edge cleanup.
- **Audit/agent/LLM integration:** graph tool and REST writes carry actor
  attribution; tool results include `details.approval_id`; planner accepts
  critical-stage plans; connection tests reject empty output; unpriced models
  receive a conservative fallback cost estimate.
- **Frontend/tests/docs:** kill-chain SSE reacts to finding/graph updates;
  graph UI adds snapshot-against selection, edge diff details, role-gated
  capture, full start-node selection, truncation/error states, non-draggable
  controlled nodes, and lazy route code splitting; added backend and web
  coverage for these paths and synced docs/CHANGELOG.

## Verification evidence

Commands run from the repository root with PostgreSQL 16 for backend tests:

```text
.venv/bin/pytest -q                                 # 119 passed
.venv/bin/ruff check apps packages conftest.py      # pass
.venv/bin/ruff format --check apps packages conftest.py  # pass
.venv/bin/mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
npm --prefix apps/web run typecheck                 # pass
npm --prefix apps/web test                          # 32 passed
npm --prefix apps/web run build                     # pass
make docs-check                                     # pass
```

## Known deviations

See [ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md): snapshots
store their payload in `data`, objectives/findings/C2/shells auto-sync into the
graph, critical transitions require single-use approvals, and the full catalog
matrix uses a new `/attack-matrix` endpoint while `/attack-coverage` keeps its
legacy shape. Group collapsing and above-500-node clustering remain future UI
work.
