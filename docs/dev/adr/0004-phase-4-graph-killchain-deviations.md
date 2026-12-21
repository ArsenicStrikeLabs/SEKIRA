# ADR 0004 — Phase 4 Graph, Kill Chain & ATT&CK Implementation Notes

> **Status:** Accepted · **Audience:** Developer · **Phase:** 4 · **Last verified:** 2026-12-21

## Context

Phase 4 adds the attack graph, attack-path queries, snapshots/diffs, persisted
kill-chain transitions, an adaptive board, and an ATT&CK coverage matrix. The
target design in [`attack-graph.md`](../design/attack-graph.md) described the
core model; implementation needed a few concrete choices to keep state
consistent without adding extra services or tables.

## Decisions

1. **Snapshot payload storage.** `graph_snapshots` stores the serialized
   nodes/edges payload in a `data JSONB` column alongside `stats`. A separate
   snapshot-node/snapshot-edge table pair would duplicate the graph schema and
   complicate diffs; storing the payload keeps snapshots immutable and
   self-contained.
2. **Automatic graph synchronization.** Creating/updating an objective,
   creating/updating a finding, creating/checking-in/stopping a C2 session, and
   opening a shell session create or refresh the corresponding graph
   nodes/edges through `sekira.graph`. Manual API/tool upserts use the same
   idempotent natural-key path so there is one write implementation.
3. **Critical transition approvals.** `killchain.transition` persists every
   transition to `killchain_events` and publishes `killchain.updated`. Target
   stages `persistence`, `exfiltration`, and `impact` require a pending/approved
   single-use approval bound to `objective`, transition action, target stage,
   and `{from_stage, to_stage, attack_technique}` arguments. A missing approval
   opens a deduplicated pending request and returns
   `403 approval_required` with `details.approval_id`.
4. **ATT&CK matrix endpoint.** The existing `/attack-coverage` endpoint keeps
   its objective-derived shape for compatibility. A new
   `GET /engagements/{id}/attack-matrix` returns the full bundled catalog with
   objective, finding, and kill-chain event status counts so the SPA can render
   `not_tested` rows without hardcoding catalog data.
5. **Append-only snapshot/event grants.** `sekira_app` receives
   `SELECT, INSERT` on `graph_snapshots` and `killchain_events`; only
   `graph_nodes`/`graph_edges` are mutable. Graph writes require engagement
   write RBAC and audit rows; reads require engagement read RBAC.
6. **Path semantics.** Paths start at an explicit node or every `entry_point`
   node, end at an `objective` node, are cycle-free, filter out-of-scope and
   non-company nodes, and are bounded by depth (hard maximum 10), 20,000
   explorations, 500 candidates, and 100 results. The reported `depth` is the
   edge count (so `max_depth=1` permits one edge); `score` applies the
   documented confidence/weight formula. The original recursive CTE was
   replaced during the audit follow-up to prevent exponential fan-out.
7. **Race-safe upserts and graph cleanup.** Node/edge natural-key upserts catch
   the concurrent unique-index race inside a savepoint and update the winning
   row. `sekira_app` receives `DELETE` on graph nodes/edges for automatic
   cleanup when findings/objectives are unlinked or deleted; snapshots and
   kill-chain events remain append-only with database triggers as defense in
   depth.
8. **Single transition path.** Objective creation/update, agent tool, and
   operator REST transition all go through the same kill-chain service; stage
   changes via `PATCH /objectives/{id}` persist events and enforce critical
   approvals. Graph node/edge scope validation covers all target-like fields,
   including edges, with actor attribution in audit rows.

## Consequences

- Graph state is derived from existing engagement activity, so operators see a
  useful graph without extra manual steps.
- Snapshot diffs remain stable after graph mutations without schema
  duplication.
- Critical transitions are fail-closed and auditable through the existing
  approval workflow.
- No new runtime dependency beyond the fixed Phase 4 frontend stack
  (`@xyflow/react` 12 and `dagre` 1) was introduced.
