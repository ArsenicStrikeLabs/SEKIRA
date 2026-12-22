# ADR-0002: In-Transaction Domain Event Bus for Cross-Module Integration

- Status: Accepted
- Date: 2026-12-22
- Context: Dependency cycles `approvals <-> playbooks` and
  `objectives -> agent.runtime -> agent.tools -> objectives`

## Context

`approvals` lazily called `playbooks.fail_playbook_run_for_approval`, while
`playbooks` called `approvals.create_approval`. In addition, `objectives`
imported `default_run_budget` from `agent.runtime`, while the agent runtime used
tools that eventually required `objectives`. Both created circular dependencies
that complicated reasoning and testing.

## Decision

1. Add `sekira/events/bus.py` with an in-transaction domain event handler
   registry (`register_event_handler`, `dispatch_event_handlers`).
   `publish_event` still writes the event row and emits `pg_notify`, then calls
   registered handlers for that event type using the same `AsyncSession`.
2. `approvals` no longer imports `playbooks`. When an approval expires,
   `approvals` only publishes `approval.decided` (status `expired`).
   `playbooks` registers `_on_approval_decided`, which fails the waiting
   step/run in the same transaction.
3. Move `default_run_budget` and the `AgentRuntimeSettings` protocol into
   `sekira/llm_runtime.py` (the lowest layer that understands budgets).
   `agent.runtime` and `objectives` both import from there; `agent.runtime`
   still re-exports the old symbol for compatibility.
4. Move `EventRecord` into `sekira/events/record.py` so `bus` and `service` do
   not import each other.

## Consequences

- Positive: dependency graph is acyclic; event consumers react atomically in
  the producer's transaction; handler failures roll back the transaction
  (no half-applied side effects).
- Positive: the playbook handler keeps the previous synchronous expiry
  behaviour without polling.
- Negative: handler registration order matters. The application loads all
  plugins through `bootstrap.load_plugins()`, and the playbook module registers
  its handler on import; integration tests always load the app through `main`.
- Note: operator approve/deny decisions remain handled by the decision route
  because resuming execution requires `Settings`.
