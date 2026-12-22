# ADR-0006: Backend Consistency Hardening from Audit Findings

- Status: Accepted
- Date: 2026-12-23
- Context: Cross-cutting consistency audit of schema constraints, validation,
  scope extraction, finding PATCH semantics, playbook execution fields, graph
  key derivation, compose forwarding, and shared-kernel dependencies.

## Decision

1. **Tool-call source vocabulary:** define `ToolCallSource` and
   `TOOL_CALL_SOURCE_VALUES` in `sekira_core.domain`; update the
   `tool_calls.source` check constraint in the model and migration
   `0012_tool_call_sources` to allow `internal`, `shell`, `c2`, `mcp`, `skill`,
   `playbook`, `artifact`, and `traffic`.
2. **Production validation parity:** use the shared
   `RuntimeConfigMixin.validate_shared_production()` from both API and worker
   (see ADR-0003).
3. **Scope guard completeness:** extend `redis-cli` target parsing to cover
   `-u`/`--uri` as well as `-h`/`--host`, and ignore non-target metadata such
   as UUIDs, URL paths, and URLs inside command request bodies.
4. **Finding PATCH semantics:** nullable text fields are explicitly cleared via
   `*_provided` flags; explicit nulls for `attack_tactic`/`attack_technique` are
   rejected (use `killchain_stage: null` to clear stage metadata); verification
   metadata (`verified_by`, `verified_at`) is cleared for every status other
   than `confirmed`, including `false_positive`.
5. **Objective finding ownership:** `create_objective` validates `finding_id`
   belongs to the same engagement (404 otherwise).
6. **Playbook execution fields:** `retry` runs up to `retry + 1` attempts with a
   savepoint per attempt; `timeout_seconds` wraps each action in
   `asyncio.wait_for`. Attempts and timeout failures are persisted on the step.
7. **Graph key derivation:** `_derive_key` prioritizes the required identity
   fields per node kind and supports integer ports, matching
   `_REQUIRED_NODE_PROPERTY_GROUPS`.
8. **Compose configuration forwarding:** pass every documented `SEKIRA_*`
   setting from `.env.example` to the relevant API/worker service, including
   LLM private-base-url opt-in, sandbox network/workspace/timeout, shell policy,
   C2/audit retention, and `SEKIRA_OBJECTSTORE_*` credentials.
9. **Shared kernel decoupling:** extract `auth_context.py` (`AuthContext`,
   `normalize_email`, `require_roles`), `audit_log.py` (audit chain writer), and
   `log_writer.py` (`write_log`). Shared kernel modules no longer import feature
   slices; `auth`, `audit`, and `logs` re-export the shared symbols for
   compatibility. `maintenance.py` remains a platform scheduler that
   orchestrates audit retention.
10. **Documentation accuracy:** update stale "read-only tools" wording to
    describe policy-guarded and approval-gated tools.

## Consequences

- Positive: database constraints accept every registered tool source; API and
  worker production checks are aligned; scope and finding PATCH behaviour are
  predictable; playbook retry/timeout fields have real effects; graph keys are
  consistent across node kinds; compose forwards documented configuration;
  shared kernel no longer depends on feature slices; dependency graph remains
  acyclic.
- Negative: finding PATCH clients that relied on silently ignoring explicit
  nulls must now expect either a real clear (nullable fields) or a 422
  (attack metadata); worker production validation is stricter and now matches
  the API.
- Out of scope: frontend engagement creation form still lacks the required
  execution-gate inputs (RoE artifact, period, etc.); frontend is intentionally
  untouched by the backend refactor.
