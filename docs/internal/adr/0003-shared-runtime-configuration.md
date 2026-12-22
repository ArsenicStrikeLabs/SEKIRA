# ADR-0003: Single Source of Truth for API and Worker Runtime Configuration

- Status: Accepted
- Date: 2026-12-22
- Context: Duplicated fields and validators between `sekira.config.Settings`
  and `sekira_worker.config.WorkerConfig`

## Context

`WorkerConfig` previously copied dozens of default fields (database, Redis,
OpenBao, artifact store, agent budgets, sandbox, WireGuard, shell, scope, MCP,
C2, approvals, traffic, playbooks, chat) and their derived properties
(`shell_allowlist_set`, `scope_blocked_*`). Changing API defaults risked the
worker drifting out of sync. Production validation rules were also duplicated
and had already diverged between the two processes.

## Decision

1. Create `RuntimeConfigMixin` (a Pydantic `BaseModel`) in `sekira/config.py`
   containing all shared runtime fields, positive-value validators, and derived
   properties.
2. `Settings` (API) and `WorkerConfig` (worker) inherit from the mixin.
   `Settings` only adds API-specific fields (secrets, session, TOTP, SSE, rate
   limits, partition maintenance, metrics, health cache) and API-specific
   production checks. `WorkerConfig` only adds ARQ/heartbeat fields and
   overrides the default `otel_service_name`.
3. Add `RuntimeConfigMixin.validate_shared_production()` as the single
   fail-closed production validation for shared settings: placeholder
   detection for connection/token endpoints, sandbox backend restrictions
   (`simulated`/`docker` rejected), artifact backend restrictions, and
   non-placeholder object-store credentials. Both `Settings` and
   `WorkerConfig` call it when `env == "production"`.
4. Remove duplicated fields/validators from both classes. Keep one
   `looks_like_placeholder` implementation in `sekira/config.py`, shared by
   both models.

## Consequences

- Positive: one place to change runtime defaults; API and worker stay in sync;
  shared positive-limit and production validators are inherited consistently.
- Negative: the worker depends on `sekira.config` (it already depended on it for
  `looks_like_placeholder`), so the API package must be available in the worker
  environment (it is installed in the workspace/container).
