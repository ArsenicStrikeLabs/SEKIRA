# Phase 1 — Engagement, Objective & LLM: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 1 · **Last verified:** 2026-12-20

Record status: **complete (post-audit hardening applied)**
Date: 2026-12-20
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/).

This note records how each Phase 1 roadmap requirement is implemented, the
design decisions made to keep the slice small and auditable, and the
verification performed.

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| CRUD for engagements, companies, target assets, and allow/deny scope rules | Migration `0003_phase1_engagement_llm`; models/services in `sekira.models`, `sekira.engagements`; routes under `/api/v1/engagements/{id}` for engagements, `/companies`, `/targets`, `/scope-rules`; engagement membership RBAC via `sekira.access` (global admin/operator required to write, admin bypass, creator auto-owner, viewer/auditor read-only, non-member 403); member management API; audit rows for every mutation | `test_phase1.py::test_engagement_scope_crud_validation_and_rbac`, `test_phase1_audit_fixes.py::test_phase1_global_viewer_cannot_write_and_members_api` |
| LLM profile `<provider>/<model>` with LiteLLM, fallback, test connection, and `llm_calls` recording | `sekira_core.model_ref` provider/model validation; `sekira.llm.LiteLLMGateway` over LiteLLM streaming completion; `sekira.llm_profiles` CRUD/validation/role resolution; `sekira.llm_runtime` fallback loop, per-attempt `llm_calls` rows, `metrics_daily` rollup; `OpenBaoSecretStore` for write-only API keys (`api_key_ref`, `secret_refs`); `POST /llm-profiles/{id}/test` records `role=test` calls and returns latency/error without leaking secrets | `test_phase1.py::test_llm_profile_crud_secrets_test_and_validation`, `test_fallback_recording_and_budget_exhaustion` |
| Objective CRUD with `target_stage`, ATT&CK tactic/technique, success criteria, and risk level | Migration/model `objectives`; `sekira.objectives` validates stage, 1:1 matching tactic, catalog technique, risk/status, company ownership, string lists, and period/scope constraints; routes `/engagements/{id}/objectives`, `/objectives/{id}` GET/PATCH/DELETE, `/execute`, `/cancel`; `objective.updated` SSE events | `test_phase1.py::test_engagement_scope_crud_validation_and_rbac`, `test_minimal_planner_executor_loop_stats_logs_and_sse` |
| Minimal planner–executor agent loop with read-only tools | `sekira.agent` (`prompts`, `tools`, `runtime`, `dispatcher`): planner returns a validated backward plan; executor loops with strict JSON decisions; read-only tools `engagement.get_scope`, `objective.get`, `attack.search_techniques`, `killchain.get_stage`; strict Pydantic arguments; untrusted-observation labeling; `agent_runs`, `agent_messages`, `tool_calls`, logs/audit/SSE events; budget guard (`iterations`, tokens, cost, tool calls, duration) stops with `budget_exhausted`; ARQ task `run_agent_run` in `apps/worker` (inline dispatcher only in tests/debug) | `test_phase1.py::test_minimal_planner_executor_loop_stats_logs_and_sse`, `test_fallback_recording_and_budget_exhaustion`, `test_run_get_list_and_cancel_endpoints` |
| LLM statistics and live logs over SSE | `GET /engagements/{id}/stats` aggregates `llm_calls` plus `metrics_daily` daily rollup with filters (`from`, `to`, `company_id`, `stage`, `tactic`, `model`, `role`, `profile_id`), per-model/per-role metrics, p50/p95 latency and TTFT, error/retry rates, and run stop-reason/tool-call stats; `GET /engagements/{id}/coverage`; append-only monthly partitioned `logs` table + `sekira.logs.write_log` writes DB row and `log` SSE event atomically; `GET /engagements/{id}/logs` filters/paginates; existing engagement SSE stream delivers live/replayed `log` events | `test_phase1.py::test_minimal_planner_executor_loop_stats_logs_and_sse`, `test_live_logs_over_engagement_sse_stream`, `test_phase1_logs_partition_append_only_and_runtime_grants` |
| SPA Phase 1 surfaces | React routes `/engagements`, `/engagements/$engagementId`, `/settings/llm`; engagement/scope/objective create forms, objective execute/cancel, stats summary, live SSE log panel; LLM profile create/test/delete with `configured` badge and write-only key input; nav enabled for Engagements and Settings | `npm --prefix apps/web run typecheck`, `npm --prefix apps/web test`, `npm --prefix apps/web run build`, Playwright smoke |
| Phase 1 audit hardening | Migration `0004_phase1_audit_hardening`; scope/target/URL validation, member management API, global RBAC write checks, engagement lifecycle gates (period, RoE, closed/archived mutations), terminal objective immutability, SSRF base URL protection, OpenBao ref restriction, bounded/clamped budgets, NUL-safe LLM output handling, stale run recovery, prompt persistence/read APIs, and daily coverage metrics | `test_phase1_audit_fixes.py` (10 tests covering validation, lifecycle, terminal states, LLM security/budget/retry, cancellation, stale recovery, and NUL output) |

## Additional Phase 0 follow-ups addressed

- **OpenBao-backed LLM secrets:** API and worker resolve `api_key_ref` from
  OpenBao KV v2 at call time using `SEKIRA_OPENBAO_TOKEN` or
  `SEKIRA_OPENBAO_TOKEN_FILE`. Writing a profile with `api_key` stores
  `{"api_key": ...}` at `openbao://kv/sekira/llm/{profile_id}`, records a
  `secret_refs` metadata row, and never returns the key or the internal path.
  Without a configured token, profiles that need a key fail with a recorded,
  sanitized error instead of falling back to plaintext storage.
- **Per-engagement authorization:** all engagement-scoped resources check
  membership and write role. Writing requires a global `admin`/`operator` role
  AND an engagement membership role of `owner`/`member`; global `viewer` and
  `auditor` accounts are read-only even if their membership row is `member`,
  engagement `viewer` cannot write, admin bypasses membership, non-member 403,
  and missing resources 404. Engagement creation is restricted to global
  `admin`/`operator`; deletion is restricted to an engagement owner or admin
  with global operator/admin role. Member management endpoints require an
  engagement owner or admin and retain at least one owner.
- **Logs and maintenance:** `logs` is monthly-partitioned and append-only with
  `logs_append_only`/`logs_no_truncate` triggers. `sekira_ensure_log_partitions`
  and `sekira_drop_expired_log_partitions` (90-day default) are called by the
  existing hourly maintenance loop.

## Fixed-stack notes and small schema extensions

The fixed stack is followed (LiteLLM 1.x, ARQ 0.26, FastAPI/SQLAlchemy/Pydantic,
PostgreSQL, SSE). The following extensions were needed to satisfy the roadmap
without adding new components:

- `engagements` gained `client_name`, starts/ends period, `roe_artifact_id`
  forward reference, `created_by`, `settings`, `updated_at`.
- `llm_profiles` stores role bindings in a separate `roles` JSONB list
  (`planner`, `executor`, `reporter`, `judge`) so role selection is explicit
  and queryable while `params` remains generation parameters only.
- `llm_calls` adds `cache_tokens`, `first_token_ms`, `is_fallback`, `attempt`,
  and status `budget_exhausted` beyond the documented minimal columns so the
  required statistics (cache tokens, TTFT, fallbacks, retry rate) are not
  fabricated. Every provider attempt, including failed/fallback/timeout
  attempts, is recorded.
- `metrics_daily` uses a surrogate `id` primary key plus a
  `UNIQUE NULLS NOT DISTINCT` dimension constraint (`uq_metrics_daily_dimensions`)
  because PostgreSQL primary keys cannot contain nullable dimensions and
  `stage`/`company_id`/`profile_id` are legitimately nullable.
- `tool_calls` includes `engagement_id` (per the "every operational table has
  engagement_id" principle) and `agent_runs` includes `error` for safe failure
  diagnostics.
- `objective.finding_id` and `objective.c2_session_id` are nullable forward
  references until findings/C2 tables arrive in later phases.
- `SEKIRA_AGENT_EXECUTION_MODE=worker` is the production path (ARQ job
  `run_agent_run`); `inline` runs the same loop inside the API process for
  deterministic tests and single-process debugging. Tests set `inline` in
  `conftest.py`.
- LiteLLM streaming is used to measure time-to-first-token; cost uses LiteLLM's
  cost helpers on a best-effort basis and reports 0 when a provider has no
  pricing data. Provider calls follow the ordered fallback list, plus one
  compatibility retry without `stream_options` when an OpenAI-compatible
  server rejects stream usage options; both the failed compatibility attempt
  and the retry are recorded as separate `llm_calls` attempts so cost and
  retry statistics remain predictable.

## Verification evidence

Commands run from the repository root (PostgreSQL 16 for backend tests):

```text
uv sync --all-packages
uv lock --check
uv run ruff check apps packages conftest.py            # pass
uv run ruff format --check apps packages conftest.py   # pass
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
uv run pytest                                          # 85 passed
uv run pip-audit                                       # no known vulnerabilities
npm --prefix apps/web run typecheck                    # pass
npm --prefix apps/web test                             # 15 passed
npm --prefix apps/web run build                        # pass
npm --prefix apps/web run test:e2e                     # 4 passed
make validate-deploy                                   # compose/scripts/Caddy/OTel pass
make cve-scan                                          # HIGH/CRITICAL gate pass
docker build -f deploy/containers/api.Containerfile    # pass
docker build -f deploy/containers/worker.Containerfile # pass
```

## Audit hardening (2026-12-20)

Phase 1 audit findings were resolved in migration
`0004_phase1_audit_hardening` and the Phase 1 services:

- Scope patterns are validated as host/IP/non-catch-all CIDR values, identical
  rules are rejected by a unique constraint, and target asset values, timestamp
  ordering, and tested/status consistency are enforced with 422 responses.
- NUL bytes, non-finite budget values, explicit-null PATCH fields, and oversized
  objective criteria lists are rejected instead of reaching PostgreSQL or being
  silently truncated.
- Engagement execution now requires active status, explicit `starts_at` and
  `ends_at` inside the current window, a non-null `roe_artifact_id`, an owner,
  a company, a target asset, and an allow scope rule. Closed engagements reject
  new objectives, and terminal objectives cannot be created directly, edited,
  deleted, cancelled, or re-executed.
- Global viewer/auditor accounts are read-only even with writable membership
  rows; member list/add/update/remove APIs are available to owners/admins.
- LLM base URLs reject loopback/private/link-local targets by default
  (`SEKIRA_LLM_ALLOW_PRIVATE_BASE_URLS=true` opts into private providers while
  keeping metadata endpoints blocked); OpenBao refs are restricted to
  `openbao://kv/sekira/llm/...`; keyless fallbacks run when a primary secret is
  unavailable; budgets are bounded, pre-capped per request, and post-clamped;
  stream-options retries are recorded as separate attempts.
- Planner plans must end at the objective target stage and reject
  approval-requiring stages/risk levels. Run cancellation interrupts in-flight
  LLM calls, stale worker retries fail cleanly, active runs are unique per
  objective, prompts are persisted, and run messages/tool calls are readable
  through the API. `metrics_daily` records daily asset coverage counts.
- Follow-up checks enforce combined `(kind, value)` validation on asset updates
  (including malformed URL/IPv6/invalid-port rejection), normalize naive/aware
  datetimes to UTC, return 422 for malformed provider URLs, sanitize NUL from
  untrusted LLM output (with rollback recovery so runs never remain stuck
  running), update objective status and audit on stale recovery, block terminal
  objective create/patch/delete shortcuts, and reject scope mutations on
  closed/archived or out-of-period engagements.

## Deferred by design

- Sandbox execution, PTY, MCP, C2 simulator, full kill switch: Phase 2.
- Agent chat threads/messages, skills, playbooks, findings/evidence object
  store, traffic capture: Phase 3.
- Graph/attack-path snapshots, full kill-chain board, ATT&CK coverage matrix:
  Phase 4.
- PDF/Markdown/JSON reports, full audit verification/retention/redaction
  pipeline, observability dashboards, backup/restore: Phase 5.
- High-impact stage actions remain blocked pending approval implementation;
  Phase 1 tools are read-only and cannot modify scope or execute commands.
- Cross-engagement validation of objective `finding_id`/`c2_session_id` and a
  dedicated success-criteria judge are deferred until the Phase 3 findings/C2
  tables and role-based judging workflow exist; Phase 1 closes objectives from
  the terminal run outcome and records all evidence for later evaluation.
