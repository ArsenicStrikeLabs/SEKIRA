# Changelog

All notable changes to SEKIRA are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Phase 2 sandbox, shell, MCP, and C2: fail-closed rootless Podman + gVisor `runsc` runtime (`sekira.sandbox`) with read-only root, dropped capabilities, `no-new-privileges`, non-root UID, resource limits, seccomp/AppArmor profiles, internal sandbox network, and a test-only simulated backend rejected in production; per-engagement workspace volume and ephemeral MCP containers.
- Phase 2 shell sessions and terminal: shell command allowlist, path restriction, timeout/output cap, per-session rate limit, high-impact rejection with `approval_required`, redacted `command_logs`, `shell.output` SSE, REST shell endpoints, and line-oriented policy-guarded PTY WebSocket `/api/v1/sessions/{id}/pty` with xterm.js 5 terminal UI.
- Phase 2 runtime scope guard in agent tool middleware and execution services (default deny, deny-wins, DNS/CIDR/IP/domain/port/protocol matching, always-blocked metadata/link-local/loopback/control-plane destinations, audited `scope.check` decisions) plus per-engagement WireGuard egress policy rendering/templates.
- Phase 2 MCP registry (`mcp_servers`, `mcp_tool_permissions`), stdio/streamable HTTP validation, OpenBao-only `kv/sekira/mcp/...` credential refs, default-deny per-tool permissions (`read`/`execute`/`network`/`write_artifact`, `requires_approval`, target allowlist), health/tools endpoints, JSON-RPC tool calls, and `mcp.list_tools`/`mcp.call_tool` agent tools.
- Phase 2 lab-only C2 simulator (`c2_sessions`, `c2_events`) with synthetic check-ins, shell spawning, objective intake validation, stop/kill lifecycle, `c2.session.updated` SSE, and `c2.list_sessions`/`c2.open_shell` tools.
- Phase 2 kill switch for engagements, shell sessions, and C2 sessions: cancels runs/objectives, kills containers/PTYs/C2 sessions, emits `system.killswitch` SSE, latches `engagements.kill_switched_at` until operator reset, rejects subsequent execution, and records audit rows.
- Phase 2 security/audit work: deterministic secret redaction before logs/audit/command logs/tool results/MCP output; `verify_audit_chain`; admin/auditor audit-log read and chain-verification endpoints; hourly chain verification + retention metadata (append-only preserved) and 90-day `c2_events` retention.
- Phase 2 hardening (2026-12-21): migration `0006_phase2_audit_chain_anchor` with singleton `audit_chain_state` anchor for tail-deletion/truncation/wipe detection; `deploy/containers/sandbox.Containerfile` (`sekira-sandbox:local`) and one-shot compose `sandbox-image` service; `deploy/sandbox/install-host-profiles.sh` to install/verify seccomp, AppArmor, host `runsc`, and `containers.conf` runtime registration; pinned Podman 5.8.11 remote CLI and `HOME=/tmp` in api/worker images; per-destination `allowed_targets` in egress policy; C2 session selector in the SPA objective form.
- Phase 2 SPA pages/routes: `/engagements/$engagementId/sessions`, `/engagements/$engagementId/terminal` (xterm.js), `/settings/mcp`, plus engagement links and kill-switch controls.
- Phase 1 engagement scope CRUD: engagements, companies, target assets, and allow/deny scope rules with membership RBAC, period validation, audit rows, and per-engagement read/write checks.
- Phase 1 objective CRUD validated against the kill-chain stage→tactic mapping and ATT&CK catalog, with success criteria, constraints, risk levels, execution/cancellation, and `objective.updated` SSE events.
- Phase 1 LLM profiles with LiteLLM `<provider>/<model>` validation, ordered fallbacks, per-profile role bindings, write-only OpenBao API keys, `configured` status, connection tests, and per-attempt `llm_calls` recording.
- Minimal planner–executor agent runtime with strict JSON plans, four read-only tools, `agent_runs`/`agent_messages`/`tool_calls` persistence, tool-call and run events, budget guard, and ARQ worker execution (`run_agent_run`).
- LLM statistics endpoints (totals, per model, per role, p50/p95 latency and TTFT, error/retry rates, run stop reasons, daily `metrics_daily` rollup) and company coverage.
- Append-only monthly partitioned `logs` table, hourly partition maintenance, filtered/paginated log API, and live `log` SSE events written atomically with each log row.
- SPA pages for engagements, engagement scope/objectives/stats/live logs, and LLM settings; enabled Engagements and Settings navigation.
- Database-backed login throttling with per-account and per-IP windows, `Retry-After` responses, and pre-Argon2 rate checks.
- Atomic TOTP replay protection via per-user last-used time-step storage and strict six-digit ASCII validation.
- Absolute session lifetime (`SEKIRA_SESSION_ABSOLUTE_TTL_SECONDS`) alongside sliding expiry.
- Engagement and engagement-membership tables with SSE ACL checks, plus membership/role-scoped `/me/stream` notifications.
- SSE connection limits per user and globally, bounded broadcaster dispatch queue with overflow catch-up, bulk event fetching, and periodic session/role revalidation for open streams.
- Append-only, hash-chained `audit_logs` table with structured records for login failures/success, logout, refresh, user changes, and SSE connections.
- Minimal `engagements` / `engagement_members` authorization model for the Phase 0 engagement stream.
- Event payload schemas per event type, JSON finite-value validation, and `clock_timestamp()` event timestamps.
- Event partition maintenance functions, a 12-month ahead partition window, and 30-day expired partition retention job.
- Least-privilege `sekira_app` runtime role, separate migration/owner connection, and PostgreSQL triggers blocking `TRUNCATE` on append-only tables.
- CSP headers/meta, server-side SPA route gating in Caddy and the Node static server, web/API rate limiting, request body limits, and explicit localhost HSTS exclusion.
- Regression tests for authentication/session races, TOTP replay, CSRF/body limits, SSE ACL/ordering/limits/revalidation, database integrity, partition maintenance, deployment hardening, frontend CSP/route guards/SSE hook behavior, and sandbox-runner execution API.
- Makefile and CI targets for `pip-audit`, CycloneDX SBOM generation, Trivy CVE scanning, deployment validation, and Playwright e2e coverage for real login, RBAC, and SSE status.
- `CHANGELOG.md`, Phase 0 stack-deviation ADR, and production configuration validation rejecting placeholder secrets, insecure cookies, and missing trusted origins.

### Changed

- Phase 2 documentation and implementation record: marked Phase 2 implemented across roadmap/architecture/data-model/API/security/user docs, added `docs/dev/implementation/phase-2-sandbox-shell-mcp-c2.md` and ADR 0002 for MCP JSON-RPC transport, simulated test backend, line-oriented PTY bridge, and operator-provisioned WireGuard gateway notes.
- Compose builds `sekira-sandbox:local` via the `sandbox-image` helper, mounts the host rootless Podman socket (`CONTAINER_HOST`, `SEKIRA_PODMAN_SOCKET`/`GID`), seccomp/AppArmor profiles, and shared `wireguard_config` volume in `api`/`worker`, and exposes Phase 2 sandbox backend/runtime/image/seccomp settings; `.env.example` documents sandbox/shell/WireGuard/retention configuration. xterm.js 5.5 added to the web app.
- Worker config mirrors API production validation and rejects `SEKIRA_SANDBOX_BACKEND=simulated` in production; MCP streamable HTTP RPCs execute inside sandbox `run_ephemeral` (no direct API `httpx` calls and no automatic redirects); `credential_refs` are resolved and injected alongside legacy credential keys.
- Reorganized documentation by audience and status: added `docs/README.md` as the single documentation index, moved client/marketing pages to `docs/user/`, split developer docs into `docs/dev/architecture/` (current), `docs/dev/design/` (planned), `docs/dev/implementation/` (historical), and `docs/dev/adr/`, annotated implemented vs planned features/endpoints/tables, deduplicated the tech-stack table, normalized ADR/doc filenames, and added `scripts/check_docs.py` plus `make docs-check` and CI validation.
- Restructured the root README into a user-facing landing page (authorized-use warning, current capabilities, screenshot, Podman quick start, workflow, security summary, docs links) and moved development/security details into `CONTRIBUTING.md` and `SECURITY.md`.
- Added `arq` and LiteLLM 1.x to the API runtime dependencies and made the worker depend on the shared API package for the agent runtime; worker job timeout now defaults to 300 seconds.
- Compose exposes optional `SEKIRA_OPENBAO_TOKEN` to the API/worker for KV v2 LLM key resolution and pins `SEKIRA_AGENT_EXECUTION_MODE=worker` in the API service.
- Separated JWT signing keys from TOTP at-rest encryption keys, with key IDs, previous-key rotation support, and a `sekira rotate-totp-keys` CLI command.
- Replaced the Bitnami Legacy MinIO image with a pinned Apache-2.0 SeaweedFS S3-compatible object store and updated readiness probing.
- Replaced the OpenBao dev-mode service with a pinned, raft-backed deployment whose data volume persists generated unseal material and the root token.
- Hardened every compose service with read-only root filesystems, non-root users, dropped capabilities, `no-new-privileges`, PID/memory/CPU limits, and isolated `edge`/`control` networks.
- Added a non-root Caddy container image, pinned Python dependency security updates (FastAPI 0.168.3, Starlette 1.11.1, pytest 9.0.3; Node dependencies unchanged), and disabled wildcard proxy trust in the API entrypoint.
- Playwright now uses a system Chromium fallback locally and runs against the real API in CI (with a deterministic local mock fallback).
- Sandbox-runner is health-only by default; its opt-in JSON execution API requires a bearer token and enforces rate/worker/output/time limits with structured audit logs.

### Fixed

- Phase 2 execution hardening: shell policy denies shell operators/path escapes/high-impact executables/config-file flags (`curl -K/--config`, `wget -i/--input-file`) and validates attached short-option paths; scope middleware denies out-of-scope targets before handlers including curl `--proxy`/`--proxy1.0`/`--socks*`/`--resolve`/`--connect-to`, wget `-e`/`--execute` proxy settings, inline `--url=`, multiple URLs, IPv4-mapped/decimal/shorthand addresses and CIDRs, and bare hostname/IP arguments (with false-positive filtering for filenames/versions/placeholder domains); C2 metadata rejects secret values and check-ins respect the engagement kill switch; MCP config rejects plaintext credentials/prefix-key secrets and blocked/loopback/DNS-resolved URLs, target extraction covers key variants/embedded URLs/`args`/bare hosts, health/tools RPCs require admin and respect kill switches, global server configs are admin-only, and tool listing is audited; audit verification detects chain tampering/tail deletion/truncation/wipe, runtime sandbox failures are audited/logged, and kill switch rejects subsequent shell/C2/MCP execution until reset.
- Phase 2 redaction/deployment/frontend hardening: redaction covers quoted JSON secrets, prefixed env/HTTP keys (`DB_PASSWORD`, `OPENAI_API_KEY`, `X-API-Key`), `SECRET_KEY`, and Basic/Bearer credentials; egress allowlists exclude blocked/denied hostnames, subtract mapped IPv6 ranges, and bind ports per destination; deployment images include Podman 5.8.11 CLI, `HOME=/tmp`, complete sandbox tools (`ip`, `wget`, `nmap`, etc.), and host profile installer; SPA terminal/sessions controls follow membership/kill-switch state, MCP mutation errors are shown, and objective intake supports `c2_session_id`.
- Code scanning hardening: WireGuard egress policy files use canonical UUID hashes plus containment checks (no user-controlled path components), egress allowlists subtract deny rules and always-blocked metadata/control-plane ranges, CLI JSON responses write through an explicit stdout binary helper so one-time TOTP output never traverses logging abstractions, and the legacy sandbox-runner exec boundary is documented as an intentional token-gated isolated capability.

- Phase 1 audit hardening: validated scope patterns/target assets, rejected NUL bytes and non-finite budgets with 422, enforced explicit-null PATCH errors, blocked global viewer/auditor writes, added engagement member management API, and enforced engagement status/period/prerequisite gates plus immutable terminal objectives.
- Hardened LLM handling: blocked SSRF-prone base URLs (with opt-in private-network flag), restricted OpenBao secret refs to `kv/sekira/llm/`, let keyless fallbacks run when primary secrets are missing, capped and clamped run budgets, recorded stream-options retries as attempts, and persisted prompt/read APIs for run messages and tool calls.
- Hardened agent runs: plans must end at the objective target stage and respect approval/risk gates, cancellation interrupts in-flight LLM calls, stale worker retries fail cleanly, active runs are unique per objective via partial index, and `metrics_daily` now records asset coverage.
- Follow-up Phase 1 audit fixes: validate `(kind, value)` together on target asset updates, normalize mixed naive/aware datetimes to UTC, reject malformed provider URLs with 422, sanitize NUL from untrusted LLM output with transactional rollback recovery, require engagement period/RoE before execution, block terminal objective create/patch/delete shortcuts, and block scope mutations on closed/archived/out-of-period engagements.
- Caddy `forward_auth` now redirects unauthenticated SPA navigations correctly (the ambiguous `redir /login 302` path matcher was removed) and forwards an internal authenticated header so the static server cannot be bypassed with a forged cookie.
- SeaweedFS now receives a generated S3 identity and bucket bootstrap from its entrypoint; the healthcheck verifies signed S3 access and the unauthenticated admin UI is disabled.
- The API entrypoint drops the owner/migration database URL and app-role password before serving, and bootstraps the runtime role login on upgraded PostgreSQL volumes.
- Sandbox execution is disabled by default and requires an explicit token, rate limit, bounded workers, and file-limited execution when enabled.
- The application body limiter now enforces the limit for chunked requests without `Content-Length`.
- Failed-login audit records truncate oversized email subjects to the schema limit instead of risking a 500.
- Session refresh/logout races now use atomic compare-and-swap rotation and token-based revocation without `StaleDataError` 500s.
- CSRF origin checks no longer trust the attacker-controlled `Host` header and reject unsafe requests missing an allowlisted `Origin`.
- `PATCH /users` role/activation changes are serialized and cannot remove the last active admin; database constraint triggers require every user to retain at least one role.
- SSE events committed out of order can no longer become permanently invisible; event publication serializes id/commit order.
- Malformed URL encodings no longer crash the Node static server, and symlinks escaping `dist` are rejected.
- The SSE React hook now refetches active queries on `resync`, closes on 401, and redirects to login when the session expires.
- Readiness probes require authentication, cache dependency checks, and avoid exposing unauthenticated dependency status.
- OpenAPI/Swagger remains disabled in production and consistent error envelopes cover new rate-limit/payload/execution errors.

## [0.1.0] - 2026-12-18

### Added

- Initial Phase 0 foundations: monorepo, FastAPI control plane, ARQ worker, React SPA, PostgreSQL/Alembic schema, ATT&CK catalog, local TOTP auth/RBAC, PostgreSQL-backed SSE hub, and Podman/podman-compose deployment scaffold.
