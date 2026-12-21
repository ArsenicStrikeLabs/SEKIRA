# Phase 2 — Sandbox, Shell, MCP & C2: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 2 · **Last verified:** 2026-12-21

Record status: **complete**

Date: 2026-12-20
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/).

This note records how each Phase 2 roadmap requirement is implemented, the
audit decisions made to keep execution fail-closed and testable, and the
verification performed. Integration deviations are recorded in
[ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md).

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Shell exec in gVisor containers + PTY WebSocket + xterm.js | Migration `0005_phase2_sandbox_shell_mcp_c2`; `sekira.sandbox` (`PodmanSandboxRuntime` with `runsc`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, non-root UID, PID/memory/CPU limits, internal `sandbox` network, seccomp/AppArmor profiles, per-engagement workspace volume; `SimulatedSandboxRuntime` for tests/dev only); `sekira.shell` command allowlist, path restriction, timeout, output cap, per-session rate limit, redacted `command_logs`, `shell.output` SSE; REST endpoints `POST/GET /engagements/{id}/shell-sessions`, `GET/DELETE /shell-sessions/{id}`, `POST /shell-sessions/{id}/exec`, `GET /shell-sessions/{id}/commands`, `POST /shell-sessions/{id}/kill[s witch]`; `WS /api/v1/sessions/{id}/pty` with cookie auth, Origin guard, RBAC, shared policy guard; xterm.js 5 SPA terminal route `/engagements/$engagementId/terminal` and sessions route `/engagements/$engagementId/sessions` | `test_phase2.py::test_shell_sessions_policy_exec_redaction_pty_and_killswitch`, `test_phase2.py::test_agent_loop_shell_and_mcp_tools_with_middleware` |
| Scope guard in tool middleware + WireGuard egress | `sekira.scope` default-deny evaluator (allow/deny rules, ports/protocols, hostname/CIDR/IP, DNS resolution with timeout, deny-wins, always-blocked metadata/link-local/loopback/control-plane networks and hosts, audited allow/deny decisions); `sekira.agent.runtime` tool middleware extracts nested target arguments and enforces scope + audit before handlers, with each execution service re-checking command/MCP/C2 targets; `sekira.egress` builds per-engagement WireGuard allowlists (excluding deny rules, blocked/control-plane hostnames, blocked and IPv4-mapped ranges; ports bound per destination via `allowed_targets`), renders peer config, and writes to `SEKIRA_WIREGUARD_CONFIG_DIR` when configured; deploy templates and host profile installer in `deploy/sandbox/` | `test_phase2.py::test_scope_guard_default_deny_and_blocked_destinations`, `test_phase2.py::test_shell_sessions_policy_exec_redaction_pty_and_killswitch`, `test_phase2.py::test_mcp_registry_permissions_health_and_tool_call`, `test_phase2.py::test_c2_simulator_lifecycle_shell_and_objective_intake` |
| Full audit-log verification/retention and secret redaction | `sekira.redaction` scrubs Authorization/Bearer/Cookie/JWT/provider tokens/private keys/URL credentials/key-value secrets and sensitive JSON keys; applied before `logs` rows/SSE, `audit_logs` hash+insert, `command_logs`, tool result summaries/observations, MCP output; `verify_audit_chain` replays the full hash chain and compares it with the `audit_chain_state` anchor to detect tampering/tail deletion/truncation/wipe; `GET /engagements/{id}/audit-logs` (filters/pagination), `GET /engagements/{id}/audit-logs/verify`, `GET /audit-logs/verify` for admin/auditor only; hourly maintenance runs audit chain verification + retention report (`SEKIRA_AUDIT_RETENTION_DAYS`, append-only chain preserved) and prunes `c2_events` after `SEKIRA_C2_EVENT_RETENTION_DAYS` (90) | `test_phase2.py::test_redaction_and_audit_chain_verification`, `test_phase2.py::test_redaction_persisted_and_audit_verification_endpoint` |
| MCP registry, sandbox MCP servers, per-tool permissions | Tables `mcp_servers`, `mcp_tool_permissions`; `sekira.mcp_servers` CRUD, config/transport validation (stdio command list, streamable HTTP URL with blocked host/address checks), no plaintext credentials (OpenBao refs under `openbao://kv/sekira/mcp/...` only, resolved at call time and injected as env/header), explicit per-tool permissions (`read`, `execute`, `network`, `write_artifact`), `requires_approval` rejection until Phase 3 approvals, `target_allowlist`, default-deny unlisted tools, sandboxed MCP JSON-RPC for both stdio and streamable HTTP through `run_ephemeral` (HTTP via in-sandbox `urllib`, no redirects), `credential_refs` resolution/injection, admin-gated kill-switch-aware health/tools endpoints; endpoints `GET/POST /mcp-servers`, `GET/PATCH/DELETE /mcp-servers/{id}`, `POST /mcp-servers/{id}/health`, `GET /mcp-servers/{id}/tools`; tools `mcp.list_tools`, `mcp.call_tool`; SPA `/settings/mcp` | `test_phase2.py::test_mcp_registry_permissions_health_and_tool_call`, `test_phase2.py::test_agent_loop_shell_and_mcp_tools_with_middleware` |
| C2 listener and implant simulator on the sandbox network, `c2_sessions`, `c2_events`, and shell spawning | Tables `c2_sessions`, `c2_events`; `sekira.c2` synthetic listener/implant session creation after execution prerequisites and scope check, sandbox network container placeholder, check-in events with synthetic `last_checkin_at`, protocol validation (tcp/http/https/dns), metadata secret rejection, stop/kill cleanup of related shells, `c2.session.updated` SSE; endpoints `GET/POST /engagements/{id}/c2-sessions`, `GET /c2-sessions/{id}`, `GET /engagements/{id}/c2-sessions/{session}/events`, `POST /c2-sessions/{id}/checkin`, `POST /c2-sessions/{id}/stop`, `POST /c2-sessions/{id}/shell`, `POST /c2-sessions/{id}/kill[s witch]`; `objectives.c2_session_id` validated/foreign-keyed for C2 intake; tools `c2.list_sessions`, `c2.open_shell` | `test_phase2.py::test_c2_simulator_lifecycle_shell_and_objective_intake` |
| Kill switch for sessions, C2 sessions, and engagements | `engagements.kill_switched_at/by` latch; `sekira.killswitch` stops active runs/objectives, closes/kills shell containers and PTYs via `PtyRegistry`, terminates C2 listeners/simulators and related shells, publishes `system.killswitch` SSE and audit rows; endpoints `POST /engagements/{id}/killswitch`, `POST /engagements/{id}/killswitch/reset`, `POST /shell-sessions/{id}/kill[s witch]`, `POST /c2-sessions/{id}/kill[s witch]`; operator/admin only; subsequent shell/C2/MCP/run creation and tool calls rejected with `killswitch_active`; SPA kill switch controls | `test_phase2.py::test_shell_sessions_policy_exec_redaction_pty_and_killswitch` |
| SPA Phase 2 surfaces | xterm.js 5.5 terminal page with WebSocket attach/detach/resize/recording status; sessions/C2 page with shell and C2 lifecycle, check-in simulation, shell spawning, and kill-switch controls; MCP settings page with registry, permissions JSON, health, tools, delete; engagement workspace links and kill switch card; nav enabled for Sessions & C2 and MCP Registry | `npm --prefix apps/web run typecheck`, `npm --prefix apps/web test`, `npm --prefix apps/web run build` |

## Audit hardening

- **Fail-closed runtime:** the production Podman runtime never spawns host
  processes or falls back to host execution. Startup is lazy so API/worker can
  boot even when Podman/runsc is not mounted; execution then returns
  `sandbox_unavailable`. `simulated` is rejected by production API settings and
  by worker config. Compose builds `sekira-sandbox:local` (including allowlisted
  network tools), installs the pinned Podman 5 remote CLI/`runsc` in api/worker
  with `HOME=/tmp`, mounts the host rootless Podman socket, seccomp/AppArmor
  profiles, and shared WireGuard config volume, and provides
  `deploy/sandbox/install-host-profiles.sh`, which installs/verifies seccomp,
  AppArmor, host `runsc`, and `containers.conf` runtime registration and fails
  when AppArmor tooling is unavailable.
- **Policy before execution:** shell commands reject shell operators, nested
  `sh -c` wrappers are recursively validated, high-impact executables return
  `approval_required`, path arguments (including `--output=...`, `@file`, and
  attached short-option forms such as `-o/path`/`-d@/path`) are restricted to
  the workspace/tmp, network utility targets include inline `--url=...`, curl
  routing flags (`--proxy`/`-x`/`--proxy1.0`/`--socks*`, `--resolve`,
  `--connect-to`), and wget `-e`/`--execute` proxy settings, network tool
  config-file flags (`curl -K/--config`, `wget -i/--input-file`) are rejected,
  and every attempt/denial/runtime failure is audited and logged.
- **Scope default-deny:** deny rules win, metadata/link-local/loopback/control
  plane hosts/networks are always blocked (IPv4-mapped IPv6 and decimal/
  shorthand IPv4 literals/CIDRs normalized), resolved DNS IPs are checked, and
  both tool middleware and execution services re-verify targets. Guard decisions
  write `scope.check` audit rows.
- **Secrets:** redaction runs before persistence/SSE and covers quoted JSON
  keys/values, prefixed env/HTTP key-value pairs (`DB_PASSWORD`,
  `OPENAI_API_KEY`, `X-API-Key`), `SECRET_KEY`, Basic/Bearer credentials, URLs,
  provider tokens, and sensitive keys; MCP config rejects plaintext secrets and
  only accepts `kv/sekira/mcp/...` refs; `credential_refs` resolve and inject
  like legacy credential keys; shell command logs/output, tool results, logs,
  audit attrs, and C2 metadata values are checked/redacted. OpenBao paths remain
  namespace-restricted.
- **MCP hardening:** streamable HTTP RPCs execute inside `run_ephemeral` on the
  sandbox network (never directly from the API control-plane network), HTTP
  redirects are not followed, URL validation blocks hostnames/IP literals/DNS
  results resolving to blocked networks, tool-argument target extraction
  recognizes key variants (`endpoint_url`, `urls`, `dest`, `command`, nested
  shapes), embedded URLs/`args` strings, and bare hostname/IP values (including
  single-label service names while filtering filenames/versions/placeholder
  domains), health/
  tools RPCs require admin and respect the engagement kill switch, global
  server configs are admin-only, and tools listing is audited.
- **Audit integrity:** hash-chain verification compares the tail against the
  `audit_chain_state` anchor so modified rows, broken links, tail deletion,
  table truncation, and simultaneous wipe/missing anchor are detected; audit
  read/verify is restricted to global admin/auditor roles and reports
  `chain_scope: "global"`; the append-only chain is never mutated by retention
  checks.
- **Kill switch:** latches engagement state, cancels active runs/objectives,
  kills containers/shells/C2 sessions, closes attached PTYs, emits
  `system.killswitch`, blocks subsequent execution, C2 check-ins, and scoped
  MCP health/tools RPCs until an operator reset.
- **Resource/ownership checks:** shell/C2/MCP resources are engagement-scoped
  with RBAC membership checks; concurrent shell limits and per-session rate
  limits are enforced; C2 metadata is JSON-safe, bounded, and secret-free.
- **Code scanning fixes:** WireGuard egress policy filenames are deterministic
  SHA-256 hashes of the canonical engagement UUID with directory-containment
  checks (no user-controlled path components); egress allowlists exclude
  denied/blocked hostnames and keep ports bound per destination via
  `allowed_targets`; CLI JSON responses use an explicit stdout binary writer for
  one-time TOTP provisioning so the secret is not routed through logging/print
  abstractions; the legacy sandbox-runner exec endpoint is documented as an
  intentional token-gated isolated capability.

## Small schema/content extensions

- `engagements` adds `kill_switched_at` / `kill_switched_by`.
- `objectives.c2_session_id` becomes a nullable FK to `c2_sessions`.
- `shell_sessions` adds `mode`, `status` values (`starting`, `active`,
  `closed`, `killed`, `error`), timestamps; `command_logs` stores redacted
  `stdout`/`stderr` inline in Phase 2 because artifact download flow arrives
  in Phase 3 (`stdout_artifact_id`/`stderr_artifact_id` stay forward refs).
- `mcp_tool_permissions` adds `target_allowlist` alongside the documented
  `permissions`/`requires_approval` columns.
- `c2_sessions` adds `created_by` and timestamps; metadata keeps the documented
  `metadata` column mapping.
- Migration `0006_phase2_audit_chain_anchor` adds the singleton
  `audit_chain_state` table used to detect audit tail deletion/truncation.
- Runtime role `sekira_app` receives table/sequence grants for the new tables;
  `c2_events` deletion is granted for 90-day retention maintenance.

## Verification evidence

Commands run from the repository root with PostgreSQL 16 for backend tests:

```text
uv run ruff check apps packages conftest.py            # pass
uv run ruff format --check apps packages conftest.py   # pass
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
uv run pytest                                          # 95 passed
npm --prefix apps/web run typecheck                    # pass
npm --prefix apps/web test                             # 15 passed
npm --prefix apps/web run build                        # pass
python3 scripts/check_docs.py                          # pass (19 docs)
make validate-deploy                                   # pass (compose, scripts, Caddy, OTel)
npm --prefix apps/web audit --omit=dev --audit-level=high  # 0 vulnerabilities
uv run pip-audit                                       # no known vulnerabilities
```

Phase 2 tests live in `apps/api/tests/test_phase2.py` and cover scope guard
default-deny/blocked destinations, redaction, audit chain verification and
RBAC, shell policy/exec/redaction/PTY/kill switch, MCP registry/health/
permissions/tool calls, C2 lifecycle/objective intake, and agent-loop tool
middleware integration. Full suite remains green (95 total).

## Deferred by design

- Persistent shell process state/kernel PTY resize beyond the line-oriented
  policy-guarded bridge and engagement workspace; attachments/transcripts as
  object-store artifacts arrive with Phase 3 artifact flow.
- Human-in-the-loop approval workflow (Phase 3): high-impact commands,
  `requires_approval` MCP tools, and approval-requiring stages are rejected
  with `approval_required` rather than auto-approved.
- Traffic capture (mitmproxy/tcpdump) and artifact downloads (Phase 3).
- Audit archive export to hash-verified object-store artifacts and automated
  backup/restore (Phase 5); the immutable chain is verified/reported hourly in
  Phase 2 without deleting rows.
