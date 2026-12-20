# Security Architecture

> **Status:** Current + Planned · **Audience:** Developer · **Phase:** 0–1 current; 2–5 planned · **Last verified:** 2026-12-20

This document describes the target v1 security architecture. Each section
labels whether the controls are implemented today or planned for a later phase.

## Implementation status

Implemented in Phase 0–1:

- Local auth (Argon2id + TOTP + HttpOnly/SameSite cookie), login throttling,
  TOTP replay protection, atomic session refresh/logout, absolute session
  lifetime, allowlisted Origin CSRF guard, and RBAC with engagement membership.
- Engagement lifecycle gates (active status, period, RoE artifact, owner,
  company, target asset, allow scope rule) and immutable terminal objectives.
- Scope/asset validation and default-deny scope data enforced by API CRUD and
  the four read-only Phase 1 tools; no execution tools exist yet.
- LLM API keys write-only in OpenBao KV v2 with restricted `openbao://` refs and
  SSRF protection for provider `base_url` (loopback/private/link-local/metadata
  blocked by default).
- Append-only partitioned events/logs and hash-chained audit rows for security-
  relevant mutations, runs, tool calls, and auth events.
- Least-privilege runtime database role, request body limit, rate limiting,
  CSP/security headers, and Caddy server-side SPA route auth gate.
- Hardened `sandbox-runner` placeholder on an internal-only network with
  execution disabled by default; opt-in execution requires a bearer token,
  rate/worker/output/time limits, and structured audit logs.

Planned for Phase 2–5:

- gVisor/Podman/WireGuard execution plane, shell/MCP/C2 runtime scope guard,
  PTY terminal, full kill switch, HITL approval workflow, traffic/report
  redaction pipeline, audit verification/retention/export, observability
  dashboards, and backup/restore hardening.

## Purpose

SEKIRA is designed to execute instructions from the LLM, shell, MCP, network
traffic, and the C2 simulator as later phases are added. Main threats:

1. **Prompt injection** from target content attempting to change scope,
   approval, or leak secrets.
2. **Sandbox escape** and dangerous execution outside the engagement.
3. **Scope creep** to targets outside the allowlist.
4. **Data exfiltration** and accidental secret storage.
5. **Abuse of the C2/backdoor simulator** outside the lab.
6. **Runaway cost** and LLM loops.

## Authorization Boundaries (Current + Planned)

- Every engagement must have an owner, period, RoE document, company/target
  list, and `scope_rules` allow/deny for execution (Phase 1 gates execution on
  these prerequisites; full policy enforcement arrives with execution tools).
- Targets may only be accessed if they match the allowlist and do not match the
  denylist. Default is **deny**.
- Activities prohibited by the RoE will be rejected in the policy layer
  (Phase 2+). Examples: production data changes, DoS, real persistence, and
  real data exfiltration. Phase 1 tools are read-only and cannot execute these.
- SEKIRA is for authorized adversary simulation only. SEKIRA does not provide
  public targets outside the engagement.

## Execution Plane Isolation (Planned — Phase 2)

> Current state: only a hardened `sandbox-runner` placeholder exists; execution
> is disabled by default and no shell/MCP/C2 workloads run yet.

Fixed isolation stack: **Podman 5 rootless**, **gVisor `runsc`**, **crun**,
seccomp, AppArmor, and **WireGuard**.

- **Ephemeral containers**: one container per shell session and agent run. No
  Podman socket mounts and no host filesystem access.
- **Rootless**: containers run as a non-root user, with `--cap-drop=ALL` and
  `--security-opt no-new-privileges`.
- **gVisor**: the `runsc` OCI runtime is used for all execution containers.
  Non-execution containers use `crun`.
- **seccomp and AppArmor**: strict profiles from the repo.
- **Resource limits**: CPU, memory, pids, workspace, duration, and output.
  Containers are killed when limits are exceeded.
- **Filesystem**: read-only root, separate writable workspace, tmpfs for temp.
  Artifacts are collected through controlled volumes.
- **Network**: isolated network namespace. Egress only goes through the
  WireGuard gateway that enforces destination and DNS allowlists. Access to
  cloud metadata, link-local, databases, Redis, the object store, and OpenBao are blocked.
- **MCP servers**: separate containers. Target output must not become execution
  directives. Tool permissions are explicit.
- **C2 simulator**: listener and implant simulator run on the engagement sandbox
  network. There is no public internet connection.

## Layered Scope Guard (Current: data/API validation; Planned: runtime enforcement)

Currently, scope patterns and target assets are validated on write, engagement
execution requires in-scope prerequisites, and Phase 1 tools only read scope
data. The runtime middleware/network layers below are planned for Phase 2.

1. **Agent layer**: system policy explains scope and prohibitions. This layer is
   not the primary safeguard.
2. **Tool middleware**: before `shell.exec`, `mcp.call_tool`, `c2.open_shell`,
   and traffic requests, the target is extracted and verified against
   `scope_rules`. Verification includes DNS resolution, CIDR, domain allowlist,
   and rejection of unauthorized internal IPs.
3. **Network layer**: the WireGuard gateway only allows destinations that pass
   scope. Link-local, metadata endpoints, and the control plane are blocked.
4. **Sandbox layer**: no access to the database, Redis, the object store, OpenBao, or
   control-plane secrets.

Guard decisions are written to the audit log with allow/deny reasons.

## Human-in-the-Loop (Planned — approval workflow Phase 3; risk validation current)

- Risk classification: `low`, `medium`, `high`, `critical`. Objectives already
  validate and store risk levels; planner gates block approval-requiring stages
  and risk levels in Phase 1.
- `high` and `critical` actions require operator approval. Examples: persistence
  simulation, sensitive data access, dummy exfiltration, and impact simulation.
- Approval displays the action, target, arguments, agent rationale, impact, and
  time limit. The decision is recorded in `decided_by` and `reason`.
- Fully automatic mode still blocks `high` and `critical` actions unless the
  playbook has been approved by an admin.

## C2 / Backdoor Simulator (Planned — Phase 2)

- The simulator only runs on the engagement sandbox network.
- `c2_listener` only accepts connections from implant simulators registered to
  the engagement.
- Simulator egress is limited to lab endpoints recorded in scope.
- Shells spawned from a C2 session enter the target sandbox container and pass
  through the scope guard.
- Persistence is simulated with dummy artifacts. No implant is planted on
  production systems.
- Exfiltration only moves dummy files marked `synthetic: true`.
- Actions `persistence`, `exfiltration`, and `impact` require `critical`
  approval.
- The kill switch stops the listener, implant simulator, shell sessions, and
  objective runs.

## Secrets & Data (Current for LLM keys; Planned for MCP/traffic/reports)

- LLM API keys are stored in **OpenBao KV v2** and resolved at call time; the
  database only stores the `api_key_ref` path. MCP credentials arrive in Phase 2.
- Secrets are not sent to the agent or prompt. Tools that need credentials will
  inject them in the executor with output masking; Phase 1 has no such tools.
- Automatic redaction for `Authorization`, `Cookie`, tokens, passwords, and
  secret patterns before logs, traffic, reports, and artifacts are stored is a
  Phase 2–3 deliverable.
- Target data is treated as client confidential. Access uses RBAC; retention
  and post-engagement archiving are completed with the later phases.

## Prompt Injection & Output Handling (Current + Planned)

- Tool output is labeled **untrusted data** and tool arguments are validated
  with strict Pydantic models; Phase 1 tools only read control-plane data.
  Instructions inside untrusted content must not change policy, scope,
  approval, or budget.
- The agent cannot elevate its own permissions. Policy changes are made only by
  an operator or admin through a validated API.
- Tool arguments are validated with Pydantic and JSON Schema. Unknown arguments
  and path traversal are rejected.
- Output size is limited. Full content is stored in the S3-compatible object store; a redacted summary is
  sent to the LLM.

## Kill Switch (Planned — Phase 2)

> Current state: objective/run cancellation exists
> (`POST /objectives/{id}/cancel`, `POST /runs/{id}/cancel`), but the system-wide
> kill switch and `system.killswitch` publisher are not implemented yet.

- Available in the UI and API for sessions, runs, playbook runs, C2 sessions,
  and engagements.
- Stops containers, PTYs, the C2 listener, implant simulators, and worker jobs.
- Rejects subsequent tool calls and sends `system.killswitch` over SSE.
- Only `operator` and `admin` roles can trigger the kill switch.
- The action is recorded in the audit log.

## Audit Log (Current append-only writers; verification/retention/redaction planned)

Current (Phase 0–1):

- `audit_logs` is append-only with triggers rejecting `UPDATE`/`DELETE`/
  `TRUNCATE`, and a `prev_hash`/`hash` chain. It records login
  failures/success, logout, refresh, user changes, SSE connections,
  engagement/scope/objective/LLM mutations, runs, and tool calls.

Planned (Phase 2–5):

- Full chain verification endpoints/jobs, retention/archival, secret redaction,
  and audit exports as hash-verified object-store artifacts.
- Audit records for command execution, kill-chain transitions, approvals,
  artifact access, report generation, graph/finding changes, and C2 actions
  arrive with those features.
- Audit read access for `auditor` and `admin` roles (Phase 2).

## Budget & Rate Limit (Current Phase 1 budgets; additional limits planned)

- Per-run and per-engagement limits: agent iterations, tokens, LLM cost, tool
  calls, and duration are enforced in Phase 1; output size limits arrive with
  execution tools.
- Per-user and per-session API rate limits and database-backed login throttling
  are current. Circuit breaker for failing LLM providers and full per-session
  tool limits are planned.
- When the budget is exhausted, the run stops with `budget_exhausted` and the
  reason is recorded.

## Minimum Release Checklist (Phase 5 gate)

- [ ] All endpoints require auth and RBAC. SSE does not leak data across
      engagements.
- [ ] Sandbox containers have no access to the host, database, Redis, object store, or
      OpenBao.
- [ ] The scope guard is tested with targets outside the allowlist and must
      reject them.
- [ ] The C2 simulator cannot leave the sandbox network.
- [ ] The kill switch stops processes, the C2 listener, and the event stream.
- [ ] Secret redaction is tested on logs, traffic, and reports.
- [ ] The audit log cannot be modified through the API and the hash chain is
      validated.
- [ ] Backup and restore for PostgreSQL, the object store, and OpenBao are tested.