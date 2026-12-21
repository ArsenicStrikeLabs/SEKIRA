# Security Architecture

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

This document describes the target v1 security architecture. Each section
labels whether the controls are implemented today or planned for a later phase.

## Implementation status

Implemented in Phase 0–5:

- Local auth (Argon2id + TOTP + HttpOnly/SameSite cookie), login throttling,
  TOTP replay protection, atomic session refresh/logout, absolute session
  lifetime, allowlisted Origin CSRF guard, and RBAC with engagement membership.
- Engagement lifecycle gates (active status, period, RoE artifact, owner,
  company, target asset, allow scope rule) and immutable terminal objectives.
- Scope/asset validation and default-deny scope data enforced by API CRUD and
  the Phase 1 read-only tools; Phase 2/3 shell, MCP, C2, skill, playbook,
  finding, artifact, and traffic tools remain policy/scope guarded.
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
- Phase 2 execution plane: rootless Podman + gVisor `runsc` sandbox runtime
  (`sekira.sandbox`, fail-closed; test-only simulated backend rejected in
  production by both API and worker config), sandbox image and Podman socket
  wiring in the compose stack, seccomp/AppArmor profiles in `deploy/sandbox/`,
  WireGuard egress policy renderer/templates, shell command allowlist/path
  (including attached short-option paths)/timeout/output/rate policy,
  per-line policy-guarded PTY WebSocket + xterm.js terminal.
- Runtime scope guard in agent tool middleware and shell/MCP/C2 services with
  audited allow/deny decisions; metadata/link-local/loopback/control-plane
  destinations are always blocked (IPv4-mapped IPv6 and decimal/shorthand IPv4
  literals/CIDRs normalized), deny rules win, network utility targets are
  parsed for inline flag forms such as `--url=...`, curl routing flags
  (`--proxy`/`-x`/`--proxy1.0`/`--socks*`, `--resolve`, `--connect-to`) and
  wget `-e`/`--execute` proxy settings are scope-checked, and network tool
  config file flags (`curl -K/--config`, `wget -i/--input-file`) are rejected
  because their contents cannot be scope-checked.
- MCP registry with sandboxed stdio/streamable HTTP execution (HTTP requests run
  through `run_ephemeral`, not from the API control-plane network, and HTTP
  redirects are not followed without re-validation), blocked host/IP/DNS
  validation, OpenBao-only credential refs under `kv/sekira/mcp/` resolved for
  `credentials`/`credential_refs`/`secret_refs`, default-deny per-tool
  permissions (`read`, `execute`, `network`, `write_artifact`), target
  allowlists with key-variant/embedded-URL/bare-host extraction (including
  `args`), and untrusted redacted output.
- Lab-only C2 listener/implant simulator on the sandbox network
  (`c2_sessions`, `c2_events`) with synthetic check-ins, shell spawning,
  objective intake validation, and secret-free metadata values.
- Engagement/session/C2 kill switch latch (`system.killswitch` SSE) cancelling
  runs, killing shells/containers/PTYs/C2 sessions, blocking MCP health/tools
  RPCs for scoped servers, and rejecting subsequent tool calls until operator
  reset.
- Secret redaction pipeline applied before logs, audit rows, command logs,
  tool results, and MCP output (quoted JSON keys/values, prefixed env/HTTP
  key-value pairs such as `DB_PASSWORD`/`OPENAI_API_KEY`/`X-API-Key`,
  `SECRET_KEY`, Basic/Bearer credentials, URLs, provider tokens); audit chain
  verification endpoints for admin/auditor with a chain-head anchor table that
  detects tail deletion/truncation and simultaneous wipe/missing anchor, hourly
  chain verification/retention report, and 90-day `c2_events` retention.
- Phase 3 human-in-the-loop approvals: engagement-scoped requests with a
  SHA-256 fingerprint over subject/action/redacted target/redacted arguments,
  a unique pending-fingerprint index, TTL bounds (`1..86400s`), row-locked
  single-use consumption (`consumed` status), denial reasons, audited
  decisions, and `approval.requested`/`approval.decided` SSE. Redacted targets
  never expose command/argument secrets.
  High-impact shell executables and `requires_approval` MCP tools still return
  `403 approval_required` but open a pending approval (`details.approval_id`);
  retrying with the matching approved `approval_id` consumes it before
  execution and rejects replays, expiry, or scope mismatches. Deciding a gated
  playbook step resumes or fails the run in the same transaction.
- Phase 3 skills/playbooks/findings: immutable skill versions with SHA-256
  checksums, synchronization between skill columns and version manifests, and
  database triggers rejecting version mutation; YAML playbooks parsed with
  `safe_load` and validated for unique steps, dependency existence,
  acyclicity, bounded steps, allowed internal actions, success-criteria syntax,
  and stage/ATT&CK metadata; each run snapshots its definition so a playbook
  replace cannot corrupt an in-flight gate; approval gates pause runs as
  `waiting_approval`, and expiry/denial fails the run and skips unfinished
  steps; findings validate severity/status/CVSS/ATT&CK metadata (including on
  create), require evidence for `confirmed` and a reason for `false_positive`
  in every final state, validate owners, and redact evidence/reproduction text.
- Phase 3 artifacts/traffic: production API/worker settings reject the
  in-memory artifact store and empty/placeholder object-store credentials;
  uploads validate plain filenames (no traversal or header-breaking
  characters), content types, base64, and configured byte limits; downloads
  use RFC 5987-safe names, verify SHA-256, and are audited. `traffic_records`
  is monthly range-partitioned with explicit per-month partitions (no default
  partition), append-only triggers, bounded timestamps, redacted
  headers/previews/metadata/paths, database artifact FKs, engagement-owned
  run/tool/C2/finding references, and 90-day partition retention maintenance.
  Chat titles/messages are redacted, public message posts are limited to user
  roles, and tool-call references are validated against the engagement.
- Phase 4 graph/kill-chain: graph node/edge writes require engagement write RBAC
  and write attributed `graph.upsert_*` and `scope.check` audit rows; node
  properties are redacted, JSON-size bounded, stage/technique validated, and
  minimal per-kind identity properties are enforced in service and database
  checks; every target-like property on nodes and edges (including `hostname`)
  is scope-checked at write time and through agent tool middleware; snapshots
  and kill-chain events are `SELECT, INSERT` only for `sekira_app` plus
  append-only triggers against UPDATE/DELETE/TRUNCATE, with delete grants on
  graph nodes/edges only for runtime cleanup; snapshots are capped and graph
  listing reports truncation; attack paths filter out-of-scope/company nodes
  and are depth/result/exploration-bounded; every stage transition (tool,
  operator endpoint, or objective PATCH) persists a validated event with
  evidence-size checks, and critical stages (`persistence`, `exfiltration`,
  `impact`) require a matching single-use approval bound to the exact
  objective/from/to/technique scope. Tool results include `details.approval_id`
  for approval-required retries; planner plans may include critical stages
  because execution stays approval-gated.

Implemented in Phase 5:

- Reports (`markdown`/PDF/JSON) are generated from one redacted context and
  stored as SHA-256 verified artifacts; generation/download are audited and
  publish `report.ready`. Evidence markup is autoescaped in HTML/PDF templates.
- Audit archive export verifies the global hash chain first and fails closed
  (`409 audit_chain_invalid`) before writing a JSONL artifact; access is limited
  to admin/auditor.
- OpenTelemetry SDK tracing for API requests and worker runs, authenticated
  Prometheus `/metrics` (bearer token or admin/auditor session), and
  internal-only Prometheus/Grafana/Loki services on the `control` network.
- Backup/restore scripts verify SHA-256 manifests and quiesce API/worker and
  stateful services during PostgreSQL/object-store/OpenBao backup and restore.
- Hardening regression coverage for sandbox isolation flags, path escape
  attempts, deny-wins/blocked scope ranges, budget exhaustion, and
  prompt/tool-output validation.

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

## Execution Plane Isolation (Current — Phase 2)

> Current state: `sekira.sandbox` runs production shell/MCP containers with
> rootless Podman + gVisor `runsc` and fails closed with `sandbox_unavailable`
> when the host runtime is unavailable. `SEKIRA_SANDBOX_BACKEND=simulated` is
> a deterministic non-executing backend for tests/dev and is rejected in
> production. The `sandbox-runner` compose service remains a hardened
> internal-network placeholder with execution disabled by default.

Fixed isolation stack: **Podman 5 rootless**, **gVisor `runsc`**, **crun**,
seccomp, AppArmor, and **WireGuard**.

- **Ephemeral containers**: one container per shell session and agent run.
  Sandbox containers never mount the Podman socket or host filesystem; only
  the api/worker orchestrators mount the host rootless Podman socket.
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
  WireGuard gateway that enforces destination, per-destination port, and DNS
  allowlists; blocked/control-plane hosts and deny hostnames are excluded.
  Access to cloud metadata, link-local, databases, Redis, the object store, and
  OpenBao are blocked.
- **MCP servers**: separate containers (stdio and streamable HTTP). Target
  output must not become execution directives. Tool permissions are explicit.
- **C2 simulator**: listener and implant simulator run on the engagement sandbox
  network. There is no public internet connection.

## Layered Scope Guard (Current — Phase 2 runtime enforcement)

Scope patterns and target assets are validated on write, engagement execution
requires in-scope prerequisites, and the Phase 2 runtime guard enforces scope
on every execution path.

1. **Agent layer**: system policy explains scope and prohibitions. This layer is
   not the primary safeguard.
2. **Tool middleware**: before tool execution, nested target arguments are
   extracted and verified against `scope_rules` in `sekira.scope`; shell network
   utilities, MCP targets/target allowlists, and C2 target assets are also
   re-checked in their services. Verification includes DNS resolution with a
   timeout, CIDR/IP/domain allowlist matching, deny-wins rules, port/protocol
   matching, and rejection of metadata/link-local/loopback/control-plane
   destinations.
3. **Network layer**: the sandbox network is internal-only; `sekira.egress`
   renders per-engagement WireGuard allowlists (excluding deny rules,
   blocked/control-plane hostnames, blocked ranges, and raw IPv4-mapped IPv6
   space; ports stay bound to each destination) for the operator-provisioned
   gateway, so only scoped destinations pass.
4. **Sandbox layer**: containers have no access to the database, Redis, the
   object store, OpenBao, or control-plane secrets.

Guard decisions are written to the audit log (`scope.check`) with allow/deny
reasons and matched rule ids.

## Human-in-the-Loop (Current — approval workflow Phase 3; risk validation Phase 1)

- Risk classification: `low`, `medium`, `high`, `critical`. Objectives validate
  and store risk levels; planner gates block approval-requiring stages and risk
  levels in Phase 1.
- `high` and `critical` actions require operator approval. Examples: persistence
  simulation, sensitive data access, dummy exfiltration, and impact simulation.
- `sekira.approvals` stores the action, target, redacted arguments, rationale,
  impact, risk level, fingerprint, and expiry (`SEKIRA_APPROVAL_TTL_SECONDS`).
  Pending approvals for the same fingerprint are deduplicated. Decisions are
  engagement-write RBAC, require a reason when denying, record `decided_by` and
  `reason`, and are audited.
- Approved records are single-use (`consumed_at`): consumption verifies the
  fingerprint matches the exact shell command or MCP server/tool/arguments and
  rejects expired, denied, replayed, or mismatched approvals with
  `403 approval_required`.
- Playbook steps with `approval_gate: true` pause the run as `waiting_approval`;
  an operator decision resumes or fails the run in the same transaction.
- Fully automatic mode still blocks `high` and `critical` actions unless an
  approval or admin-approved playbook permits them.

## C2 / Backdoor Simulator (Current — Phase 2)

Implemented in `sekira.c2` and the `/c2-sessions` API with synthetic events;
the controls below remain binding.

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

## Secrets & Data (Current: LLM/MCP refs, redaction, traffic/report redaction)

- LLM API keys are stored in **OpenBao KV v2** under `kv/sekira/llm/`; MCP
  credentials use `kv/sekira/mcp/` refs only, are rejected as plaintext in
  config, and are resolved at call time to inject into the sandbox
  environment/headers. PostgreSQL stores only references.
- Secrets are not sent to the agent or prompt. MCP credentials are injected in
  the executor/sandbox boundary with output masking.
- `sekira.redaction` automatically scrubs `Authorization`, `Bearer`/`Basic`,
  `Cookie`, tokens, passwords, `SECRET_KEY`/env key-value pairs, quoted JSON
  secrets, JWTs, provider keys, private keys, URL credentials, and sensitive
  JSON keys before logs, audit rows, command logs, tool results, MCP output,
  chat messages, traffic headers/previews/metadata, and finding evidence are
  stored or streamed. Report and audit-archive output runs through the same
redaction pipeline before rendering/artifact storage.
- Artifact bytes live in the S3-compatible object store with SHA-256 metadata
  and verified downloads; database rows keep only metadata. Traffic previews
  are truncated to `SEKIRA_TRAFFIC_MAX_PREVIEW_CHARS`.
- Target data is treated as client confidential. Access uses RBAC; retention
  and post-engagement archiving are completed with the later phases.

## Prompt Injection & Output Handling (Current + Planned)

- Tool output is labeled **untrusted data** and tool arguments are validated
  with strict Pydantic models; Phase 1 tools read control-plane data and
  Phase 2 shell/MCP/C2 tools are policy- and scope-guarded. Instructions inside
  untrusted content must not change policy, scope, approval, or budget.
- The agent cannot elevate its own permissions. Policy changes are made only by
  an operator or admin through a validated API.
- Tool arguments are validated with Pydantic and JSON Schema. Unknown arguments
  and path traversal are rejected.
- Output size is limited. Full content is stored in the S3-compatible object store; a redacted summary is
  sent to the LLM.

## Kill Switch (Current — Phase 2)

Implemented in `sekira.killswitch`, `PtyRegistry`, and `/killswitch` endpoints;
objective/run cancellation endpoints remain available for narrower stops.

- Available in the UI and API for shell sessions, C2 sessions, runs, and
  engagements (`POST /engagements/{id}/killswitch`,
  `/shell-sessions/{id}/killswitch`, `/c2-sessions/{id}/killswitch`).
- Stops containers, attached PTYs, the C2 listener/implant simulator, and
  cancels active worker runs; publishes `system.killswitch` over SSE.
- Latches the engagement kill switch (`kill_switched_at/by`), rejects
  subsequent shell/C2/MCP/tool calls, C2 check-ins, and scoped MCP
  health/tools RPCs with `killswitch_active`, and requires an operator reset
  (`POST /engagements/{id}/killswitch/reset`).
- Only `operator` and `admin` roles can trigger the kill switch.
- Every action is recorded in the audit log.

## Audit Log (Current: verification/retention/redaction/archive export)

Current (Phase 0–5):

- `audit_logs` is append-only with triggers rejecting `UPDATE`/`DELETE`/
  `TRUNCATE`, and a `prev_hash`/`hash` chain. It records auth events, SSE
  connections, engagement/scope/objective/LLM mutations, runs, tool calls,
  shell commands/denials, scope guard decisions, MCP registry/health/calls,
  C2 lifecycle, kill-switch actions, chat thread/message changes, approval
  decisions, skill/playbook mutations and runs, finding changes, traffic
  creation, artifact creation/downloads, graph node/edge upserts, scope checks,
  and kill-chain transitions.
- Secret redaction is applied before hashing and insertion.
- `verify_audit_chain` replays the full chain and compares the tail against
  the singleton `audit_chain_state` anchor, detecting tail deletion/truncation
  as well as modified rows; endpoints
  `GET /engagements/{id}/audit-logs/verify` and `GET /audit-logs/verify` plus
  `GET /engagements/{id}/audit-logs` are restricted to `admin` and `auditor`.
  Because the hash chain is global, both verify endpoints return
  `chain_scope: "global"` explicitly.
- Hourly maintenance verifies the chain and reports retention metadata
  (`SEKIRA_AUDIT_RETENTION_DAYS`) without mutating the immutable chain;
  `c2_events` are pruned after 90 days.

Current (Phase 5):

- Audit archive export as hash-verified JSONL object-store artifacts; export
  verifies the global chain and fails closed on tampering.
- Report generation/download and audit archive actions write audit rows.
- Graph writes and kill-chain transitions already write audit rows (Phase 4).

## Budget & Rate Limit (Current Phase 1 budgets; additional limits planned)

- Per-run and per-engagement limits: agent iterations, tokens, LLM cost, tool
  calls, and duration are enforced in Phase 1; output size limits arrive with
  execution tools.
- Per-user and per-session API rate limits, shell per-session rate limits, and
  database-backed login throttling are current. Circuit breaking for failing LLM
  providers remains post-v1 work.
- When a budget is exhausted, the run stops with `budget_exhausted`, the reason
  is recorded, and BudgetGuard clamps usage to the configured limits.
- Phase 5 adds authenticated metrics and OTLP tracing so limiter/budget behavior
  is observable without exposing metric data unauthenticated.

## Minimum Release Checklist (Phase 5 gate — satisfied)

- [x] All endpoints require auth and RBAC. SSE does not leak data across
      engagements; `/metrics` requires a bearer token or admin/auditor session.
- [x] Sandbox containers have no access to the host, database, Redis, object
      store, or OpenBao; regression tests assert the isolation flags.
- [x] The scope guard is tested with targets outside the allowlist, deny-wins
      rules, and always-blocked metadata ranges.
- [x] The C2 simulator cannot leave the internal sandbox network.
- [x] The kill switch stops processes, the C2 listener, and the event stream.
- [x] Secret redaction is tested on logs, traffic, findings, and report output;
      report HTML/PDF templates autoescape evidence markup.
- [x] The audit log cannot be modified through the API and the hash chain is
      validated; archive export fails closed on tampering.
- [x] Backup and restore cover PostgreSQL, the object store, and OpenBao, with
      checksum verification and validation coverage.