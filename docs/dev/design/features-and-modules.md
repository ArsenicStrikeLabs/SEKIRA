# Features & Modules (Target Design)

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

This document details SEKIRA's **target v1** functional requirements and marks
implemented Phase 0–5 behavior inline. Current
architecture behavior is documented in
[`../architecture/overview.md`](../architecture/overview.md) and
[`../implementation/`](../implementation/). All features are subject to the
engagement scope and the controls in
[`../architecture/security.md`](../architecture/security.md). The kill-chain
and objective model is described in
[`../architecture/kill-chain.md`](../architecture/kill-chain.md).

## 1. Statistics (Current Phase 1 APIs; Recharts report summary Phase 5)

The target React dashboard uses Recharts 3 (introduced for Phase 5 report
summaries) and receives SSE `stats.updated` updates. Phase 1 provides the
statistics/coverage APIs and a summary UI. Target filters: engagement, company,
time range, LLM model, kill-chain stage, and ATT&CK tactic.

### 1.1 LLM Statistics (Current — Phase 1)
- Request count per `<provider>/<model>`, successes, failures, and fallbacks.
- Input, output, and cache tokens, plus estimated cost per model.
- p50/p95 latency, time-to-first-token, retry rate, and error rate.
- Tool calls per run, agent iterations, and stop reason (`completed`, `failed`,
  `budget_exhausted`, `cancelled`).
- Breakdown per agent role: `planner`, `executor`, `reporter`, `judge`.

Data source: `llm_calls` and the `metrics_daily` rollup.

### 1.2 Target Coverage (Company) (Current — Phase 1)
- A `company` has `target_assets` and `scope_rules` allow/deny.
- Coverage is computed from in-scope assets that are `discovered`, `tested`, and
  have status `finding`, `clean`, or `not_applicable`.
- Metrics: coverage percentage per company, per asset type, and a gap list.
- Daily coverage history for trends.

### 1.3 Finding Statistics (Planned — Phase 3)
- Severity and status distribution.
- New and closed finding trends, MTTR, and engagement comparison.
- Top CWE, OWASP, and ATT&CK technique categories.
- Drill-down to the filtered finding list.

### 1.4 Kill Chain & ATT&CK Statistics (Current — Phase 4)
- Coverage per stage: `reconnaissance` through `impact`, with objective and
  kill-chain event counts/status breakdowns.
- Coverage per ATT&CK tactic and technique across the full catalog: `tested`,
  `succeeded`, `failed`, `not_tested` via `GET /engagements/{id}/attack-matrix`.
- Objective ratio: `achieved`, `partially_achieved`, `not_achieved`.
- Detection opportunities derived from findings/graph ATT&CK metadata and
  included in Phase 5 reports.

## 2. Agent Chat, Shell Exec, and C2 Simulator (Chat current Phase 3; shell/C2/MCP current Phase 2)

### 2.1 Agent Chat (Current — Phase 3 subset)
- Per-engagement threads with persisted message history, redaction before
  storage/SSE, approvals, and findings panels in the SPA.
- The operator writes messages/objectives and constraints; agent output
  continues to come from agent runs and playbook steps (no inline LLM
  auto-reply; `agent.message.delta` streaming remains future).
- Messages are stored in `agent_chat_messages` and publish
  `agent.chat.message`; tool calls still pass through the policy guard.
- Chat does not add permissions. RBAC and scope still apply.

### 2.2 Shell Exec (Current — Phase 2)
- xterm.js 5 web terminal connected to the line-oriented PTY WebSocket in an
  ephemeral gVisor container (see
  [ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md)).
- Two modes: interactive operator and agent-driven through the `shell.exec`
  tool.
- Policy: command allowlist, path restriction, rate limit, timeout, output cap,
  and rejection with `approval_required` for high-impact actions; Phase 3
  approvals open a deduplicated pending request and authorize exactly one
  matching execution via `approval_id`.
- Audit records `run_id`, `session_id`, `command`, `cwd`, exit code, duration,
  redacted stdout/stderr, and actor.
- Containers are discarded after the session ends. A persistent workspace per
  engagement uses an ephemeral volume.

### 2.3 C2 / Backdoor Simulator (Current — Phase 2)
- `c2_listener` and `implant_simulator` run on the engagement sandbox network.
- `c2_sessions` stores the target, simulation protocol, check-in status, and
  last-seen time.
- The operator can spawn a shell from an active session; the shell enters the
  target sandbox container and is recorded in `shell_sessions`.
- An objective can be created directly from a C2 session.
- Persistence, beaconing, and channels are simulated in the lab with dummy data.
- The kill switch stops the listener, simulator, and related shells.

### 2.4 MCP (Current — Phase 2)
- MCP server registry with `stdio` and streamable HTTP transports.
- Each server runs in a separate container on the sandbox network through the
  internal JSON-RPC 2.0 client (see
  [ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md)).
- Credentials are fetched from OpenBao (`kv/sekira/mcp/...`) and injected at
  runtime; plaintext config secrets are rejected.
- Per-tool permissions: `read`, `execute`, `network`, `write_artifact`, plus a
  `requires_approval` flag and target allowlist.
- MCP output is treated as untrusted content; it cannot elevate permissions or
  change scope.

## 3. Skills & Playbook (Current — Phase 3 subset)

### 3.1 Skills (Current)
- Reusable capability units: manifest (`skill.yaml` metadata) and content
  (`SKILL.md`), stored in `skills`/`skill_versions`.
- Metadata: `id`, `name`, `version`, `tags`, `allowed_tools`, `risk_level`,
  `requires_approval`, `inputs`, `outputs`, `killchain_stage`,
  `attack_technique`.
- Immutable versions with deterministic SHA-256 checksums; prior versions are
  never rewritten. The library is global and operator/admin-managed.
- Skills provide guidance; execution still goes through sandbox tools limited
  by policy.

### 3.2 Playbook (Current — Phase 3 subset)
- YAML step DAG parsed with `safe_load` and validated by Pydantic (unique
  steps, dependency existence, cycle detection, bounded steps).
- Implemented features: input variables and template resolution, restricted
  success criteria (`path == value` / `path != value`), `approval_gate`,
  objective/kill-chain/ATT&CK metadata.
- Implemented step actions: `internal:noop`, `internal:create_finding`,
  `internal:request_approval`, and `skill:<slug>` guidance resolution.
- Conditional branches, retry loops, MCP/shell step execution, and ARQ playbook
  jobs remain future work; `retry`/`timeout_seconds` are validated but not
  executed.
- Run status: `pending`, `running`, `waiting_approval`, `succeeded`, `failed`,
  `cancelled`; step status adds `skipped`. Every status and output change is
  published over SSE (`playbook.run.updated`/`playbook.step.updated`).

```yaml
id: web-surface-check
version: 1
stage: discovery
attack_technique: T1595
inputs: [target]
steps:
  - id: discover
    uses: skill:recon/http-fingerprint
    with: { target: "{{ inputs.target }}" }
  - id: validate
    uses: skill:validation/safe-proof
    depends_on: [discover]
    approval_gate: true
    success_criteria: "evidence.confirmed == true"
  - id: report
    uses: internal:create_finding
    depends_on: [validate]
```

## 4. LLM Profile Config (Current — Phase 1)

- A profile stores `name`, `model` in `<provider>/<model>` format, `base_url`
  for OpenAI-compatible endpoints, `api_key_ref` in OpenBao, generation
  parameters, timeout, and fallbacks.
- `base_url` validation rejects malformed URLs and, by default, loopback,
  private-network, link-local/metadata, multicast, and reserved addresses to
  prevent SSRF. Set `SEKIRA_LLM_ALLOW_PRIVATE_BASE_URLS=true` to allow local or
  private OpenAI-compatible providers (e.g. Ollama); link-local/metadata
  endpoints remain blocked even with the flag.
- Agent role to profile mapping: `planner`, `executor`, `reporter`, `judge`.
- Validation on save includes model format, `base_url`, OpenBao `api_key_ref`
  scope (`openbao://kv/sekira/llm/...`), and a "Test connection" check.
- API keys are never returned to the frontend; the UI only shows
  `configured: true/false`.
- Fallbacks run in order on provider error or timeout. Every attempt is written
  to `llm_calls`.
- Budget guard per engagement and run: tokens, call count, cost, and duration.
  When exhausted, the run stops with `budget_exhausted`.

## 5. PostgreSQL Database (Current — Phase 0–2)

- PostgreSQL 16 is the only source of truth.
- Schema, indexes, partitions, and queries are in
  [`../architecture/data-model.md`](../architecture/data-model.md).
- Redis 7 is only the ARQ queue and cache. Losing Redis does not lose important
  state.
- Migrations use Alembic. Daily backups use `pg_dump` and WAL archiving.

## 6. Graph: Attack Graph & Attack Path (Current — Phase 4)

- Nodes/edges represent assets, hosts, services, vulnerabilities, credentials,
  actions, entry points, and objectives.
- Every node/edge has `source`, `confidence`, `evidence_artifact_id`,
  `properties.killchain_stage`/`attack_technique`, `first_seen`, and `last_seen`.
- Attack Paths are computed with bounded cycle-free traversal, scope/company
  filtered, scored, and displayed in React Flow + dagre with filters, path
  highlighting, snapshots, and diffs.
- Objectives, findings, C2 sessions, and shells populate graph nodes/edges
  automatically; agent tools can extend the graph; every change publishes
  `graph.updated` over SSE.
- Model and query details: [`attack-graph.md`](attack-graph.md).

## 7. Objective, Finding & Report (Current — Phase 1–5)

### 7.1 Objective (Current — Phase 1–4)
- An objective is the final kill-chain step set by the operator.
- Fields: title, description, `target_stage`, `attack_tactic`,
  `attack_technique`, success criteria, target company/assets, constraints, risk
  level, and status.
- Scope: engagement, finding, and access session (`finding_id` and
  `c2_session_id` links are current).
- Intake: the objective page/API and C2 session intake are current (Phases
  1–2); terminal objective intake is deferred, and natural-language objective
  intake from chat is not implemented (see
  [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md)).
- The agent performs backward planning from the objective, creates a task graph,
  then executes forward adaptively.
- Status: `draft`, `active`, `achieved`, `partially_achieved`, `not_achieved`,
  `cancelled`.

### 7.2 Finding (Current — Phase 3–4)
- Fields: title, severity, CVSS, CWE/OWASP, ATT&CK technique, kill-chain stage,
  target, description, impact, evidence, redacted reproduction steps,
  remediation, status, and owner.
- Findings link to objectives, target assets, evidence artifacts, and graph
  nodes (`node_id`); creating a finding creates/links a vulnerability node and a
  `supports_objective` edge when an objective is linked.
- A `confirmed` finding requires validated evidence.
- False positives are stored with their reason.

### 7.3 Report (Current — Phase 5)
- Fixed formats: Markdown, PDF (WeasyPrint), and JSON.
- Sections: executive summary, scope and RoE, methodology, attack path, ATT&CK
  coverage, findings, detection opportunities, recommendations, and evidence
  appendices.
- Automatic secret and sensitive-data redaction.
- Reports are stored in the S3-compatible object store as versioned artifacts with hashes.
- Report generation and downloads are written to the audit log; generation emits
  `report.ready` and downloads are audited through the API.
- Reports are generated synchronously from one redacted context shared across
  Markdown, PDF, and JSON, with a Recharts format summary on the SPA page.

## 8. Logs, Traffic & Terminal (Logs current Phase 1 partial; terminal current Phase 2; traffic metadata/viewer/SSE current Phase 3)

### 8.1 Logs (Current Phase 1 DB rows, filters, live SSE; search planned)
- Structured JSON logs: `ts`, `level`, `engagement_id`, `run_id`, `agent_id`,
  `tool`, `message`, `attrs`.
- Sources: API, worker, agent loop, tools/MCP, sandbox, and audit.
- Live tail uses SSE. Current Phase 1 filters: level, source, run; stage/
  technique filters arrive with kill-chain events (planned).
- Search uses PostgreSQL full-text search and `pg_trgm` (planned).
- Operational log retention is separate from the audit log.

### 8.2 Traffic (Current — Phase 3 metadata/viewer/SSE; capture adapters deployment-side)
- The authenticated API (`POST /engagements/{id}/traffic`) and `traffic.record`
  agent tool ingest captured HTTP(S), DNS, and PCAP metadata: method, host,
  path, status, size, timing, redacted headers, and bounded redacted previews.
- `traffic_records` is monthly range-partitioned and append-only (triggers
  reject UPDATE/DELETE/TRUNCATE) with 90-day partition retention maintenance.
- The SPA viewer displays records with host/method/kind filters, request and
  response previews, headers, and correlations to `run_id`, `finding_id`,
  `c2_session_id`, and request/response/PCAP artifacts (via `GET /traffic/{id}`).
- Live traffic is sent over SSE `traffic.record`.
- `Authorization`, `Cookie`, tokens, and secret patterns are redacted before
  storage and display.
- mitmproxy 11/tcpdump 4.99 capture daemons are deployment-side per
  [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md); the
  repository provides the ingestion contract and invariants.

### 8.3 Terminal (Current — Phase 2)
- xterm.js 5 connects to WebSocket `/api/v1/sessions/{id}/pty`.
- Features: attach/detach, resize, copy output, recording indicator, and spawn
  from a C2 session.
- Operator input passes through the same policy guard as the agent; each line
  is validated and audited.
- Redacted command summaries/outputs are stored in `command_logs`; evidence
  artifacts are stored in the S3-compatible object store via Phase 3 artifact
  APIs.
- Kill switches per session and per engagement stop the PTY, containers, and
  related C2 sessions.

## 9. SPA Page Map

| Route | Page | Status |
| --- | --- | --- |
| `/login` | Local auth and TOTP | Current (Phase 0) |
| `/` | Dashboard with SSE status and empty/summary state | Current (Phase 0–2) |
| `/engagements` | Engagement list and creation | Current (Phase 1) |
| `/engagements/$engagementId` | Engagement workspace: scope, objectives, stats, live logs, kill switch and Phase 3–4 links | Current (Phase 1–4) |
| `/settings/llm` | LLM profiles | Current (Phase 1) |
| `/engagements/$engagementId/chat` | Agent chat, approvals, findings | Current (Phase 3) |
| `/engagements/$engagementId/killchain` | Kill-chain board, event history, ATT&CK coverage matrix | Current (Phase 4) |
| `/engagements/$engagementId/graph` | Attack Graph, paths, filters, snapshots | Current (Phase 4) |
| `/engagements/$engagementId/runs` | Agent runs and playbook runs | Current (Phase 3) |
| `/engagements/$engagementId/sessions` | C2 sessions and shell sessions | Current (Phase 2) |
| `/engagements/$engagementId/terminal` | PTY terminal | Current (Phase 2) |
| `/engagements/$engagementId/traffic` | Traffic viewer and evidence artifacts | Current (Phase 3) |
| `/engagements/$engagementId/logs` | Live logs and audit | Current logs panel in workspace; dedicated route planned |
| `/engagements/$engagementId/reports` | Reports and artifacts | Current (Phase 5) |
| `/skills` | Skill library | Current (Phase 3) |
| `/playbooks` | Playbook library | Current (Phase 3) |
| `/settings/mcp` | MCP server registry | Current (Phase 2) |
| `/settings/users` | Users and RBAC | Planned (API current Phase 0; page planned) |