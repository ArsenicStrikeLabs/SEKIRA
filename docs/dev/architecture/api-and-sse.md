# SPA, SSE & API Contract

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

This document is the contract for the implemented API/SSE/SPA (Phase 0–5).

## SPA Pattern (Current)

- The frontend is a React 19 SPA built with Vite 7. The production build is
  served by the Node static server behind Caddy 2. All non-`/api` routes fall
  back to `index.html` after the Caddy route auth gate.
- Routing uses TanStack Router 1. Data caching uses TanStack Query 5.
- The source of truth is on the server. SSE events invalidate queries or update
  the cache directly with `queryClient.setQueryData`.
- Auth uses an `HttpOnly`, `Secure`, `SameSite=Lax` session cookie.
  `EventSource` uses that cookie. Caddy validates SPA navigations with
  `forward_auth` to `/api/v1/me`.
- The only public route is `/login`. Other routes require a session and a role
  checked by the API.
- Ephemeral UI state uses Zustand 5.
- Current SPA routes: `/login`, `/` (dashboard), `/engagements`,
  `/engagements/$engagementId`, `/engagements/$engagementId/sessions`,
  `/engagements/$engagementId/terminal`, `/engagements/$engagementId/chat`,
  `/engagements/$engagementId/runs`, `/engagements/$engagementId/traffic`,
  `/engagements/$engagementId/killchain`, `/engagements/$engagementId/graph`,
  `/engagements/$engagementId/reports`, `/skills`, `/playbooks`,
  `/settings/llm`, `/settings/mcp`, plus the not-found page. The full target route map is in
  [`../design/features-and-modules.md`](../design/features-and-modules.md#9-spa-page-map).

## SSE (Current)

### Endpoints

- `GET /api/v1/engagements/{engagement_id}/stream` — engagement event stream
  (requires engagement membership; admin bypass).
- `GET /api/v1/me/stream` — global notifications for the current user
  (`approval.requested`, `approval.decided`, `report.ready`,
  `system.killswitch`; global notifications are visible to operator/admin).
- Query `types=log,graph.updated,killchain.updated` filters events on the
  server.

### Event Format

SSE uses `id` so the browser sends `Last-Event-ID` on reconnect.

```text
id: 1048576
event: killchain.updated
retry: 3000
data: {"v":1,"type":"killchain.updated","ts":"2026-12-18T10:00:00Z","engagement_id":"...","run_id":"...","data":{"objective_id":"...","from_stage":"discovery","to_stage":"lateral_movement","tactic":"TA0008","technique":"T1021"}}

```

The heartbeat is a comment every 15 seconds: `: ping\n\n`.

### Event Types

All event names below are defined in the shared `EventType` vocabulary and have
Pydantic payload schemas. The **Emitted now** column shows which events the
current Phase 0–5 code actually publishes; the others are reserved for the
phase that introduces their feature.

| Event | Summary data | Emitted now |
| --- | --- | --- |
| `run.started` | `run_id`, `objective_id`, `stage` | Yes (Phase 1) |
| `run.finished` | `run_id`, `status`, `usage` | Yes (Phase 1) |
| `agent.message.delta` | `run_id`, `message_id`, `delta` | Planned (future) |
| `agent.chat.message` | `thread_id`, `message_id`, `role` | Yes (Phase 3) |
| `tool.call` | `run_id`, `tool_name`, `status` | Yes (Phase 1) |
| `tool.result` | `run_id`, `tool_name`, `status` | Yes (Phase 1) |
| `shell.output` | `session_id`, `chunk`, `seq` | Yes (Phase 2) |
| `c2.session.updated` | `c2_session_id`, `status`, `last_checkin_at` | Yes (Phase 2) |
| `log` | `level`, `source`, `message`, `attrs` | Yes (Phase 1) |
| `traffic.record` | `traffic_id`, request/response summary | Yes (Phase 3) |
| `graph.updated` | `node_ids`, `edge_ids`, `stage`, `technique` | Yes (Phase 4) |
| `killchain.updated` | `objective_id`, `from_stage`, `to_stage`, `tactic`, `technique` | Yes (Phase 3 tool, Phase 4 kill-chain events) |
| `objective.updated` | `objective_id`, `status`, `progress` | Yes (Phase 1; progress tool in Phase 3) |
| `finding.updated` | `finding_id`, `status`, `severity` | Yes (Phase 3) |
| `stats.updated` | summary metrics that changed | Yes (Phase 1) |
| `approval.requested` | `approval_id`, `risk_level` | Yes (Phase 3) |
| `approval.decided` | `approval_id`, `status` | Yes (Phase 3) |
| `playbook.run.updated` | `run_id`, `playbook_id`, `status` | Yes (Phase 3) |
| `playbook.step.updated` | `run_id`, `step_key`, `status`, `attempt` | Yes (Phase 3) |
| `report.ready` | `report_id`, `artifact_id` | Yes (Phase 5) |
| `system.killswitch` | `scope`, `target_id` | Yes (Phase 2) |
| `resync` | `reason` (server-generated; never persisted) | Yes (Phase 0) |

### Reconnect & Replay (Current)

- Persistent events are written to the `events` table with `id BIGSERIAL` in the
  same transaction as the state change.
- The browser sends `Last-Event-ID`. The server replays at most the last 500
  events or the last 5 minutes, then continues with the live tail.
- If replay is too far behind, the server sends a `resync` event. The SPA
  refetches the REST snapshot.
- Backpressure: the per-connection buffer is bounded. Slow clients are
  disconnected and directed to replay.
- Caddy 2 must use `flush_interval -1`. Stream timeout is 1 hour.
- Streams revalidate session/role on every event and idle interval; connection
  limits reject excess streams with `429`.

### SSE and WebSocket Split

- Dashboard, logs, statistics, and current run status use SSE.
- The PTY terminal (Phase 2) uses WebSocket `/api/v1/sessions/{id}/pty`
  (session-cookie auth, Origin guard, engagement write RBAC). Client frames
  are JSON: `{"type":"input","data":"..."}`, `{"type":"resize","cols":N,"rows":N}`,
  `{"type":"ping"}`; server frames are `ready`, `output` (`data`, `seq`),
  `error` (`code`, `message`), `exit` (`code`/`reason`), `resized`, `pong`.
  Each input line passes the same shell policy/scope guard and audit trail as
  `shell.exec`.
- WebSocket is not used for dashboards.

## REST API

Prefix `/api/v1`. Consistent error format:

```json
{ "error": { "code": "scope_denied", "message": "target out of scope", "details": null } }
```

OpenAPI/Swagger is served at `/api/v1/docs` and `/api/v1/openapi.json` only when
`SEKIRA_ENV` is not `production`.

### Implemented endpoints (Phase 0–5)

#### Health, Auth & Me

- `GET /health/live` — liveness probe.
- `GET /health/ready` — authenticated cached readiness check.
- `POST /auth/login`
- `POST /auth/logout`
- `POST /auth/refresh`
- `GET /me`
- `GET /me/stream`

#### Users & RBAC

- `GET /users`
- `POST /users`
- `PATCH /users/{user_id}`

#### Engagement & Scope

- `GET /engagements`
- `POST /engagements`
- `GET /engagements/{id}`
- `PATCH /engagements/{id}`
- `DELETE /engagements/{id}`
- `GET /engagements/{id}/members`
- `POST /engagements/{id}/members`
- `PATCH /engagements/{id}/members/{user_id}`
- `DELETE /engagements/{id}/members/{user_id}`
- `GET /engagements/{id}/companies`
- `POST /engagements/{id}/companies`
- `PATCH /engagements/{id}/companies/{company_id}`
- `DELETE /engagements/{id}/companies/{company_id}`
- `GET /engagements/{id}/scope-rules`
- `POST /engagements/{id}/scope-rules`
- `PATCH /engagements/{id}/scope-rules/{rule_id}`
- `DELETE /engagements/{id}/scope-rules/{rule_id}`
- `GET /engagements/{id}/targets`
- `POST /engagements/{id}/targets`
- `PATCH /engagements/{id}/targets/{asset_id}`
- `DELETE /engagements/{id}/targets/{asset_id}`

Engagement member mutations (`POST`/`PATCH`/`DELETE`) require an engagement
`owner` or global `admin`; the last remaining owner cannot be removed or
demoted. Global `viewer`/`auditor` accounts remain read-only regardless of
membership role.

#### Objectives, Runs, Stats & Logs

- `GET /engagements/{id}/objectives`
- `POST /engagements/{id}/objectives`
- `GET /objectives/{id}`
- `PATCH /objectives/{id}`
- `DELETE /objectives/{id}`
- `POST /objectives/{id}/execute`
- `POST /objectives/{id}/cancel`
- `GET /engagements/{id}/runs`
- `POST /engagements/{id}/runs`
- `GET /runs/{id}`
- `GET /runs/{id}/messages`
- `GET /runs/{id}/tool-calls`
- `POST /runs/{id}/cancel`
- `GET /engagements/{id}/stats?from=&to=&company_id=&stage=&tactic=&model=&role=&profile_id=`
- `GET /engagements/{id}/coverage`
- `GET /engagements/{id}/killchain`
- `GET /engagements/{id}/attack-coverage`
- `GET /engagements/{id}/logs?level=&source=&run_id=&cursor=`

#### Phase 2: MCP, Shell, C2, Kill Switch, Audit

- `GET /mcp-servers?engagement_id=` (global entries admin-only)
- `POST /mcp-servers` (admin)
- `GET /mcp-servers/{id}` (global entries admin-only)
- `PATCH /mcp-servers/{id}` (admin)
- `DELETE /mcp-servers/{id}` (admin)
- `POST /mcp-servers/{id}/health` (admin; blocked by engagement kill switch)
- `GET /mcp-servers/{id}/tools` (admin; audited; blocked by engagement kill switch)
- `GET /engagements/{id}/shell-sessions`
- `POST /engagements/{id}/shell-sessions`
- `GET /shell-sessions/{id}`
- `POST /shell-sessions/{id}/exec`
- `DELETE /shell-sessions/{id}`
- `GET /shell-sessions/{id}/commands`
- `POST /shell-sessions/{id}/kill` (alias `/killswitch`; operator/admin)
- `WS /api/v1/sessions/{id}/pty`
- `GET /engagements/{id}/c2-sessions`
- `POST /engagements/{id}/c2-sessions`
- `GET /c2-sessions/{id}`
- `GET /engagements/{id}/c2-sessions/{session_id}/events`
- `POST /c2-sessions/{id}/checkin`
- `POST /c2-sessions/{id}/stop`
- `POST /c2-sessions/{id}/shell`
- `POST /c2-sessions/{id}/kill` (alias `/killswitch`; operator/admin)
- `POST /engagements/{id}/killswitch` (operator/admin)
- `POST /engagements/{id}/killswitch/reset` (operator/admin)
- `GET /engagements/{id}/audit-logs?action=&actor_type=&from=&to=&cursor=&limit=`
  (admin/auditor)
- `GET /engagements/{id}/audit-logs/verify` (admin/auditor; verifies the global
  chain and returns `chain_scope: "global"`)
- `GET /audit-logs/verify` (admin/auditor; global chain)

#### LLM Profiles

- `GET /llm-profiles`
- `POST /llm-profiles`
- `GET /llm-profiles/{id}`
- `PATCH /llm-profiles/{id}`
- `DELETE /llm-profiles/{id}`
- `POST /llm-profiles/{id}/test`

#### Phase 3: Skills, Chat, Approvals, Playbooks, Findings, Traffic, Artifacts

- `GET /skills?tag=&risk_level=`
- `POST /skills` (operator/admin)
- `GET /skills/{id}`
- `GET /skills/{id}/versions`
- `POST /skills/{id}/versions` (operator/admin)
- `GET /engagements/{id}/threads`
- `POST /engagements/{id}/threads` (title redacted)
- `DELETE /threads/{id}`
- `GET /threads/{id}/messages?limit=&before_id=` (bounded newest page)
- `POST /threads/{id}/messages` (user messages only)
- `GET /engagements/{id}/approvals?status=`
- `GET /approvals/{id}`
- `POST /approvals/{id}/decide` (decision `approved`/`denied`; denial requires a reason)
- `GET /playbooks`
- `POST /playbooks` (operator/admin; JSON `definition` or `yaml`)
- `POST /engagements/{id}/playbooks/{slug}/run`
- `GET /engagements/{id}/playbook-runs`
- `GET /playbook-runs/{id}`
- `POST /playbook-runs/{id}/resume`
- `POST /playbook-runs/{id}/cancel`
- `GET /engagements/{id}/findings?severity=&status=&objective_id=&company_id=&target_asset_id=&limit=&offset=`
- `POST /engagements/{id}/findings`
- `GET /findings/{id}`
- `PATCH /findings/{id}`
- `DELETE /findings/{id}`
- `GET /engagements/{id}/traffic?run_id=&host=&method=&kind=&c2_session_id=&limit=`
- `POST /engagements/{id}/traffic`
- `GET /traffic/{id}`
- `GET /engagements/{id}/artifacts?limit=&offset=`
- `POST /engagements/{id}/artifacts` (bounded base64 upload; RFC 5987-safe download names)
- `GET /artifacts/{id}`
- `GET /artifacts/{id}/download` (RBAC-authorized, SHA-256 verified, audited)

Shell exec (`POST /shell-sessions/{id}/exec`) accepts an optional `approval_id`
for high-impact commands; denied high-impact/MCP approval-required calls return
`details.approval_id` for the operator queue. Artifact downloads are audited
and set `Cache-Control: no-store`.

#### Phase 4: Graph, Kill Chain & ATT&CK

- `GET /engagements/{id}/graph?kind=&source=&min_confidence=&stage=&technique=&company_id=`
  (bounded to 500 nodes; response includes `total_nodes` and `truncated`)
- `GET /engagements/{id}/graph/paths?start=&objective=&company_id=&max_depth=&limit=`
  (bounded traversal; max depth 10, max 100 paths)
- `POST /engagements/{id}/graph/nodes` (scope-validated on all target-like
  properties and minimal required identity properties; idempotent natural key)
- `POST /engagements/{id}/graph/edges` (scope-validated on target-like
  properties; idempotent edge identity)
- `GET /engagements/{id}/graph/snapshots?limit=` (default 50, max 200)
- `POST /engagements/{id}/graph/snapshots` (capped payload; write RBAC)
- `GET /engagements/{id}/graph/snapshots/{snap}/diff?against=`
- `GET /engagements/{id}/killchain/events?objective_id=&status=&limit=`
- `POST /engagements/{id}/killchain/transition` (operator/admin write; same
  approval-gated transition service as the agent tool)
- `GET /engagements/{id}/attack-matrix`

`PATCH /objectives/{id}` stage changes go through the kill-chain transition
service, persist `killchain_events`, and accept optional `approval_id` for
critical stages (`persistence`, `exfiltration`, `impact`) so they cannot bypass
the approval gate. `GET /engagements/{id}/killchain` returns per-stage event
counts (including `running`), status breakdowns, and the latest timestamp.
Graph node/edge writes require engagement write RBAC and write both graph action
audit rows and attributed `scope.check` rows; reads require engagement read
RBAC. Graph paths are cycle-free and end at `objective` nodes.

#### Phase 5: Reports, Audit Archive & Metrics

- `GET /engagements/{id}/reports?limit=&offset=`
- `POST /engagements/{id}/reports` (engagement write; `title`, `format` =
  `markdown`/`pdf`/`json`, optional `objective_id`)
- `GET /reports/{id}`
- `GET /reports/{id}/download` (RBAC-authorized, SHA-256 verified, audited)
- `POST /engagements/{id}/audit-logs/archive` (admin/auditor; verifies the
  global audit chain and stores an engagement JSONL archive artifact)
- `GET /metrics` (outside `/api/v1`; requires `Authorization: Bearer
  $SEKIRA_METRICS_TOKEN` or an authenticated admin/auditor session)

Report generation builds one redacted context from engagement/scope/objective,
finding, graph/path, kill-chain/ATT&CK, coverage, and artifact data, then renders
the requested format. The report row is metadata only; bytes are immutable
artifacts. Generation publishes `report.ready` and is audited as
`report.generate`; downloads are audited as `report.download`. Audit archive
exports are fail-closed on chain verification failure and are audited as
`audit.archive`.

## Internal Tool Contract

Tools do not write to the database directly. All tools go through the service
layer with scope, budget, and audit validation.

### Implemented tools (Phase 1 read-only + Phase 2 policy-guarded)

Phase 1 read-only:

- `engagement.get_scope`
- `objective.get`
- `attack.search_techniques`
- `killchain.get_stage`

Phase 2 execution (all pass the scope guard, kill-switch check, redaction, and
audit trail; `tool_calls.source` is `shell`, `mcp`, or `c2`):

- `shell.open_session`
- `shell.exec`
- `c2.list_sessions`
- `c2.open_shell`
- `mcp.list_tools`
- `mcp.call_tool`

Phase 3 tools (all pass through the same middleware, audit, and redaction;
`shell.exec` and `mcp.call_tool` accept an optional `approval_id` for
approval-gated actions):

- `skill.load` — load an immutable skill version (guidance only)
- `playbook.run` — start a validated playbook run for the current objective
- `finding.create` / `finding.update` — validated finding mutations
- `artifact.store` — store bounded base64 evidence in the artifact store
- `traffic.record` — append a redacted traffic record
- `approval.request` — open a human-in-the-loop approval request
- `killchain.transition` — validated objective stage transition persisted to
  `killchain_events`; critical stages require a matching approved `approval_id`
- `objective.update_progress` — report objective progress/status

Phase 4 tools (same middleware, audit, and redaction; graph targets are also
scope-validated by the runtime middleware):

- `attack.map_technique` — validate stage/technique and return canonical tactic
- `graph.upsert_node` — idempotent node upsert with stage/technique metadata
- `graph.upsert_edge` — idempotent directed edge upsert
- `graph.find_paths` — cycle-free scored attack paths

Every tool call produces a `tool_calls` row and SSE `tool.call`/`tool.result`
events; tool arguments are validated with strict Pydantic models and outputs
are treated as untrusted observations.

Long tool output is truncated and can be stored in the S3-compatible object
store as an artifact via `artifact.store`.
