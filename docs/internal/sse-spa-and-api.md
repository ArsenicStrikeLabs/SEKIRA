# SPA, SSE & API Contract

## SPA Pattern

- The frontend is a React 19 SPA built with Vite 7 and served by Caddy 2. All
  non-`/api` routes fall back to `index.html`.
- Routing uses TanStack Router 1. Data caching uses TanStack Query 5.
- The source of truth is on the server. SSE events invalidate queries or update
  the cache directly with `queryClient.setQueryData`.
- Auth uses an `HttpOnly`, `Secure`, `SameSite=Lax` session cookie.
  `EventSource` uses that cookie.
- The only public route is `/login`. Other routes require a session and a role
  checked by the API.
- Ephemeral UI state uses Zustand 5.

## SSE

### Endpoints

- `GET /api/v1/engagements/{engagement_id}/stream` — engagement event stream.
- `GET /api/v1/me/stream` — global notifications: approvals, completed reports,
  system status.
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

| Event | Summary data |
| --- | --- |
| `run.started` | `run_id`, `objective_id`, `stage` |
| `run.finished` | `run_id`, `status`, `usage` |
| `agent.message.delta` | `run_id`, `message_id`, `delta` |
| `agent.chat.message` | `thread_id`, `message_id`, `role` |
| `tool.call` | `run_id`, `tool_name`, `status` |
| `tool.result` | `run_id`, `tool_name`, `status` |
| `shell.output` | `session_id`, `chunk`, `seq` |
| `c2.session.updated` | `c2_session_id`, `status`, `last_checkin_at` |
| `log` | `level`, `source`, `message`, `attrs` |
| `traffic.record` | `traffic_id`, request/response summary |
| `graph.updated` | `node_ids`, `edge_ids`, `stage`, `technique` |
| `killchain.updated` | `objective_id`, `from_stage`, `to_stage`, `tactic`, `technique` |
| `objective.updated` | `objective_id`, `status`, `progress` |
| `finding.updated` | `finding_id`, `status`, `severity` |
| `stats.updated` | summary metrics that changed |
| `approval.requested` | `approval_id`, `risk_level` |
| `approval.decided` | `approval_id`, `status` |
| `report.ready` | `report_id`, `artifact_id` |
| `system.killswitch` | `scope`, `target_id` |

### Reconnect & Replay

- Persistent events are written to the `events` table with `id BIGSERIAL` in the
  same transaction as the state change.
- The browser sends `Last-Event-ID`. The server replays at most the last 500
  events or the last 5 minutes, then continues with the live tail.
- If replay is too far behind, the server sends a `resync` event. The SPA
  refetches the REST snapshot.
- Backpressure: the per-connection buffer is bounded. Slow clients are
  disconnected and directed to replay.
- Caddy 2 must use `flush_interval -1`. Stream timeout is 1 hour.

### SSE and WebSocket Split

- Dashboard, logs, statistics, graph, kill chain, traffic, chat, and run status
  use SSE.
- The PTY terminal uses WebSocket `/api/v1/sessions/{id}/pty`.
- WebSocket is not used for dashboards.

## REST API

Prefix `/api/v1`. Consistent error format:

```json
{ "error": { "code": "scope_denied", "message": "target out of scope", "details": null } }
```

### Auth & Settings

- `POST /auth/login`
- `POST /auth/logout`
- `POST /auth/refresh`
- `GET /llm-profiles`
- `POST /llm-profiles`
- `PATCH /llm-profiles/{id}`
- `DELETE /llm-profiles/{id}`
- `POST /llm-profiles/{id}/test`
- `GET /mcp-servers`
- `POST /mcp-servers`
- `PATCH /mcp-servers/{id}`
- `DELETE /mcp-servers/{id}`
- `POST /mcp-servers/{id}/health`
- `GET /skills`
- `POST /skills`
- `GET /skills/{id}/versions`
- `POST /skills/{id}/versions`

### Engagement & Objective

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
- `GET /engagements/{id}/stats?from=&to=&company_id=&stage=&tactic=&model=&role=&profile_id=`
- `GET /engagements/{id}/coverage`
- `GET /engagements/{id}/killchain`
- `GET /engagements/{id}/attack-coverage`
- `GET /engagements/{id}/objectives`
- `POST /engagements/{id}/objectives`
- `GET /objectives/{id}`
- `PATCH /objectives/{id}`
- `DELETE /objectives/{id}`
- `POST /objectives/{id}/execute`
- `POST /objectives/{id}/cancel`

Engagement member mutations (`POST`/`PATCH`/`DELETE`) require an engagement
`owner` or global `admin`; the last remaining owner cannot be removed or
demoted. Global `viewer`/`auditor` accounts remain read-only regardless of
membership role.

### Agent Chat & Run

- `GET /engagements/{id}/threads`
- `POST /engagements/{id}/threads`
- `GET /threads/{id}/messages`
- `POST /threads/{id}/messages`
- `GET /engagements/{id}/runs`
- `POST /engagements/{id}/runs`
- `GET /runs/{id}`
- `GET /runs/{id}/messages`
- `GET /runs/{id}/tool-calls`
- `POST /runs/{id}/cancel`
- `GET /engagements/{id}/findings`
- `POST /engagements/{id}/findings`
- `PATCH /findings/{id}`
- `POST /approvals/{id}/decide`

### Playbook

- `GET /playbooks`
- `POST /playbooks`
- `POST /engagements/{id}/playbooks/{slug}/run`
- `GET /playbook-runs/{id}`
- `POST /playbook-runs/{id}/cancel`

### Graph

- `GET /engagements/{id}/graph`
- `GET /engagements/{id}/graph/paths?start=&objective=&max_depth=`
- `POST /engagements/{id}/graph/nodes`
- `POST /engagements/{id}/graph/edges`
- `POST /engagements/{id}/graph/snapshots`
- `GET /engagements/{id}/graph/snapshots/{snap}/diff`

### C2 & Shell

- `GET /engagements/{id}/c2-sessions`
- `POST /engagements/{id}/c2-sessions`
- `POST /c2-sessions/{id}/stop`
- `POST /c2-sessions/{id}/shell`
- `POST /engagements/{id}/shell-sessions`
- `GET /shell-sessions/{id}`
- `DELETE /shell-sessions/{id}`
- `WS /api/v1/sessions/{id}/pty`

### Logs, Traffic, Audit

- `GET /engagements/{id}/logs?level=&source=&run_id=&cursor=`
- `GET /engagements/{id}/traffic?run_id=&host=&method=&c2_session_id=`
- `GET /traffic/{id}`
- `GET /engagements/{id}/audit-logs`

### Reports & Artifacts

- `POST /engagements/{id}/reports`
- `GET /reports/{id}`
- `GET /artifacts/{id}/download`

Artifact downloads pass through RBAC authorization and audit. Download URLs are
short-lived.

## Internal Tool Contract

Tools do not write to the database directly. All tools go through the service
layer with scope, budget, and audit validation.

- `shell.exec`
- `shell.open_session`
- `c2.list_sessions`
- `c2.open_shell`
- `mcp.list_tools`
- `mcp.call_tool`
- `skill.load`
- `playbook.run`
- `killchain.transition`
- `attack.map_technique`
- `graph.upsert_node`
- `graph.upsert_edge`
- `graph.find_paths`
- `finding.create`
- `finding.update`
- `objective.update_progress`
- `artifact.store`
- `traffic.record`
- `approval.request`

Every tool call produces a `tool_calls` row, an SSE event, and a log entry.
Long output is truncated and stored in the S3-compatible object store as an artifact.
