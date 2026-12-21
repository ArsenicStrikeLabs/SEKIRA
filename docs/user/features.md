# Features Available Today

> **Status:** Current · **Audience:** Client · **Phase:** 0–2 · **Last verified:** 2026-12-21

This page lists only capabilities that are implemented in the current codebase.
For the target v1 design of later phases, see the developer design documents
linked from [`../README.md`](../README.md).

## Available now (Phase 0–2)

- **Engagement & scope management:** companies, target assets, allow/deny scope
  rules, membership management, period/RoE gates, and audit logging.
- **Objectives & kill-chain mapping:** stage/tactic/technique validation against
  the bundled ATT&CK catalog, success criteria, constraints, risk levels, and
  terminal-state tracking.
- **LLM profiles & fallbacks:** LiteLLM `<provider>/<model>` profiles, ordered
  fallbacks, write-only API keys in OpenBao, role bindings, and connection
  tests.
- **Planner–executor loop:** validated backward plans, read-only tools plus
  policy-guarded shell/MCP/C2 tools, budget guardrails, cancellation, stale-run
  recovery, and persisted run transcripts.
- **Sandbox shell & terminal:** ephemeral gVisor/`runsc` containers, allowlisted
  commands with path/timeout/output/rate policy, xterm.js PTY WebSocket
  terminal, redacted command logs, and per-session kill switch.
- **MCP registry:** stdio and streamable HTTP servers in isolated sandbox
  containers, OpenBao credential references, per-tool permissions/target
  allowlists, health checks, and untrusted redacted output.
- **C2 simulator:** lab-only synthetic C2 listener/implant sessions on the
  sandbox network with check-ins, shell spawning, events, and objective intake
  (including the C2 session selector in the SPA objective form).
- **Runtime scope guard & WireGuard egress:** default-deny target verification
  in tool middleware and execution services, always-blocked metadata/loopback/
  control-plane destinations, and per-engagement WireGuard policy rendering.
- **Audit, redaction & kill switch:** secret redaction before storage/SSE,
  hash-chain verification endpoints for admin/auditor, 90-day C2 event
  retention, and engagement kill switch that stops runs/shells/C2/PTY sessions.
- **Statistics, logs, audit & SSE:** LLM/run statistics, company coverage,
  append-only logs, hash-chained audit records, and live event streams.
- **SPA:** login/TOTP, engagement workspace, live logs, LLM settings, MCP
  settings, sessions/C2, and the sandbox terminal.
- **Self-hosted deployment:** rootless Podman 5 + `podman-compose` stack with
  Caddy TLS, PostgreSQL 16, Redis 7, OpenBao, and an S3-compatible object store.

## Not yet available (planned)

These features are designed in developer documents but are **not implemented**
and must not be treated as available:

- Phase 3: agent chat, approval workflow, skills, YAML playbooks,
  findings/evidence object store, traffic capture.
- Phase 4: attack graph, attack-path queries, adaptive kill-chain board,
  ATT&CK coverage matrix.
- Phase 5: PDF/Markdown/JSON reports, audit archive export,
  Prometheus/Grafana/Loki observability dashboards, backup/restore hardening.

High-impact shell commands, approval-gated MCP tools, and approval-requiring
stages are rejected with `approval_required` until the Phase 3 approval
workflow is available.
