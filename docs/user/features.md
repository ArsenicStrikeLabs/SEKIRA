# Features Available Today

> **Status:** Current · **Audience:** Client · **Phase:** 0–5 · **Last verified:** 2026-12-21

This page lists only capabilities that are implemented in the current codebase.
For the target v1 design of later phases, see the developer design documents
linked from [`../README.md`](../README.md).

## Available now (Phase 0–5)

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
- **Agent chat, approvals & findings (Phase 3):** engagement-scoped persisted
  chat threads with secret redaction, a human-in-the-loop approval queue with
  single-use fingerprinted decisions integrated with high-impact shell/MCP
  actions, and finding CRUD with ATT&CK metadata and evidence validation.
- **Skills & playbooks (Phase 3):** immutable versioned skill library with
  checksums, and validated YAML playbooks with input variables, success
  criteria, dependency ordering, approval gates, and live run/step status.
- **Evidence artifacts & traffic (Phase 3):** S3-compatible object-store
  evidence artifacts with SHA-256 verified audited downloads, and append-only
  redacted traffic records (HTTP(S)/DNS/PCAP metadata) with filtering and live
  SSE. Traffic capture adapters are deployment-side; records are ingested via
  the authenticated API or `traffic.record` tool.
- **Attack graph & kill-chain board (Phase 4):** node/edge graph with confidence,
  provenance, stage/technique metadata, bounded attack-path traversal, snapshots
  and diffs, an interactive graph viewer with filters and path highlighting,
  persisted kill-chain transition events with critical-stage approvals, and a
  full ATT&CK coverage matrix.
- **Reports & audit archive (Phase 5):** redacted Markdown, PDF, and JSON
  engagement reports stored as SHA-256 verified artifacts with audited
  downloads, plus hash-verified audit JSONL archive exports (admin/auditor).
- **Observability & backups (Phase 5):** OpenTelemetry tracing, authenticated
  Prometheus metrics, provisioned Grafana datasources/dashboard, Loki log
  aggregation, and PostgreSQL/object-store/OpenBao backup and restore scripts.
- **Statistics, logs, audit & SSE:** LLM/run statistics, company coverage,
  append-only logs, hash-chained audit records, and live event streams.
- **SPA:** login/TOTP, engagement workspace, live logs, LLM settings, MCP
  settings, sessions/C2, the sandbox terminal, chat/approvals/findings, runs &
  playbooks, traffic & evidence, attack graph, kill-chain/ATT&CK board,
  reports, and the skills/playbooks libraries.
- **Self-hosted deployment:** rootless Podman 5 + `podman-compose` stack with
  Caddy TLS, PostgreSQL 16, Redis 7, OpenBao, and an S3-compatible object store.

## Not yet available (post-v1)

These remain future work and must not be treated as available:

- Post-v1: SIEM detection export, collaborative graph/kill-chain editing,
  worker capacity improvements, and dedicated search/dashboard experiments.

High-impact shell commands, approval-gated MCP tools, and approval-requiring
playbook steps remain fail-closed until an operator grants a matching
single-use approval; unrelated or replayed approvals are rejected.
