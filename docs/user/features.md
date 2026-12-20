# Features Available Today

> **Status:** Current · **Audience:** Client · **Phase:** 0–1 · **Last verified:** 2026-12-20

This page lists only capabilities that are implemented in the current codebase.
For the target v1 design of later phases, see the developer design documents
linked from [`../README.md`](../README.md).

## Available now (Phase 0–1)

- **Engagement & scope management:** companies, target assets, allow/deny scope
  rules, membership management, period/RoE gates, and audit logging.
- **Objectives & kill-chain mapping:** stage/tactic/technique validation against
  the bundled ATT&CK catalog, success criteria, constraints, risk levels, and
  terminal-state tracking.
- **LLM profiles & fallbacks:** LiteLLM `<provider>/<model>` profiles, ordered
  fallbacks, write-only API keys in OpenBao, role bindings, and connection
  tests.
- **Planner–executor loop:** validated backward plans, four read-only tools,
  budget guardrails, cancellation, stale-run recovery, and persisted run
  transcripts.
- **Statistics, logs, audit & SSE:** LLM/run statistics, company coverage,
  append-only logs, hash-chained audit records, and live event streams.
- **SPA:** login/TOTP, engagement workspace, live logs, and LLM settings.
- **Self-hosted deployment:** rootless Podman 5 + `podman-compose` stack with
  Caddy TLS, PostgreSQL 16, Redis 7, OpenBao, and an S3-compatible object store.

## Not yet available (planned)

These features are designed in developer documents but are **not implemented**
and must not be treated as available:

- Phase 2: sandboxed shell execution, PTY terminal, MCP servers, C2/backdoor
  simulator, full kill switch.
- Phase 3: agent chat, skills, YAML playbooks, findings/evidence object store,
  traffic capture.
- Phase 4: attack graph, attack-path queries, adaptive kill-chain board,
  ATT&CK coverage matrix.
- Phase 5: PDF/Markdown/JSON reports, full audit verification/retention,
  Prometheus/Grafana/Loki observability dashboards, backup/restore hardening.

Phase 1 execution tools are read-only and cannot modify scope or execute
commands.
