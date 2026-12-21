# Implementation Roadmap

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

The order is arranged so the security, data, and kill-chain foundations are
completed before risky automated execution. The stack follows
[tech-stack.md](tech-stack.md) without alternatives.

Phase 0, Phase 1, and Phase 2 are **implemented**. Phases 3–5 are **planned**
and not available in the current codebase.

## Phase 0 — Foundations (1–2 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-0-foundations.md](../implementation/phase-0-foundations.md).

- Repo structure: `apps/web` (React 19 + Vite 7), `apps/api` (FastAPI),
  `apps/worker` (ARQ), `packages/`, `deploy/compose`.
- PostgreSQL 16 + Alembic, Redis 7, S3-compatible object store (SeaweedFS mini
  in compose; see [ADR 0001](../adr/0001-phase-0-stack-deviations.md)), OpenBao
  (raft-backed).
- Local auth with Argon2id + TOTP, session cookie, RBAC.
- Podman 5 + podman-compose + Caddy 2: `web`, `api`, `worker`, `postgres`,
  `redis`, `objectstore`, `openbao`, `sandbox-runner`, `otel-collector`.
- API v1 contract, basic SSE hub (`events`, heartbeat, replay), SPA shell, login
  page, and empty dashboard.
- `attack_techniques` catalog and kill-chain stage enum.

## Phase 1 — Engagement, Objective & LLM (2–3 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-1-engagement-objective-llm.md](../implementation/phase-1-engagement-objective-llm.md).

- CRUD for engagements, companies, target assets, and allow/deny scope rules.
- LLM profile `<provider>/<model>` with LiteLLM, fallback, test connection, and
  `llm_calls` recording.
- Objective CRUD with `target_stage`, ATT&CK tactic/technique, success criteria,
  and risk level.
- Minimal planner–executor agent loop with read-only tools.
- LLM statistics and live logs over SSE.

## Phase 2 — Sandbox, Shell, MCP & C2 (2–3 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-2-sandbox-shell-mcp-c2.md](../implementation/phase-2-sandbox-shell-mcp-c2.md).

- Shell exec in gVisor containers + PTY WebSocket + xterm.js.
- Scope guard in tool middleware + WireGuard egress.
- Full audit-log verification/retention and secret redaction (Phase 0 already
  provides the append-only hash-chained audit table and event writers).
- MCP registry, sandbox MCP servers, per-tool permissions.
- C2 listener and implant simulator on the sandbox network, `c2_sessions`,
  `c2_events`, and shell spawning.
- Kill switch for sessions, C2 sessions, and engagements.
- Compose adds the one-shot `sandbox-image` builder for
  `sekira-sandbox:local`, host Podman socket/profile/WireGuard volume mounts,
  and `deploy/sandbox/install-host-profiles.sh` for host-side runtime setup.

## Phase 3 — Chat, Skill, Playbook & Traffic (2–3 weeks) — planned

- Agent chat: threads, messages, tool calls, approvals, and objective intake.
- Skill loader + versioning with stage and ATT&CK metadata.
- YAML playbook engine with approval gates and kill-chain transitions.
- Finding CRUD + S3-compatible object-store evidence artifacts.
- mitmproxy 11 and tcpdump 4.99 for traffic records, viewer, and live SSE.

## Phase 4 — Graph, Kill Chain & ATT&CK (2 weeks) — planned

- Node/edge graph with stage and technique.
- Recursive CTE attack paths, snapshots, and diffs.
- React Flow + dagre viewer with filters and path highlighting.
- Adaptive kill-chain board and ATT&CK coverage matrix.
- Objective-driven backward planning and forward execution.

## Phase 5 — Report & Hardening (2 weeks) — planned

- Markdown, WeasyPrint PDF, and JSON reports with redaction.
- gVisor isolation tests, escape tests, scope guard tests, and prompt-injection
  evaluation.
- Budget guard, rate limit, OpenTelemetry, Prometheus, Grafana, and Loki.
- Backup and restore for PostgreSQL, the object store, and OpenBao.
- Security checklist in [security.md](security.md) is satisfied.

## Post-v1

- Worker capacity and table partition improvements.
- Detection engineering: export ATT&CK coverage to SIEM formats.
- Operator collaboration on the graph and kill-chain board.
- Stack re-evaluation through an ADR. Component changes are not made without a
  new ADR.