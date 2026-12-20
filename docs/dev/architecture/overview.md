# Architecture Overview

> **Status:** Current · **Audience:** Developer · **Phase:** 0–1 · **Last verified:** 2026-12-20

SEKIRA is an agentic adversary-simulation framework for authorized red-team and
lab engagements. The operator sets an **objective** as the final step of the
kill chain; the agent performs backward planning to determine prerequisites,
then executes steps forward within the engagement scope. Every action is mapped
to a kill-chain stage and a MITRE ATT&CK tactic/technique.

Phase 0 and Phase 1 are implemented. Phases 2–5 are planned; see
[`roadmap.md`](roadmap.md) and the [documentation index](../../README.md).

## Current architecture (Phase 0–1)

Two separate planes are used, with the execution plane still limited in
Phase 1:

1. **Control Plane** — Caddy, React SPA, FastAPI API, ARQ worker, PostgreSQL,
   Redis, OpenBao, and the S3-compatible object store.
2. **Execution Plane** — a hardened `sandbox-runner` placeholder on an
   internal-only network with execution disabled by default. The full
   gVisor/Podman/WireGuard plane is planned for Phase 2.

```text
Browser (React SPA)
   │  HTTPS REST + SSE
   ▼
Caddy 2 (TLS, reverse proxy, SSE without buffering, SPA route auth gate)
   ├── Static web app (Vite build, served by Node static server)
   ├── FastAPI (control plane, auth, REST, SSE)
   ├── PostgreSQL 16 (source of truth, event log, audit, partitions)
   ├── Redis 7 + ARQ (worker queue and heartbeat)
   ├── S3-compatible object store (SeaweedFS mini in compose; artifacts)
   └── OpenBao (LLM API key references, KV v2)
          │
          ▼
   Worker / Agent Runtime (Python 3.12)
          ├── LiteLLM → <provider>/<model> cloud and local
          ├── Planner–executor loop with read-only Phase 1 tools
          └── ARQ job `run_agent_run`

   sandbox-runner (internal sandbox network, execution disabled by default)
```

Implemented capabilities:

- Local auth (Argon2id + TOTP + HttpOnly session cookie + RBAC), user
  management, login throttling, and audit logging.
- Engagement, company, target-asset, scope-rule, membership, and objective CRUD
  with per-engagement authorization and lifecycle gates.
- LLM profiles with ordered fallbacks, write-only OpenBao keys, connection
  tests, and per-attempt `llm_calls` recording.
- Minimal planner–executor loop with four read-only tools, budget guardrails,
  cancellation, stale-run recovery, and persisted run transcripts.
- Statistics/coverage endpoints, append-only partitioned logs, hash-chained
  audit records, and SSE replay/resync with ACLs.
- SPA pages for login, dashboard, engagements/scope/objectives/stats/logs, and
  LLM settings.
- Hardened single-node Podman/podman-compose stack with Caddy TLS and
  least-privilege database roles.

## Target v1 architecture (planned)

The following components are part of the fixed v1 target but are **not
implemented yet**:

- Phase 2: gVisor/Podman/WireGuard execution plane, PTY WebSocket + xterm.js,
  MCP servers, C2/backdoor simulator, full kill switch.
- Phase 3: agent chat, skills, YAML playbooks, findings/evidence artifacts,
  mitmproxy/tcpdump traffic capture, Monaco editor.
- Phase 4: attack graph/attack path queries, React Flow + dagre viewer,
  adaptive kill-chain board, ATT&CK coverage matrix, Recharts.
- Phase 5: reports (Markdown/PDF/JSON), observability exporters/dashboards
  (Prometheus/Grafana/Loki), backup/restore hardening.

Planned execution-plane boundary:

```text
   Worker / Agent Runtime (Python 3.12)
          ├── Kill-chain planner + ATT&CK mapper
          ├── Playbook & Skill engine
          └── Sandbox Orchestrator (Podman 5 rootless)
                 ├── Shell/PTY sandbox (gVisor runsc)
                 ├── MCP server sandbox
                 ├── mitmproxy 11 + tcpdump 4.99 (traffic)
                 └── C2/backdoor simulator (session + simulated implant)
```

The execution plane has no direct access to the database or control-plane
secrets.

## Fixed technology stack

The binding stack decision lives in [`tech-stack.md`](tech-stack.md). It lists
all fixed v1 components and their current implementation status.

## Security boundaries

Current and target security boundaries are documented in
[`security.md`](security.md). The policy-level summary is in
[`../../../SECURITY.md`](../../../SECURITY.md).

## Documentation map

See [`../../README.md`](../../README.md) for the full index, status legend,
canonical sources, and naming conventions.
