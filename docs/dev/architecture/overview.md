# Architecture Overview

> **Status:** Current · **Audience:** Developer · **Phase:** 0–2 · **Last verified:** 2026-12-21

SEKIRA is an agentic adversary-simulation framework for authorized red-team and
lab engagements. The operator sets an **objective** as the final step of the
kill chain; the agent performs backward planning to determine prerequisites,
then executes steps forward within the engagement scope. Every action is mapped
to a kill-chain stage and a MITRE ATT&CK tactic/technique.

Phase 0, Phase 1, and Phase 2 are implemented. Phases 3–5 are planned; see
[`roadmap.md`](roadmap.md) and the [documentation index](../../README.md).

## Current architecture (Phase 0–2)

Two separate planes are used:

1. **Control Plane** — Caddy, React SPA, FastAPI API, ARQ worker, PostgreSQL,
   Redis, OpenBao, and the S3-compatible object store.
2. **Execution Plane** — rootless Podman + gVisor `runsc` sandbox runtime
   (`sekira.sandbox`) creating ephemeral shell and MCP containers on the
   internal-only sandbox network, with seccomp/AppArmor profiles, WireGuard
   egress policy rendering, a lab-only C2 simulator, and a kill-switch latch.
   The hardened `sandbox-runner` placeholder remains on the sandbox network
   with execution disabled by default.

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

   sandbox-image (one-shot build helper → sekira-sandbox:local)
   sandbox-runner (internal sandbox network, execution disabled by default)
   install-host-profiles.sh (host seccomp/AppArmor/runsc/containers.conf)
```

Implemented capabilities:

- Local auth (Argon2id + TOTP + HttpOnly session cookie + RBAC), user
  management, login throttling, and audit logging.
- Engagement, company, target-asset, scope-rule, membership, and objective CRUD
  with per-engagement authorization and lifecycle gates.
- LLM profiles with ordered fallbacks, write-only OpenBao keys, connection
  tests, and per-attempt `llm_calls` recording.
- Minimal planner–executor loop with four read-only tools plus Phase 2
  policy-guarded shell/MCP/C2 tools, budget guardrails, cancellation,
  stale-run recovery, and persisted run transcripts.
- Phase 2 sandbox shell sessions, per-line policy-guarded PTY WebSocket +
  xterm.js terminal, MCP registry/permissions/health/tool calls, lab-only C2
  listener/implant simulator, kill switch, runtime scope guard, WireGuard
  egress policy renderer, secret redaction, and audit chain verification.
- Statistics/coverage endpoints, append-only partitioned logs, hash-chained
  audit records, and SSE replay/resync with ACLs.
- SPA pages for login, dashboard, engagements/scope/objectives/stats/logs,
  LLM settings, MCP registry, sessions/C2, and the sandbox terminal.
- Hardened single-node Podman/podman-compose stack with Caddy TLS and
  least-privilege database roles.

## Target v1 architecture (remaining planned)

The following components are part of the fixed v1 target but are **not
implemented yet**:

- Phase 3: agent chat, skills, YAML playbooks, findings/evidence artifacts,
  mitmproxy/tcpdump traffic capture, Monaco editor, approval workflow.
- Phase 4: attack graph/attack path queries, React Flow + dagre viewer,
  adaptive kill-chain board, ATT&CK coverage matrix, Recharts.
- Phase 5: reports (Markdown/PDF/JSON), observability exporters/dashboards
  (Prometheus/Grafana/Loki), backup/restore hardening, audit archive export.

Execution-plane boundary (Phase 2 current; Phase 3 traffic adds mitmproxy and
tcpdump):

```text
   Worker / Agent Runtime (Python 3.12)
          ├── Kill-chain planner + ATT&CK mapper
          ├── Phase 3: Playbook & Skill engine
          └── Sandbox Orchestrator (Podman 5 rootless)
                 ├── Shell/PTY sandbox (gVisor runsc)          [Phase 2]
                 ├── MCP server sandbox                         [Phase 2]
                 ├── C2/backdoor simulator (session + implant)  [Phase 2]
                 └── mitmproxy 11 + tcpdump 4.99 (traffic)      [Phase 3]
```

The execution plane has no direct access to the database or control-plane
secrets. Phase 2 integration notes are recorded in
[ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md).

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
