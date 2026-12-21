# Architecture Overview

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

SEKIRA is an agentic adversary-simulation framework for authorized red-team and
lab engagements. The operator sets an **objective** as the final step of the
kill chain; the agent performs backward planning to determine prerequisites,
then executes steps forward within the engagement scope. Every action is mapped
to a kill-chain stage and a MITRE ATT&CK tactic/technique.

Phase 0 through Phase 5 are implemented; see [`roadmap.md`](roadmap.md) and the
[documentation index](../../README.md).

## Current architecture (Phase 0–5)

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
   ├── S3-compatible object store (SeaweedFS mini in compose; artifacts/reports)
   ├── OpenBao (LLM API key references, KV v2)
   └── Observability: OTel Collector → Prometheus/Grafana/Loki (control network)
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
- Phase 3 chat threads/messages with redaction, fingerprinted single-use
  approvals, immutable skills, validated YAML playbooks with approval gates,
  findings with evidence validation, S3-compatible artifact storage, and
  append-only partitioned traffic records with redaction and live SSE.
- Phase 4 attack graph with idempotent node/edge upserts, bounded attack-path
  traversal, snapshots/diffs, persisted kill-chain events, critical-stage
  approval gates, an adaptive kill-chain board, and a catalog-wide ATT&CK
  coverage matrix.
- Phase 5 reports (Markdown/PDF/JSON) with shared redaction, SHA-256 artifact
  storage, audited downloads, and `report.ready` SSE; hash-verified audit
  archive exports; OpenTelemetry tracing plus authenticated Prometheus metrics,
  Grafana dashboards, and Loki log aggregation; backup/restore scripts for
  PostgreSQL, the object store, and OpenBao.
- Statistics/coverage endpoints, append-only partitioned logs, hash-chained
  audit records, and SSE replay/resync with ACLs.
- SPA pages for login, dashboard, engagements/scope/objectives/stats/logs,
  LLM settings, MCP registry, sessions/C2, the sandbox terminal, skills,
  playbooks, chat/findings, runs, traffic/evidence, attack graph, and
  kill-chain/ATT&CK board.
- Hardened single-node Podman/podman-compose stack with Caddy TLS and
  least-privilege database roles.

## Post-v1 architecture

The fixed v1 target is implemented through Phase 5. Remaining work is post-v1
and requires new design/ADR approval: worker capacity and partition
improvements, detection export to SIEM formats, and collaborative graph/Kill
Chain editing.

Execution-plane boundary (Phase 2–3 current; traffic capture adapters are
deployment-side per [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md)):

```text
   Worker / Agent Runtime (Python 3.12)
          ├── Kill-chain planner + ATT&CK mapper
          ├── Playbook & Skill engine                           [Phase 3]
          └── Sandbox Orchestrator (Podman 5 rootless)
                 ├── Shell/PTY sandbox (gVisor runsc)          [Phase 2]
                 ├── MCP server sandbox                         [Phase 2]
                 ├── C2/backdoor simulator (session + implant)  [Phase 2]
                 └── Traffic ingestion API/tool (redacted)      [Phase 3]
                     (mitmproxy/tcpdump adapters deployment-side)
```

The execution plane has no direct access to the database or control-plane
secrets. Phase 2 integration notes are recorded in
[ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md) and Phase 3
notes in [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md);
Phase 4 notes are in
[ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md); Phase 5 notes are
in [ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md).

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
