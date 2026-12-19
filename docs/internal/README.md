# SEKIRA — Synthetic Entity for Kill-chain Reasoning & Attack

> Status: Phase 0 foundations and Phase 1 engagement/objective/LLM implemented;
> phases 2–5 planned. See
> [../implementation/phase-0-foundations.md](../implementation/phase-0-foundations.md)
> and
> [../implementation/phase-1-engagement-objective-llm.md](../implementation/phase-1-engagement-objective-llm.md).
> Scope: **authorized adversary simulation / red team**  
> Principles: model-agnostic, self-hosted, SPA, real-time SSE, adaptive kill
> chain, MITRE ATT&CK Matrix reference.

SEKIRA is an agentic offensive framework for adversary simulation. The operator
sets an **objective** as the final step of the kill chain; the agent performs
backward planning to determine prerequisites, then executes steps forward
adaptively. Every action is mapped to a kill-chain stage and a MITRE ATT&CK
tactic/technique.

Objectives can be scoped to an engagement, a finding, or an access session.
Objective commands can be issued via **agent chat**, **terminal**, or a **shell
spawned from a simulated C2/backdoor session**. All execution runs in a sandbox
and is subject to the engagement scope.

## Document Map

| File | Contents |
| --- | --- |
| [tech-stack.md](tech-stack.md) | Fixed final tech stack, no alternatives |
| [kill-chain.md](kill-chain.md) | Adaptive kill chain, ATT&CK mapping, objective-driven execution, simulated C2/backdoor |
| [features-and-modules.md](features-and-modules.md) | Feature details: statistics, shell/MCP, skills, playbook, LLM profile, objective, finding, logs/traffic/terminal |
| [postgresql-data-model.md](postgresql-data-model.md) | PostgreSQL schema, relations, indexes, retention |
| [attack-graph.md](attack-graph.md) | Attack Graph & Attack Path model, queries, scoring, visualization |
| [sse-spa-and-api.md](sse-spa-and-api.md) | SPA architecture, SSE contract, events, reconnect, API endpoints |
| [sandbox-and-security.md](sandbox-and-security.md) | Execution isolation, scope guard, HITL, audit, kill switch |
| [roadmap.md](roadmap.md) | Implementation stages from MVP to v1 |
| [../adr/0001-phase0-stack-deviations.md](../adr/0001-phase0-stack-deviations.md) | ADR for Phase 0 object-store and backend dependency stack deviations |

## Architecture

Two separate planes:

1. **Control Plane** — API, auth, agent orchestration, SSE, UI, database.
2. **Execution Plane** — shell sandbox, MCP server, traffic capture, and
   C2/backdoor simulator. The execution plane has no direct access to the
   database or control-plane secrets.

```text
Browser (React SPA)
   │  HTTPS REST + SSE (PTY terminal: WebSocket)
   ▼
Caddy 2 (TLS, reverse proxy, SSE without buffering)
   ├── Static web app (Vite build)
   ├── FastAPI (control plane, SSE, auth)
   ├── PostgreSQL 16 (source of truth, event replay, graph)
   ├── Redis 7 + ARQ (job queue)
   ├── S3-compatible object store (SeaweedFS mini in compose; artifacts/evidence/PCAP)
   └── OpenBao (LLM/MCP secrets)
          │
          ▼
   Worker / Agent Runtime (Python 3.12)
          ├── LiteLLM → <provider>/<model> cloud and local
          ├── Kill-chain planner + ATT&CK mapper
          ├── Playbook & Skill engine
          └── Sandbox Orchestrator (Podman 5 rootless)
                 ├── Shell/PTY sandbox (gVisor runsc)
                 ├── MCP server sandbox
                 ├── mitmproxy 11 + tcpdump 4.99 (traffic)
                 └── C2/backdoor simulator (session + simulated implant)
```

## Final Tech Stack

This table is a fixed decision. There are no alternative components in the v1
implementation. Details and usage purposes are in
[tech-stack.md](tech-stack.md).

| Layer | Fixed component | Purpose |
| --- | --- | --- |
| UI language | TypeScript 5 | Type safety for API/SSE contracts |
| UI | React 19 + Vite 7 | Fast SPA with static build |
| Routing | TanStack Router 1 | Type-safe routing |
| Client data | TanStack Query 5 | REST cache, SSE event synchronization |
| Styling | Tailwind CSS 4 + shadcn/ui | Dashboard design system |
| Graph UI | @xyflow/react 12 + dagre 1 | Attack Graph & Attack Path |
| Terminal UI | xterm.js 5 | PTY terminal |
| Charts | Recharts 3 | LLM, coverage, and finding statistics |
| UI state | Zustand 5 | Ephemeral panel/filter state |
| Editor | Monaco Editor 4 | Edit skill/playbook YAML |
| API | Python 3.12 + FastAPI 0.168 | Async REST, SSE, WebSocket PTY |
| Validation | Pydantic 2 | Request/event/playbook schemas |
| ORM | SQLAlchemy 2 async + asyncpg + Alembic 1 | PostgreSQL queries and migrations |
| SSE | sse-starlette 2 + Uvicorn 0.34 | Event stream, heartbeat, replay |
| LLM | LiteLLM 1 | Provider-agnostic `<provider>/<model>` |
| MCP | MCP Python SDK 1 | MCP server client and registry |
| Queue | Redis 7 + ARQ 0.26 | Agent/playbook/traffic jobs |
| Database | PostgreSQL 16 | Source of truth, graph, event replay, FTS |
| Object storage | S3-compatible object store (SeaweedFS mini pinned in compose) | Artifact, evidence, report, PCAP |
| Secret | OpenBao KV v2 | LLM/MCP API keys |
| Sandbox | Podman 5 rootless + gVisor runsc | Execution isolation |
| Traffic | mitmproxy 11 + tcpdump 4.99 | HTTP(S) records and PCAP |
| Auth | Argon2id + TOTP + session cookie | Local login and RBAC |
| Proxy/TLS | Caddy 2 | TLS, routing, SSE |
| Observability | OpenTelemetry Collector + Prometheus 3 + Grafana 12 + Loki 3 | Traces, metrics, logs |
| Deploy | Podman 5 + podman-compose + Buildah | Self-hosted single-node |
| Test | Vitest 3 + Playwright 1; pytest 9 + Ruff + mypy | Unit, E2E, lint, type-check |

## Core Security Boundaries

- Targets must be covered by the engagement `scope_rules`; default deny. Scope
  guards are layered in tool middleware and network egress.
- Shell, MCP, traffic capture, and the C2 simulator run in ephemeral sandboxes
  with resource limits.
- High-impact actions require operator approval. Persistence, real data
  exfiltration, and real impact are prohibited; simulations use dummy data.
- Every command, tool call, kill-chain transition, graph change, and data access
  is written to an append-only audit log with a hash chain.
- SEKIRA does not provide cyber weapons for targets outside the engagement.