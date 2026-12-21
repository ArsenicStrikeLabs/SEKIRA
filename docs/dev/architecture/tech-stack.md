# Final Tech Stack (Fixed)

> **Status:** Fixed decision · **Audience:** Developer · **Phase:** v1 (0–5 implemented) · **Last verified:** 2026-12-21

This document is the **fixed decision** for the SEKIRA v1 implementation. Each
layer has exactly one technology choice. There are no alternative components, no
implementation fallbacks, and no multiple options at the stack level.

Stack changes may only happen through a new ADR (Architecture Decision Record)
approved by the maintainers. Until that ADR exists, this document is binding.
See [ADR 0001](../adr/0001-phase-0-stack-deviations.md) for the approved Phase 0
object-store and backend dependency updates.

## Current implementation status

The table below is a status snapshot; the sections that follow remain the
binding target for v1. Components listed under **Phase 0–2 (available)** and
the Phase 2 integration notes are installed and active in the current
repository.

| Status | Components |
| --- | --- |
| Phase 0–2 (available) | Python 3.12, FastAPI 0.168.x, Uvicorn, Pydantic 2, SQLAlchemy 2 async, asyncpg, Alembic, sse-starlette, PyJWT, argon2-cffi, pyotp, httpx, pytest 9, Ruff, mypy; React 19, Vite 7, TypeScript 5, TanStack Router 1, TanStack Query 5, Tailwind 4, shadcn/ui, Zustand 5, xterm.js 5, Vitest 3, Playwright 1; PostgreSQL 16, Redis 7, ARQ 0.26, LiteLLM 1.x, OpenBao KV v2, SeaweedFS mini (S3-compatible), Caddy 2, Podman 5 + podman-compose, OpenTelemetry Collector; gVisor `runsc` runtime adapter, seccomp/AppArmor profiles, WireGuard egress policy renderer, PTY WebSocket |
| Phase 2 integration notes | Internal MCP JSON-RPC client instead of SDK host transports, test-only simulated sandbox backend, line-oriented policy-guarded PTY bridge, and operator-provisioned WireGuard gateway; see [ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md) |
| Phase 3 (available) | Skills/playbook engines, findings/evidence artifacts via S3-compatible boto3 object store, append-only partitioned traffic metadata API/tool/SSE, approvals workflow, boto3 + PyYAML direct API dependencies |
| Phase 3 integration notes | Traffic capture adapters (mitmproxy 11/tcpdump 4.99) are deployment-side and native textareas replace Monaco Editor in Phase 3; see [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md) |
| Phase 4 (available) | Graph/kill-chain tables and APIs, @xyflow/react 12, dagre 1, ATT&CK coverage matrix |
| Phase 4 integration notes | Graph snapshots store serialized payloads, objectives/findings/C2/shells auto-sync into the graph, and critical kill-chain transitions require single-use approvals; see [ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md) |
| Phase 5 (available) | WeasyPrint 70.0, Jinja2 3 sandbox templates, Recharts 3 report summary, Prometheus 3.1, Grafana 12, Loki 3.4, OpenTelemetry SDK/OTLP instrumentation, authenticated `/metrics` |
| Phase 5 integration notes | Report generation is synchronous and uses one redacted context for Markdown/PDF/JSON; Grafana/Prometheus/Loki are internal-only on the `control` network; audit archives are hash-verified JSONL artifacts; see [ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md) |

Some tables list components introduced later in the same line; treat the phase
table above, [`roadmap.md`](roadmap.md),
[ADR 0002](../adr/0002-phase-2-execution-plane-deviations.md),
[ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md),
[ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md), and
[ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md) as the
implementation status reference.

## Fixed Principles

- **Model-agnostic**: all LLM providers are accessed through LiteLLM using the
  `<provider>/<model>` profile format.
- **Self-hosted**: all core components run on own infrastructure.
- **SPA + SSE**: the UI is a React SPA; server-to-client updates use SSE.
- **WebSocket only for PTY**: the bidirectional terminal uses WebSocket.
- **Separate control plane and execution plane**: the sandbox does not touch
  the database, Redis, OpenBao, or host filesystem.
- **PostgreSQL is the only source of truth**: Redis is only a queue; the
  S3-compatible object store is only for artifacts.
- **One sandbox runtime**: rootless Podman with the gVisor OCI runtime.

## 1. Frontend

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| TypeScript | 5.x | Type safety for API, SSE events, and graph models |
| React | 19.x | SPA UI library |
| Vite | 7.x | Build and dev server; static output |
| TanStack Router | 1.x | Type-safe SPA routing and nested layouts |
| TanStack Query | 5.x | REST cache, invalidation from SSE events, retry |
| Tailwind CSS | 4.x | Dashboard utility styling |
| shadcn/ui | version pinned in `package.json` | Accessible Radix-based UI components |
| @xyflow/react | 12.x | Render Attack Graph and highlight Attack Path |
| dagre | 1.x | Left-to-right graph layout |
| xterm.js | 5.x | Interactive PTY terminal |
| Recharts | 3.x | LLM, coverage, and finding statistics charts |
| Zustand | 5.x | Ephemeral UI state (terminal panels, graph filters) |
| Monaco Editor | 4.x (`@monaco-editor/react`) | YAML editor for skills, playbooks, and LLM profiles |
| Vitest | 3.x | Frontend unit tests |
| Playwright | 1.x | Operator-flow E2E tests |

**Not used:** Next.js, Remix, Redux, Apollo Client, GraphQL client, MUI, Ant
Design, and ELK layout.

## 2. Backend Control Plane

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| Python | 3.12 | Backend, agent, and worker runtime |
| FastAPI | 0.168.x | Async REST API, dependency injection, WebSocket PTY |
| Uvicorn | 0.34.x | ASGI server |
| Pydantic | 2.x | Request, event, playbook, and LLM profile validation |
| SQLAlchemy | 2.0.x (async) | ORM and PostgreSQL queries |
| asyncpg | 0.30.x | Async PostgreSQL driver |
| Alembic | 1.x | Schema migrations |
| sse-starlette | 2.x | SSE endpoints, heartbeat, event ID |
| httpx | 0.28.x | Async HTTP client |
| PyJWT | 2.x | Session tokens |
| argon2-cffi | 23.x | Argon2id password hashing |
| pyotp | 2.x | TOTP two-factor authentication |
| WeasyPrint | 70.x | Render PDF reports from HTML |
| Jinja2 | 3.x | Sandboxed report and prompt templates |
| prometheus-client | 0.27.x | Authenticated Prometheus metrics exposition |
| pytest | 9.x | Unit and integration tests |
| Ruff | 0.9.x | Python linting and formatting |
| mypy | 1.x | Python type checking |

**Not used:** Django, Flask, Node.js backend, Go backend, gRPC server, and
GraphQL server.

## 3. Agent Runtime, LLM, and MCP

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| LiteLLM | 1.x | Model-agnostic gateway for `<provider>/<model>` |
| Agent loop | internal `sekira.agent` module | Planner–executor–observer with policy, budget, and audit |
| MCP Python SDK | 1.x | MCP stdio and streamable HTTP client |
| Playbook engine | internal `sekira.playbook` module | YAML execution with approval gates |
| Skill loader | internal `sekira.skill` module | Load `SKILL.md` and `skill.yaml` |
| Jinja2 SandboxedEnvironment | 3.x | Render prompts and reports without arbitrary execution |

**Not used:** LangChain, LangGraph, AutoGen, CrewAI, semantic-kernel, and other
agent frameworks. The agent loop is written internally so policy, scope guard,
budget, and audit can be fully controlled.

LLM profile format:

```yaml
name: default-reasoner
model: anthropic/claude-sonnet-4-5        # <provider>/<model>
fallback:
  - openrouter/openai/gpt-4.1
  - ollama/qwen3:14b
base_url: null
api_key_ref: openbao://kv/sekira/llm/anthropic
temperature: 0.2
max_tokens: 4096
timeout_s: 90
roles:
  planner: default-reasoner
  executor: fast-cheap
  reporter: default-reasoner
```

Providers supported by LiteLLM: `openai/`, `anthropic/`, `gemini/`,
`openrouter/`, `ollama/`, `vllm/`, `azure/`, `bedrock/`, `deepseek/`, and
OpenAI-compatible endpoints.

## 4. Queue, Events, and Realtime

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| Redis | 7.x | ARQ job broker and cache |
| ARQ | 0.26.x | Async worker for agent runs, playbooks, and traffic |
| PostgreSQL `LISTEN/NOTIFY` | PostgreSQL 16 | Event fan-out to API processes |
| `events` table | PostgreSQL 16 | SSE replay using `Last-Event-ID` |
| sse-starlette | 2.x | One-way SSE stream |
| FastAPI WebSocket | 0.168.x | Bidirectional PTY terminal |

**Not used:** Kafka, RabbitMQ, NATS, Redis Streams, Socket.IO, and WebSocket
for dashboards.

Realtime rules:

- Dashboards, logs, statistics, graphs, traffic, and run status use SSE.
- The terminal uses WebSocket at `/api/v1/sessions/{id}/pty`.
- Persistent events are written to `events` before publication.
- Reconnect uses `Last-Event-ID`; replay is limited to the last 500 events.
- SSE heartbeat every 15 seconds.

## 5. Database, Search, and Storage

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| PostgreSQL | 16.x | Source of truth for all state |
| JSONB | PostgreSQL 16 | Tool payloads, event metadata, graph properties |
| Bounded graph traversal | PostgreSQL 16 + `sekira.graph` | Attack Path and reachability queries |
| Full-text search (`tsvector`) | PostgreSQL 16 | Log and finding search |
| `pg_trgm` | PostgreSQL 16 | Substring and fuzzy search |
| S3-compatible object store | pinned in compose (SeaweedFS mini) | Artifacts, evidence, reports, PCAP |
| `pg_dump` + WAL archiving | PostgreSQL 16 | Backup and point-in-time recovery |

The graph schema uses relational tables `graph_nodes` and `graph_edges` in
PostgreSQL. PostgreSQL simultaneously acts as graph store, search store, and
event store.

**Not used:** Neo4j, Apache AGE, ArangoDB, MongoDB, Elasticsearch, OpenSearch,
ClickHouse, pgvector, Qdrant, and Chroma.

## 6. Execution Plane and Sandbox

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| Podman | 5.x (rootless) | Sandbox container runtime |
| gVisor `runsc` | release pinned in sandbox image | Kernel isolation for untrusted execution |
| crun | 1.x | Podman default OCI runtime for non-gVisor containers |
| seccomp | JSON profile in repo | Restrict syscalls |
| AppArmor | host profile | Mandatory access control |
| WireGuard | 1.x (`wg`) | Per-engagement egress gateway |
| mitmproxy | 11.x | Record HTTP(S) requests/responses |
| tcpdump | 4.99.x | Record PCAP |
| Buildah | 1.x | Build sandbox and application images |

Sandbox rules:

- Every shell session and agent run gets an ephemeral container.
- Containers run as a non-root user, with `--cap-drop=ALL`,
  `no-new-privileges`, and a read-only root filesystem.
- The writable workspace is on a fixed-size ephemeral volume.
- Egress only goes through the WireGuard gateway that enforces the scope
  allowlist.
- C2 simulator containers run on the same sandbox network as the target shell
  session.
- MCP servers run in separate containers with explicit tool permissions.

**Not used:** Docker, direct containerd, Firecracker, QEMU, and host-process
sandboxes.

## 7. Auth, Secrets, and Proxy

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| Argon2id (`argon2-cffi`) | 23.x | Password hashing |
| TOTP (`pyotp`) | 2.x | Second factor |
| HttpOnly session cookie | FastAPI + PyJWT | SPA and SSE session |
| RBAC | internal `sekira.auth` module | Roles `admin`, `operator`, `viewer`, `auditor` |
| OpenBao | 2.x, KV v2 | Store LLM API keys and MCP credentials |
| Caddy | 2.x | TLS, reverse proxy, SPA fallback, SSE flush |

Auth uses local accounts and TOTP. OIDC, SAML, LDAP, and SCIM are not used in
v1.

SSE configuration in Caddy:

```caddy
reverse_proxy api:8000 {
  flush_interval -1
}
```

**Not used:** Keycloak, Authentik, Auth0, Clerk, NextAuth, and HashiCorp
Vault. OpenBao is the only secret manager.

## 8. Observability and Deployment

| Component | Fixed Version | Purpose |
| --- | --- | --- |
| OpenTelemetry SDK | 1.x | Trace agent runs, tool calls, API requests |
| OpenTelemetry Collector | 0.11x | Trace, metric, and log pipeline |
| Prometheus | 3.x | Operational metrics |
| Grafana | 12.x | Observability dashboards |
| Loki | 3.x | Operational log aggregation |
| Podman | 5.x | Runtime for all self-hosted services |
| podman-compose | 1.3.x | Single-node orchestration |
| Caddy | 2.x | TLS entry point |

The v1 deployment is **single-node self-hosted** with podman-compose.
Kubernetes, Helm, Docker Swarm, and Nomad are not used.

Required services in the implemented v1 compose stack:

```text
caddy, web, api, worker, postgres, redis, objectstore, openbao,
otel-collector, prometheus, grafana, loki, sandbox-image, sandbox-runner
```

## 9. Version Pinning and Upgrades

- Frontend dependency versions are locked in `package-lock.json`.
- Python dependency versions are locked in `uv.lock`.
- Container images are pinned by digest, not the `latest` tag.
- Minor upgrades happen per sprint with regression tests.
- Major upgrades require an ADR and migration notes.
- PostgreSQL, Redis, and the object store are not upgraded in-place without a tested
  backup.