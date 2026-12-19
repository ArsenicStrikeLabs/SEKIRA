# SEKIRA

**Synthetic Entity for Kill-chain Reasoning & Attack** — a self-hosted,
model-agnostic agentic framework for **authorized** adversary simulation.

SEKIRA takes an objective as the final kill-chain step, plans backward to
determine prerequisites, then executes forward adaptively against an engagement
scope. Every action maps to a kill-chain stage and MITRE ATT&CK tactic/technique.

> SEKIRA is for authorized adversary simulation only. Default policy is deny
> outside an engagement scope. Real persistence, real data exfiltration, and
> real impact are prohibited by design.

## Status

**Phase 0 — Foundations and Phase 1 — Engagement, Objective & LLM are
implemented.** Phases 2–5 are planned in
[`docs/internal/roadmap.md`](docs/internal/roadmap.md). Implementation and audit
notes are in
[`docs/implementation/phase-0-foundations.md`](docs/implementation/phase-0-foundations.md)
and
[`docs/implementation/phase-1-engagement-objective-llm.md`](docs/implementation/phase-1-engagement-objective-llm.md).

Phase 0 delivers:

- Monorepo: `apps/web` (React 19 + Vite 7), `apps/api` (FastAPI 0.168),
  `apps/worker` (ARQ 0.26), `packages/sekira-core`, `deploy/compose`.
- PostgreSQL 16 + Alembic with identity/access tables, `attack_techniques`
  catalog (14 canonical tactics, 852 technique rows from ATT&CK 16.1), the
  `killchain_stage` PostgreSQL enum, monthly partitioned `events` with partition
  maintenance/retention, append-only triggers, least-privilege runtime role, and
  hash-chained audit logging.
- Local auth: Argon2id, TOTP provisioning with replay protection, separate
  TOTP encryption keyring with rotation, DB-backed HttpOnly session cookies
  (JWT) with absolute lifetime, login throttling, atomic refresh/logout, and
  RBAC (`admin`, `operator`, `viewer`, `auditor`).
- API v1 with consistent error envelopes, allowlisted-Origin CSRF protection,
  body/rate limits, cached authenticated readiness probes, admin user
  management, and SSE endpoints.
- SSE hub: PostgreSQL `LISTEN/NOTIFY`, `Last-Event-ID` replay (500 events / 5
  minutes), `resync` on replay gaps or slow clients, heartbeat, event type
  filters, engagement/notification ACLs, connection limits, session/role
  revalidation, and a one-hour stream ceiling.
- SPA shell with login, TOTP form, empty dashboard, authenticated routing, SSE
  connection indicator, and logout.
- Podman 5 / podman-compose deployment with Caddy 2, PostgreSQL, Redis,
  S3-compatible object store (SeaweedFS mini), raft-backed OpenBao with
  generated unseal material, hardened sandbox-runner, and OTel collector.
- Python + TypeScript tests, Ruff, mypy, Vitest, Playwright configuration, plus
  pip-audit, SBOM, and Trivy CVE scan gates.

Phase 1 adds:

- Engagement/company/target-asset/allow-deny-scope CRUD with membership RBAC,
  period validation, audit rows, and per-engagement access checks.
- Objective CRUD validated against the kill-chain stage→tactic mapping and the
  bundled ATT&CK catalog, with success criteria, constraints, risk levels,
  execution, cancellation, and `objective.updated` events.
- LiteLLM `<provider>/<model>` profiles with ordered fallbacks, OpenBao-backed
  write-only API keys, role bindings (`planner`, `executor`, `reporter`,
  `judge`), connection tests, and per-attempt `llm_calls` recording
  (tokens, cache tokens, cost, latency, TTFT, fallback/retry status).
- A minimal planner–executor loop with validated plans and four read-only
  tools, persisted `agent_runs`/`agent_messages`/`tool_calls`, budget guard
  (`iterations`, tokens, cost, tool calls, duration), and ARQ worker execution.
- LLM statistics (totals, per model, per role, p50/p95 latency and TTFT,
  error/retry rates, run stop reasons, daily `metrics_daily` rollup), company
  coverage, and append-only monthly partitioned logs delivered live over SSE.
- SPA pages for engagements, engagement detail (scope, objectives, stats, live
  logs), and LLM settings.

## Repository layout

```text
apps/
  api/            FastAPI control plane, Alembic migrations, pytest suite
  worker/         ARQ worker, heartbeat, healthcheck
  web/            React 19 SPA (TanStack Router/Query, Tailwind 4, shadcn/ui)
  sandbox-runner/ Phase 0 execution boundary (internal network; exec disabled by default)
packages/
  sekira-core/    Shared kill-chain, roles, event envelope, ATT&CK catalog loader
deploy/
  compose/        podman-compose stack
  containers/     Caddy, API, worker, web, and sandbox-runner Containerfiles
  caddy/          Caddyfile (TLS, SSE proxy, server-side SPA auth gate)
  otel/           OpenTelemetry Collector config
  openbao/        Raft config + init/unseal bootstrap
  objectstore/    SeaweedFS mini S3 identity/bucket bootstrap
  postgres/       Runtime role bootstrap init script
docs/
  adr/            Architecture Decision Records
  internal/       Architecture, security, data model, roadmap
  implementation/ Phase 0 and Phase 1 implementation and audit records
```

## Prerequisites

- Python 3.12 (managed through `uv`)
- Node.js 22+ and npm
- PostgreSQL 16 for backend tests (Docker/Podman or local)
- Podman 5 + `podman-compose` for deployment
- Caddy 2 is provided by the compose stack

## Local development

### 1. Python workspace and web dependencies

```bash
uv sync --all-packages
npm --prefix apps/web ci
```

### 2. Database

Create a local PostgreSQL 16 database and set the environment:

```bash
docker run -d --name sekira-dev-pg \
  -e POSTGRES_USER=sekira -e POSTGRES_PASSWORD=sekira -e POSTGRES_DB=sekira \
  -p 55432:5432 postgres:16-alpine

export SEKIRA_DATABASE_URL=postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira
export SEKIRA_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SEKIRA_TOTP_ENCRYPTION_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SEKIRA_TRUSTED_ORIGINS="http://localhost:5173"
export SEKIRA_SESSION_COOKIE_SECURE=false   # local http://localhost
```

Run migrations and create the first admin:

```bash
make migrate
.venv/bin/sekira create-user --email admin@example.com --role admin
```

The command prints the TOTP secret and `otpauth://` provisioning URI once. Add it
to an authenticator app.

### 3. Run services

In separate terminals:

```bash
make dev-api       # http://127.0.0.1:8000, OpenAPI at /api/v1/docs
make dev-worker    # ARQ worker (Redis required)
make dev-web       # http://127.0.0.1:5173, proxies /api to :8000
```

For the worker, also set `SEKIRA_REDIS_URL` (default
`redis://redis:6379/0`; local example: `redis://127.0.0.1:6379/0`).

Phase 1 stores LLM API keys in OpenBao KV v2; set `SEKIRA_OPENBAO_TOKEN` (or
`SEKIRA_OPENBAO_TOKEN_FILE`) to a token with access to `kv/data/sekira/llm/*`.
Profiles for local/keyless providers do not need it. Objective execution
enqueues ARQ jobs to the worker by default; set
`SEKIRA_AGENT_EXECUTION_MODE=inline` for single-process local debugging or
tests.

## Deployment with Podman

See [`deploy/README.md`](deploy/README.md). Short version:

```bash
cp .env.example deploy/compose/.env
# edit secrets
podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build
```

Then create the admin with `podman exec` as documented.

## Tests and audit

Backend tests require PostgreSQL 16. The suite recreates `sekira_test` on the
configured server and runs Alembic from scratch:

```bash
export SEKIRA_TEST_DATABASE_URL=postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test
uv run pytest
npm --prefix apps/web test
npm --prefix apps/web run build
uv run ruff check apps packages conftest.py
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src
```

Or run the combined gates:

```bash
make audit
```

Playwright specs live in `apps/web/e2e`; run `npm --prefix apps/web run test:e2e`.
The config falls back to `/usr/bin/chromium` when present and starts a local
mock API unless a real API is already running on `:8000` (CI uses the real API).
Install Playwright browsers with `npx --prefix apps/web playwright install chromium`
if no system Chromium is available.

## Security notes

- All API routes except login and liveness probes require a valid HttpOnly
  session cookie. Unsafe requests require an allowlisted `Origin`; the `Host`
  header is never trusted for CSRF decisions. Login attempts are throttled per
  account/IP before Argon2 verification, and TOTP codes are single-use.
- The API and worker never expose PostgreSQL, Redis, the object store, or OpenBao ports.
- The sandbox-runner is on an internal-only network with a read-only root
  filesystem, no capabilities, no control-plane credentials, and execution
  disabled by default (opt-in requires a bearer token plus rate/worker/output
  limits).
- SSE endpoints are authenticated, strictly filter engagement events, and use
  server-side type filters; slow clients are disconnected and directed to replay.
- Compose uses a raft-backed OpenBao with generated unseal material and a
  pinned S3-compatible SeaweedFS object store (see `deploy/README.md`). All
  services run read-only, non-root, with dropped capabilities and resource
  limits; `web` and `api` are on separate networks so Caddy is the only API
  entrypoint.
- Vitest 3 is fixed by the architecture docs; its current dev-only dependency
  advisories remain a tracked deviation, and runtime dependencies pass
  `npm audit --omit=dev`. See [`docs/adr/0001-phase0-stack-deviations.md`](docs/adr/0001-phase0-stack-deviations.md)
  for the approved Phase 0 stack deviations (object store and backend versions).

## Documentation map

| File | Contents |
| --- | --- |
| [`docs/internal/README.md`](docs/internal/README.md) | Architecture overview and fixed stack |
| [`docs/internal/tech-stack.md`](docs/internal/tech-stack.md) | Fixed versions and boundaries |
| [`docs/internal/kill-chain.md`](docs/internal/kill-chain.md) | Adaptive kill chain and objective model |
| [`docs/internal/postgresql-data-model.md`](docs/internal/postgresql-data-model.md) | Schema, partitions, retention |
| [`docs/internal/sse-spa-and-api.md`](docs/internal/sse-spa-and-api.md) | SPA, SSE contract, REST API |
| [`docs/internal/sandbox-and-security.md`](docs/internal/sandbox-and-security.md) | Isolation, scope guard, audit, HITL |
| [`docs/internal/roadmap.md`](docs/internal/roadmap.md) | Phase 0–5 implementation order |
| [`docs/implementation/phase-0-foundations.md`](docs/implementation/phase-0-foundations.md) | Phase 0 implementation + audit record |
| [`docs/implementation/phase-1-engagement-objective-llm.md`](docs/implementation/phase-1-engagement-objective-llm.md) | Phase 1 implementation + audit record |
| [`docs/adr/0001-phase0-stack-deviations.md`](docs/adr/0001-phase0-stack-deviations.md) | Phase 0 ADR: object store and backend dependency deviations |