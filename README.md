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

**Phase 0 — Foundations is implemented.** Phases 1–5 are planned in
[`docs/internal/roadmap.md`](docs/internal/roadmap.md). The implementation and
audit notes are in
[`docs/implementation/phase-0-foundations.md`](docs/implementation/phase-0-foundations.md).

Phase 0 delivers:

- Monorepo: `apps/web` (React 19 + Vite 7), `apps/api` (FastAPI 0.115),
  `apps/worker` (ARQ 0.26), `packages/sekira-core`, `deploy/compose`.
- PostgreSQL 16 + Alembic with identity/access tables, `attack_techniques`
  catalog (14 canonical tactics, 852 technique rows from ATT&CK 16.1), the
  `killchain_stage` PostgreSQL enum, monthly partitioned `events`, and an
  append-only trigger.
- Local auth: Argon2id, TOTP provisioning, encrypted TOTP secrets, DB-backed
  HttpOnly session cookies (JWT), refresh/logout, and RBAC
  (`admin`, `operator`, `viewer`, `auditor`).
- API v1 with consistent error envelopes, health/readiness probes, admin user
  management, and SSE endpoints.
- SSE hub: PostgreSQL `LISTEN/NOTIFY`, `Last-Event-ID` replay (500 events / 5
  minutes), `resync` on replay gaps or slow clients, heartbeat, event type
  filters, and a one-hour stream ceiling.
- SPA shell with login, TOTP form, empty dashboard, authenticated routing, SSE
  connection indicator, and logout.
- Podman 5 / podman-compose deployment with Caddy 2, PostgreSQL, Redis, MinIO,
  OpenBao (local dev mode), sandbox-runner placeholder, and OTel collector.
- Python + TypeScript tests, Ruff, mypy, Vitest, Playwright configuration.

## Repository layout

```text
apps/
  api/            FastAPI control plane, Alembic migrations, pytest suite
  worker/         ARQ worker, heartbeat, healthcheck
  web/            React 19 SPA (TanStack Router/Query, Tailwind 4, shadcn/ui)
  sandbox-runner/ Phase 0 execution-plane placeholder (sandbox network only)
packages/
  sekira-core/    Shared kill-chain, roles, event envelope, ATT&CK catalog loader
deploy/
  compose/        podman-compose stack
  containers/     API, worker, web, and sandbox-runner Containerfiles
  caddy/          Caddyfile (TLS, SSE proxy, SPA)
  otel/           OpenTelemetry Collector config
  openbao/        Local dev bootstrap + production config reference
docs/
  internal/       Architecture, security, data model, roadmap
  implementation/ Phase 0 implementation and audit record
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

Playwright specs live in `apps/web/e2e`; install browsers once with
`npx --prefix apps/web playwright install chromium` and run
`npm --prefix apps/web run test:e2e`.

## Security notes

- All API routes except login and health probes require a valid HttpOnly session
  cookie. Unsafe requests with a cross-site `Origin` are rejected.
- The API and worker never expose PostgreSQL, Redis, MinIO, or OpenBao ports.
- The sandbox-runner placeholder is on an internal-only network with a
  read-only root filesystem, no capabilities, and no control-plane credentials.
- SSE endpoints are authenticated, strictly filter engagement events, and use
  server-side type filters; slow clients are disconnected and directed to replay.
- The local compose OpenBao runs in dev mode and MinIO uses the pinned Bitnami
  Legacy packaging (see `deploy/README.md`). Both must be replaced/hardened
  before production secret handling.
- Vitest 3 is fixed by the architecture docs; its current dev-only dependency
  advisories are recorded in the Phase 0 audit note. Runtime dependencies pass
  `npm audit --omit=dev`.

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