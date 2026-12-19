# Contributing to SEKIRA

Thanks for your interest in improving SEKIRA. This project is intended for
authorized adversary simulation only; contributions must preserve the default-
deny scope model, audit trail, and security boundaries.

## Prerequisites

- Python 3.12 (managed through `uv`)
- Node.js 22+ and npm
- PostgreSQL 16 for backend tests (Docker/Podman or local)
- Podman 5 + `podman-compose` for deployment
- Caddy 2 is provided by the compose stack

## Repository layout

```text
apps/
  api/            FastAPI control plane, Alembic migrations, pytest suite
  worker/         ARQ worker, heartbeat, healthcheck
  web/            React 19 SPA (TanStack Router/Query, Tailwind 4, shadcn/ui)
  sandbox-runner/ Hardened execution boundary (internal network; exec disabled by default)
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
  implementation/ Phase implementation and audit records
```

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

LLM API keys are stored in OpenBao KV v2; set `SEKIRA_OPENBAO_TOKEN` (or
`SEKIRA_OPENBAO_TOKEN_FILE`) to a token with access to `kv/data/sekira/llm/*`.
Profiles for local/keyless providers do not need it. Objective execution
enqueues ARQ jobs to the worker by default; set
`SEKIRA_AGENT_EXECUTION_MODE=inline` for single-process local debugging or
tests.

## Tests and quality gates

Backend tests require PostgreSQL 16. The suite recreates `sekira_test` on the
configured server and runs Alembic from scratch:

```bash
export SEKIRA_TEST_DATABASE_URL=postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test
uv run pytest
npm --prefix apps/web test
npm --prefix apps/web run build
uv run ruff check apps packages conftest.py
uv run ruff format --check apps packages conftest.py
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

Deployment configuration can be validated without starting the stack:

```bash
make validate-deploy
make cve-scan
```

## Documentation expectations

- Update `CHANGELOG.md` for user-visible changes.
- Keep implementation/audit notes under `docs/implementation/` and architecture
  contracts under `docs/internal/` in sync with code.
- Do not commit real secrets, tokens, engagement data, or unredacted target
  output.
- Add regression tests for bug fixes and security hardening.

## Pull requests

- Keep changes scoped and explain the security impact when touching scope,
  authorization, secrets, agent runtime, or sandbox boundaries.
- Ensure ruff, mypy, backend tests, and web checks pass before opening a PR.
- Follow the existing code style and include concise comments for non-obvious
  security or lifecycle logic.
