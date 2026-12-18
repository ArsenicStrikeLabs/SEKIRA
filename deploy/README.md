# Deployment (Phase 0)

SEKIRA runs as a single-node, self-hosted stack on **rootless Podman 5** with
`podman-compose`. Caddy 2 is the only public entrypoint; PostgreSQL, Redis,
MinIO, and OpenBao are reachable only on the `control` bridge network.

## Required services

| Service | Purpose | Networks |
| --- | --- | --- |
| `caddy` | TLS, SPA, API, SSE/WebSocket proxy | `edge` |
| `web` | Vite static build + SPA fallback | `edge` |
| `api` | FastAPI control plane | `edge`, `control` |
| `worker` | ARQ worker | `control` |
| `postgres` | PostgreSQL 16 source of truth | `control` |
| `redis` | ARQ queue/cache | `control` |
| `minio` | Artifact/evidence store (bucket `sekira-artifacts`) | `control` |
| `openbao` | KV v2 secret store (dev-mode local bootstrap) | `control` |
| `sandbox-runner` | Execution-plane placeholder; sandbox only | `sandbox` (internal) |
| `otel-collector` | OTLP collector; Phase 5 adds exporters/dashboards | `control` |

Prometheus, Grafana, and Loki are intentionally deferred to Phase 5 by the
roadmap.

## Quickstart

```bash
cp .env.example deploy/compose/.env
# Edit every "change-me" value, especially SEKIRA_SECRET_KEY and database passwords.

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml ps
```

Create the first admin account (TOTP secret is printed exactly once):

```bash
podman exec -it sekira-api-1 sekira create-user \
  --email admin@example.com --role admin
```

If you use a different project name, inspect `podman ps` for the API container
name. In Docker Compose the equivalent is `docker compose exec api sekira ...`.

Open `https://localhost` and accept Caddy's internal CA certificate for local
development. The default `.env.example` maps host ports 80/443; change
`SEKIRA_HTTP_PORT` / `SEKIRA_HTTPS_PORT` when they are already in use, then browse
to the mapped HTTPS port.

For a public domain, set:

```dotenv
SEKIRA_SITE_ADDRESS=sekira.example.com
SEKIRA_TLS=admin@example.com   # ACME account email; omit to use internal TLS
SEKIRA_SESSION_COOKIE_SECURE=true
```

## Image pinning

All container images in `compose.yaml` and all `FROM` lines are pinned by
SHA-256 digest. Update tags and digests together through a reviewed change.

The MinIO image is the pinned Bitnami Legacy packaging of MinIO
(`2025.7.23`) because the official Docker Hub/Quay repositories were not
anonymously available in this environment. It is still MinIO, exposes the same
health endpoint, and creates the `sekira-artifacts` bucket. Before production,
mirror the official MinIO release to your own registry and update the digest.

## OpenBao in local compose

The `openbao` service runs **dev mode** (in-memory storage, unsealed, known root
token) and bootstraps a KV v2 mount at `kv/` matching the documented
`openbao://kv/...` references. It is for local development only.

For production:

1. Replace the service with file/Raft storage using
   `deploy/openbao/openbao.hcl.example` as the reference.
2. Initialize/unseal using an offline procedure and store unseal material
   outside the repository.
3. Terminate TLS with Caddy or a trusted ingress; do not expose OpenBao directly.
4. Rotate the dev root token and remove `OPENBAO_DEV_ROOT_TOKEN` from the
   environment.
5. Add a backup/restore test before storing real LLM/MCP credentials.

## Security boundaries in this stack

- `sandbox-runner` is on an `internal: true` network, has no database, Redis,
  MinIO, OpenBao, or host filesystem access, runs as UID 65532 with a read-only
  root filesystem, drops all capabilities, and sets `no-new-privileges`.
- PostgreSQL, Redis, MinIO, OpenBao, Redis, and the worker publish no host ports.
- Caddy disables response buffering for `/api/*` (`flush_interval -1`) so SSE
  events and heartbeats are delivered immediately, and sets a one-hour stream
  timeout matching the API's SSE maximum.
- API, worker, and sandbox images run as non-root users.
- The API `healthcheck` uses `/api/v1/health/ready`, which verifies PostgreSQL,
  Redis, MinIO, and OpenBao.
- OpenTelemetry traffic is currently exported with the collector's `debug`
  exporter only; Phase 5 adds the Prometheus/Grafana/Loki pipeline.

## Operations

```bash
# Validate the compose model without starting it
podman-compose --env-file deploy/compose/.env -f deploy/compose/compose.yaml config

# Inspect logs
podman-compose -p sekira --env-file deploy/compose/.env -f deploy/compose/compose.yaml logs -f api worker caddy

# Migrations run automatically in the API entrypoint; manual run:
podman exec -it sekira-api-1 alembic upgrade head

# Check foundation tables and catalog counts
podman exec -it sekira-api-1 sekira check
```

Backups for PostgreSQL, MinIO, and OpenBao are required before Phase 5 security
sign-off; see `docs/internal/postgresql-data-model.md`.