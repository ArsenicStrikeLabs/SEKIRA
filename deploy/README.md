# Deployment & Operations

> **Status:** Current · **Audience:** Operator · **Phase:** 0–5 · **Last verified:** 2026-12-21

SEKIRA runs as a single-node, self-hosted stack on **rootless Podman 5** with
`podman-compose`. Caddy 2 is the only public entrypoint. The `web` service is
only on the `edge` network; the `api` service is only on the `control` network,
so a compromised web container cannot bypass Caddy to reach `api:8000`.

For the full documentation index see [`../docs/README.md`](../docs/README.md);
for development setup see [`../CONTRIBUTING.md`](../CONTRIBUTING.md).

## Required services

| Service | Purpose | Networks |
| --- | --- | --- |
| `caddy` | TLS, SPA/API proxy, server-side route auth gate | `edge`, `control` |
| `web` | Vite static build + SPA fallback + shell route gate | `edge` |
| `api` | FastAPI control plane (runtime role `sekira_app`) | `control` |
| `worker` | ARQ worker | `control` |
| `postgres` | PostgreSQL 16 source of truth; runs as UID 70 | `control` |
| `redis` | ARQ queue/cache; runs as UID 999 | `control` |
| `objectstore` | S3-compatible artifact/evidence store (SeaweedFS mini) | `control` |
| `openbao` | Raft-backed KV v2 secret store with generated init/unseal material | `control` |
| `sandbox-image` | One-shot build helper producing `sekira-sandbox:local` | none |
| `sandbox-runner` | Hardened execution boundary (internal sandbox network) | `sandbox` (internal) |
| `otel-collector` | OTLP collector → Prometheus exporter / Loki | `control` |
| `prometheus` | Internal metrics scraper (API `/metrics` + collector) | `control` |
| `grafana` | Internal dashboards (provisioned Prometheus/Loki datasources) | `control` |
| `loki` | Internal log aggregation backend | `control` |

All services run with a read-only root filesystem, dropped capabilities,
`no-new-privileges`, non-root users, and PID/memory/CPU limits. Only `caddy`
publishes host ports.

## Quickstart

```bash
cp .env.example deploy/compose/.env
# Edit every "change-me" value, especially SEKIRA_SECRET_KEY,
# SEKIRA_TOTP_ENCRYPTION_KEY, POSTGRES_APP_PASSWORD, and service passwords.

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml ps
```

The PostgreSQL init script creates the least-privilege runtime role
`sekira_app` from `POSTGRES_APP_PASSWORD`; Alembic migrations run with the owner
connection from `SEKIRA_MIGRATION_DATABASE_URL`, while the API uses
`SEKIRA_DATABASE_URL` as `sekira_app`. The API entrypoint bootstraps the runtime
role login for upgraded volumes, then unsets the owner URL and app-role password
before serving so the long-running process cannot read owner credentials.

Create the first admin account (TOTP secret is printed exactly once):

```bash
podman exec -it sekira-api-1 sekira create-user \
  --email admin@example.com --role admin
```

Open `https://localhost` and accept Caddy's internal CA certificate for local
development. The default `.env.example` maps host ports 80/443; change
`SEKIRA_HTTP_PORT` / `SEKIRA_HTTPS_PORT` when they are already in use.

For a public domain, set `SEKIRA_SITE_ADDRESS`, `SEKIRA_TLS`,
`SEKIRA_TRUSTED_ORIGINS=https://your.domain`, and
`SEKIRA_SESSION_COOKIE_SECURE=true`. Production mode rejects placeholder
secrets, missing trusted origins, and insecure cookies.

## Secrets and key rotation

- `SEKIRA_SECRET_KEY` signs JWTs; `SEKIRA_TOTP_ENCRYPTION_KEY` independently
  encrypts TOTP secrets at rest. They must be different.
- To rotate TOTP encryption, set the new key as `SEKIRA_TOTP_ENCRYPTION_KEY`,
  put the old key in `SEKIRA_TOTP_ENCRYPTION_PREVIOUS_KEYS`, then run
  `sekira rotate-totp-keys` and remove the previous key.
- To rotate JWT signing keys, move the old key to
  `SEKIRA_JWT_PREVIOUS_SECRET_KEYS` while issuing new sessions with the new key.

## Image pinning and supply chain

All container images and `FROM` lines are pinned by SHA-256 digest. The object
store uses the pinned Apache-2.0 SeaweedFS mini image because the official MinIO
image repositories were unavailable and the Bitnami Legacy packaging is
deprecated. It exposes an S3-compatible endpoint on port 8333 and creates the
`sekira-artifacts` bucket from environment variables. Its entrypoint generates
the S3 identity from those variables, creates the bucket, disables the
unauthenticated admin UI, and the healthcheck verifies a signed S3 request.

`make sbom`, `make cve-scan`, and `make pip-audit` generate a CycloneDX SBOM and
check dependencies; the same checks run in CI.

## OpenBao

The compose service runs OpenBao with raft storage in the `openbao_data`
volume. On first boot `deploy/openbao/entrypoint.sh` initializes OpenBao,
unseals it, enables KV v2 at `kv/`, and stores the generated init material in
the volume (never in the repository or environment). It is reachable only on
the `control` network. For production, back up the volume and keep unseal
material outside the application host; see `deploy/openbao/openbao.hcl.example`.

Phase 1 LLM profiles store API keys in OpenBao KV v2. Set
`SEKIRA_OPENBAO_TOKEN` (or mount a file and set
`SEKIRA_OPENBAO_TOKEN_FILE`) on the `api` and `worker` services with a token
that can read/write `kv/data/sekira/llm/*`. Keys are written write-only through
the API and resolved at call time; PostgreSQL only stores the
`openbao://kv/sekira/llm/<profile-id>` reference. Profiles for local providers
that need no key can omit the token.

## Phase 2 sandbox runtime

Phase 2 shell and MCP execution uses rootless Podman 5 with the gVisor `runsc`
runtime (`SEKIRA_SANDBOX_BACKEND=podman`, the production default). Both `api`
(interactive shell/C2) and `worker` (agent runs) include the pinned Podman 5
remote CLI and `runsc` binary (with `HOME=/tmp` and a real home entry), mount
the host rootless Podman socket at `/run/podman/podman.sock`
(`SEKIRA_PODMAN_SOCKET` / `SEKIRA_PODMAN_GID`), and use
`CONTAINER_HOST=unix:///run/podman/podman.sock`; register `runsc` in the host's
`containers.conf`. The `sandbox-image` build helper produces
`sekira-sandbox:local` from `deploy/containers/sandbox.Containerfile` including
the allowlisted `curl`, `wget`, `ip`, `ping`, `dig`/`nslookup`, `nc`, and `nmap`
tools. The host rootless Podman daemon resolves the seccomp/AppArmor/runsc paths on
the host filesystem, so run `sudo ./deploy/sandbox/install-host-profiles.sh`
once: it installs `deploy/sandbox/seccomp.json` at
`SEKIRA_SANDBOX_SECCOMP_PROFILE` (default `/etc/sekira/seccomp.json`), requires
Python >= 3.11 and loads `deploy/sandbox/apparmor-profile` (fails if
`apparmor_parser` is missing), installs/verifies the pinned host `runsc`
binary, and registers the `runsc` runtime in `containers.conf`. Both profile files are also mounted
read-only in api/worker at `/etc/sekira/`. Without the host runtime, session
creation fails closed with `sandbox_unavailable` and no host-process fallback
is used. Set
`SEKIRA_SANDBOX_BACKEND=simulated` only in tests/local development; both
production settings and worker config reject it.

WireGuard egress: `sekira.egress` renders per-engagement peer configs and
per-destination allowlists from scope rules into
`SEKIRA_WIREGUARD_CONFIG_DIR`. Compose defaults that directory to the shared
`wireguard_config` volume mounted into api/worker; mount the same volume
read-only into an operator-provisioned WireGuard gateway on the internal
sandbox network. See `deploy/sandbox/README.md` and
`deploy/sandbox/wireguard/wg0.conf.example`. `sandbox-runner` remains on the
`internal: true` network and fails closed unless explicitly opted in.

## Security boundaries in this stack

- `sandbox-runner` is on an `internal: true` network, has no database, Redis,
  object-store, OpenBao, or host filesystem access, runs as UID 65532 with a
  read-only root filesystem, drops all capabilities, and sets
  `no-new-privileges`. Execution is disabled by default; enabling it requires
  `SEKIRA_SANDBOX_EXEC_ENABLED=1` plus `SEKIRA_SANDBOX_EXEC_TOKEN` (sent as an
  `Authorization: Bearer <token>` header), and still enforces rate limits,
  bounded workers, output file limits, timeouts, and structured audit logs.
- Phase 2 shell/MCP containers use the internal-only `sandbox` network,
  read-only root, dropped capabilities, `no-new-privileges`, non-root UID,
  seccomp/AppArmor profiles, resource limits, and no control-plane secrets.
  Sandbox containers never mount the Podman socket or host filesystem; only
  the api/worker orchestrators mount the host rootless socket. The engagement
  kill switch stops runs, shells, PTYs, C2 sessions, and blocks MCP
  health/tools/tool-call RPCs for scoped servers. OpenBao tokens for MCP
  credentials should be scoped to `kv/data/sekira/mcp/*`.
- PostgreSQL, Redis, SeaweedFS, OpenBao, worker, API, web, and OTel collector
  publish no host ports.
- Caddy adds CSP/security headers, limits request bodies to 1 MB, omits HSTS on
  localhost, disables response buffering for `/api/*` (`flush_interval -1`),
  and verifies SPA routes via `forward_auth /api/v1/me` before serving the shell.
- Rate limiting is enforced in the API middleware (per client IP) and in the
  Node static server for shell routes; login throttling is additionally
  database-backed.
- `/api/v1/health/ready` requires authentication and caches dependency checks;
  container healthchecks use unauthenticated liveness endpoints.
- OpenTelemetry OTLP traces/metrics/logs flow to `otel-collector`; the collector
exposes OTLP metrics on `:8889` for Prometheus and forwards logs to Loki.
  Prometheus/Grafana/Loki are internal-only on the `control` network (no host
  ports); use a port-forward/tunnel for operator access.
- Prometheus scrapes the API `/metrics` endpoint with `SEKIRA_METRICS_TOKEN`;
  `/metrics` also accepts an authenticated admin/auditor session.
- Phase 5 reports (Markdown/PDF/JSON) and audit archive exports are stored as
  SHA-256 verified artifacts in the object store; PDF generation uses WeasyPrint
  with the required runtime libraries installed in the API container.

## Observability

The stack ships an internal observability pipeline:

- `api` and `worker` export OTLP traces to `otel-collector` when
  `SEKIRA_OTEL_EXPORTER_OTLP_ENDPOINT` is set (compose sets
  `http://otel-collector:4317`). API requests and worker agent runs create
  bounded spans (paths only; query strings are not traced).
- `GET /metrics` exposes Prometheus counters/histograms for HTTP requests, agent
  runs, tool calls, LLM calls, generated reports, and audit-chain health. It is
  authenticated by `Authorization: Bearer $SEKIRA_METRICS_TOKEN` or an
  admin/auditor session.
- `prometheus` scrapes `api:8000/metrics` and `otel-collector:8889`; `loki`
  receives collector log export; `grafana` provisions Prometheus/Loki
  datasources and the `SEKIRA Overview` dashboard.

Set `SEKIRA_METRICS_TOKEN` and `GRAFANA_ADMIN_PASSWORD` in the compose env file.
Grafana/Prometheus/Loki publish no host ports; forward them from the host only
for operator access.

## Backup and restore

`deploy/backup/backup.sh` (or `make backup`) writes a timestamped directory
under `backups/` containing:

- `postgres.dump` — PostgreSQL custom-format logical dump;
- `objectstore.tar` — SeaweedFS object-store volume archive;
- `openbao.tar` — OpenBao Raft data volume archive;
- `SHA256SUMS` — checksums verified by restore.

API/worker/objectstore/OpenBao are briefly stopped around volume export so the
backup is consistent. `deploy/backup/restore.sh BACKUP_DIR` (or
`make restore BACKUP_DIR=...`) verifies checksums first, restores PostgreSQL,
recreates/imports both volumes, and restarts services. Keep backups on encrypted
storage and perform a restore drill monthly.

## Operations

```bash
# Validate deployment configuration without starting it
make validate-deploy

# Back up and restore (against the running compose stack)
make backup
make restore BACKUP_DIR=backups/<timestamp>

# Inspect logs
podman-compose -p sekira --env-file deploy/compose/.env -f deploy/compose/compose.yaml logs -f api worker caddy

# Migrations run automatically in the API entrypoint (owner credentials are
# dropped from the serving process); for a manual run use an owner database
# connection from the deployment environment.

# Check foundation tables and catalog counts
podman exec -it sekira-api-1 sekira check
```
