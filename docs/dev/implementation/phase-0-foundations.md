# Phase 0 — Foundations: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 0 · **Last verified:** 2026-12-19

Record status: **complete (post-audit hardening applied)**
Date: 2026-12-19
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/).

This note records what was implemented for Phase 0, how each roadmap bullet is
satisfied, and the verification performed.

> **Post-audit hardening:** The Phase 0 audit findings were resolved in the
> hardening pass tracked in [`CHANGELOG.md`](../../../CHANGELOG.md). Highlights
> include login throttling, TOTP replay protection, atomic session
> rotation/revocation, absolute session lifetimes, allowlisted CSRF origins,
> engagement/notification SSE ACLs, revalidated/limited SSE connections,
> least-privilege database roles, append-only TRUNCATE protection, event payload
> schemas, partition maintenance, audit logging, key separation/rotation, CSP
> and server-side route guards, hardened compose services, raft-backed OpenBao,
> a pinned S3-compatible object store, and supply-chain/CVE gates.
>
> Fixed-stack deviations made during hardening are recorded in
> [`docs/dev/adr/0001-phase-0-stack-deviations.md`](../adr/0001-phase-0-stack-deviations.md).

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Repo structure `apps/web`, `apps/api`, `apps/worker`, `packages/`, `deploy/compose` | Monorepo with `apps/web`, `apps/api`, `apps/worker`, `apps/sandbox-runner`, `packages/sekira-core`, `deploy/{compose,containers,caddy,otel,openbao,objectstore,postgres}` | `uv sync --all-packages`; `npm --prefix apps/web ci`; Containerfiles build |
| PostgreSQL 16 + Alembic | `apps/api/migrations/versions/0001_phase0_foundations.py` and `0002_phase0_hardening.py`; async SQLAlchemy 2 + asyncpg; least-privilege runtime role `sekira_app` with owner-only migrations; migration retried by API entrypoint | `test_db_foundation.py` and `test_phase0_hardening.py`, including upgrade → downgrade → upgrade, runtime-role privilege checks, append-only/TRUNCATE checks, payload constraints, and partition maintenance |
| Redis 7 | Compose service with AOF and password; API readiness probe; ARQ worker queue | Redis-backed worker heartbeat integration check; readiness test |
| S3-compatible object store | Compose `objectstore` service (pinned SeaweedFS mini digest; see ADR 0001), generated S3 identity, bucket `sekira-artifacts`, signed healthcheck; readiness probe via S3 gateway health | Container identity inspection, signed S3 bucket `200`, unsigned `403`, admin UI disabled, bucket created |
| OpenBao | Compose service with raft storage, generated init/unseal material in a persisted volume, KV v2 mount at `kv/`; `secret_refs` table | OpenBao 2.7.4 container initialized/unsealed; KV v2 enabled |
| Local auth: Argon2id + TOTP + session cookie + RBAC | `sekira.security`, `sekira.auth`, `sekira.users`; Argon2id hashes; separate TOTP encryption keyring with key IDs/rotation; JWT in HttpOnly/SameSite=Lax cookie with DB token hash; login throttling, atomic refresh/logout, absolute session lifetime; roles seeded; admin-only user API; last-active-admin guard and DB role constraint | `test_auth_api.py` + `test_phase0_hardening.py`: login throttling, wrong password/TOTP, TOTP replay/strict input, inactive users, absolute expiry, refresh/logout races, secure cookie, allowlisted Origin CSRF guard, RBAC, concurrent admin demotion |
| Podman 5 + podman-compose + Caddy 2 services | `deploy/compose/compose.yaml` with `caddy`, `web`, `api`, `worker`, `postgres`, `redis`, `objectstore`, `openbao`, `sandbox-runner`, `otel-collector`; every image/`FROM` digest-pinned; all services read-only/non-root/cap-drop/no-new-privileges/resource limits; `web`/`api` network-separated; Caddy route auth via `forward_auth` + copied authenticated header | `docker compose config`; `caddy validate`; Caddy custom image build; live Caddy route-gate probe (302 for missing/forged cookie, authenticated header for valid session); container runtime checks for PostgreSQL, OpenBao, SeaweedFS |
| API v1 contract + consistent errors | `/api/v1` router; auth, me, users, health, engagement stream; `{error:{code,message,details}}` handlers for domain, HTTP, validation, payload limits, rate limits, and unexpected errors; chunked body limit; authenticated cached readiness probes | `test_auth_api.py`, `test_health_cli.py`, `test_phase0_hardening.py` |
| Basic SSE hub: events, heartbeat, replay | `events` table + `NOTIFY sekira_events`; LISTEN broadcaster with bounded per-connection and dispatch queues plus bulk fetch; replay by `Last-Event-ID` (500 events / 5 min); `resync` gap and slow-client handling; heartbeat; 1h max stream; type filters; engagement/membership ACLs; `/me/stream` notification scope; per-user/global connection limits; session/role revalidation; serialized event publication for commit-order correctness; Caddy `flush_interval -1` | `test_events_sse.py` + `test_phase0_hardening.py`: auth, replay, type filter, engagement ACL, live fan-out isolation, resync, heartbeat, overflow, connection limit, logout/role-change stream closure, ordered publication |
| SPA shell, login page, empty dashboard | React 19 + Vite 7 + TanStack Router 1/Query 5 + Tailwind 4 + shadcn/ui primitives + Zustand; `/login`, `/`, protected redirect, SSE status badge, empty state, sign-out; CSP meta; `useEventStream` refetch on resync and 401 redirect; static server URL decoding, symlink containment, CSP, rate limit, and header-gated route guard | Vitest suite (15), TypeScript strict check, production build, Playwright e2e (4 tests against mock or real API), static server tests |
| `attack_techniques` catalog and kill-chain stage enum | Bundled ATT&CK 16.1 projection over the 14 canonical tactics (852 rows), seeded by migration; PostgreSQL `killchain_stage` enum + shared StrEnum/StageDefinition metadata | `test_core.py`, `test_db_foundation.py`; catalog count/tactics/parent links asserted |

## Additional foundation decisions

- **Session model:** the cookie carries a signed JWT with `sub`, `sid`, `jti`,
  `iat`, and `exp`; the `sessions` row stores only SHA-256 of the token. Refresh
  uses an atomic compare-and-swap on the token hash, logout revokes by signed
  session id, and an absolute session lifetime bounds sliding expiry.
- **TOTP storage:** the secret is encrypted at rest with a Fernet key derived
  from the independent `SEKIRA_TOTP_ENCRYPTION_KEY`; ciphertext includes a key
  ID, previous keys are accepted during rotation, and `sekira rotate-totp-keys`
  re-encrypts stored secrets. A TOTP time-step can only be used once per user.
  The plaintext secret is only returned once by the admin API/CLI bootstrap
  response.
- **Origin guard:** unsafe methods require an `Origin` explicitly present in
  `SEKIRA_TRUSTED_ORIGINS`; the request `Host` header is not trusted for CSRF
  decisions. This complements `SameSite=Lax` and the HttpOnly cookie.
- **Event append-only and roles:** `UPDATE`/`DELETE`/`TRUNCATE` on `events`
  raise a PostgreSQL exception; the runtime role `sekira_app` is not a table
  owner and has only the required statement grants. The API entrypoint drops
  owner/migration credentials before serving; an existing volume's runtime role
  login is bootstrapped before startup.
- **Event log correctness:** payloads are validated by per-event-type Pydantic
  schemas with finite JSON enforcement, `created_at` defaults to
  `clock_timestamp()`, publication serializes via a transaction-scoped advisory
  lock so id order matches commit order, and partition maintenance creates a
  12-month window and drops expired monthly partitions.
- **Audit log:** `audit_logs` is append-only with a prev-hash/hash chain and
  records login failures/success, logout, refresh, user changes, and SSE
  connections. Full chain verification, retention/archival, and redaction are
  Phase 2 work.
- **SSE replay correctness:** the stream subscribes to the live broadcaster
  before querying the replay window, deduplicates by monotonic event id, and
  revalidates the session/roles on every event and idle interval. Connection
  limits reject excess streams with `429`, and the dispatch queue is bounded
  with catch-up queries on overflow.
- **Route gate:** Caddy validates SPA navigations with `forward_auth` to
  `/api/v1/me`, redirects unauthenticated requests to `/login`, and copies the
  validated `X-Sekira-Authenticated` response header to the request. The Node
  static server only serves protected shell routes when that header is present,
  so a forged cookie cannot bypass the gate.
- **Shutdown behavior:** the LISTEN loop validates idle connections every 30s and
  reconnects with bounded backoff.
- **Worker heartbeat:** ARQ startup plus a 30-second cron writes a Redis key with
  a 90-second TTL; the container healthcheck reads the same key.
- **Sandbox-runner:** Phase 0 remains a hardened placeholder on the internal
  sandbox network with execution disabled by default. Opt-in execution requires
  a bearer token and enforces rate limits, bounded workers, output file limits,
  timeouts, and structured audit logs; the real gVisor/Podman/WireGuard plane is
  Phase 2.

## Deferred stack components by phase

The fixed stack is introduced as the features that use it arrive; Phase 0 does
not install unused heavy dependencies:

- **Phase 1:** LiteLLM, LLM profiles, `metrics_daily`, agent planner/executor,
  full engagement/company/scope-rule CRUD and per-engagement authorization.
- **Phase 2:** Podman/gVisor sandbox execution (replacing the Phase 0 opt-in
  runner), WireGuard egress, MCP Python SDK, PTY/xterm.js, audit-log
  verification/retention/redaction, full kill switch.
- **Phase 3:** Playbook/skill engines, agent chat, mitmproxy/tcpdump,
  S3-compatible object-store evidence flow, Monaco editor.
- **Phase 4:** `@xyflow/react`, `dagre`, Recharts ATT&CK/coverage charts, graph
  CTE queries.
- **Phase 5:** WeasyPrint/Jinja2 reports, Prometheus/Grafana/Loki, OTel SDK
  instrumentation, backup/restore hardening.

## Known deviations / deferred items

1. **OpenBao bootstrap.** Local compose runs a raft-backed OpenBao service with
   generated init/unseal material persisted in its volume; `deploy/README.md`
   documents backup/key-custody expectations for production.
2. **Object-store packaging.** The official anonymous MinIO image repositories
   were unavailable and the Bitnami Legacy packaging is deprecated, so compose
   pins Apache-2.0 SeaweedFS mini as the S3-compatible artifact store. This is
   recorded in [ADR 0001](../adr/0001-phase-0-stack-deviations.md); production
   may mirror an official MinIO release and update the pinned image.
3. **Vitest advisories.** The fixed stack mandates Vitest 3.x; current npm
   advisories affect its dev-only worker tooling (`tinypool`/`@vitest/mocker`)
   and are only fixed by Vitest 5. Runtime dependencies pass
   `npm audit --omit=dev`; the upgrade requires a separate ADR.
4. **Prometheus/Grafana/Loki** are intentionally not in Phase 0; the roadmap
   assigns them to Phase 5. Only `otel-collector` is in the Phase 0 service set.
5. **Engagement model.** Phase 0 adds minimal `engagements` and
   `engagement_members` tables for SSE ACL and existence checks (`404` missing,
   `403` non-member, membership-filtered `/me/stream`). Full engagement CRUD,
   companies, targets, scope rules, and richer membership roles arrive in
   Phase 1.
6. **`/me/stream` recipient metadata.** Global notification types are limited to
   the documented notification set; global (`engagement_id IS NULL`)
   notifications are visible to operator/admin roles, while engagement-scoped
   notifications require membership. Per-event recipient metadata for
   engagement approvals/reports is revisited in Phase 1.
7. **Audit verification/retention.** The append-only hash-chained table and
   event writers exist in Phase 0; verifier endpoints/jobs, retention/archival,
   and secret redaction remain Phase 2 deliverables.

## Verification evidence

Commands run from the repository root:

```text
uv sync --all-packages
uv run ruff check apps packages conftest.py            # pass
uv run ruff format --check apps packages conftest.py   # pass
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
uv run pytest                                          # 66 passed
npm --prefix apps/web run typecheck                    # pass
npm --prefix apps/web test                             # 15 passed
npm --prefix apps/web run test:e2e                     # 4 passed
npm --prefix apps/web run build                        # pass
npm --prefix apps/web audit --omit=dev                 # 0 vulnerabilities
uv run pip-audit                                       # no known vulnerabilities
make validate-deploy                                   # compose, shell scripts, Caddy, OTel
make sbom && make cve-scan                             # CycloneDX SBOM + Trivy HIGH/CRITICAL gate
docker build -f deploy/containers/{caddy,api,worker,web,sandbox-runner}.Containerfile
```

`make audit` runs the combined gates (lint, typecheck, Python/web tests,
Playwright e2e, deployment validation, pip-audit, production npm audit, SBOM,
and Trivy CVE scan).

Backend tests use a real PostgreSQL 16 instance at
`postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test` (override with
`SEKIRA_TEST_DATABASE_URL`). The suite recreates the database and applies
migrations from scratch; it does not mock the source of truth.

Smoke checks performed on the built images and containers:

- API image: migrations applied; `/api/v1/health/live` returns 200;
  unauthenticated `/api/v1/me` returns the documented 401 error envelope;
  `/api/v1/health/ready` requires authentication.
- Worker image: ARQ starts, writes its heartbeat, and
  `python -m sekira_worker.healthcheck` succeeds.
- Web image: static server returns `302 /login` for protected routes without the
  Caddy authenticated header, serves `/login`, and sets CSP/security headers;
  malformed URLs return `400` without crashing; symlink escapes are rejected.
- Caddy: custom non-root image builds; `caddy validate` passes; live probe with
  fake upstreams confirms unauthenticated/forged-cookie requests get
  `302 /login` and authenticated requests receive the forwarded authenticated
  header.
- Sandbox-runner image: `/healthz` returns 200 under read-only rootfs,
  `cap-drop ALL`, `no-new-privileges`, UID 65532; execution is disabled by
  default (`503 execution_unavailable`), with opt-in token/limits tested.
- OpenBao image: raft storage initializes, unseals, persists generated material,
  and enables KV v2 at `kv/`.
- Object store image: generated S3 identity is active, signed bucket request
  returns `200`, unsigned request returns `403`, bucket `sekira-artifacts` is
  present.
- PostgreSQL container: runs as UID 70 with read-only root, initializes the
  `sekira_app` runtime role, and runtime-role bootstrap works on upgraded
  volumes.
- Caddyfile and OTel collector config validate.
- Full-stack compose bring-up through Caddy remains an operator/deployment check;
  CI validates compose/Caddy/OTel configs and runs API integration tests plus
  Playwright against a real API (with a local mock fallback).

## Follow-ups for Phase 1

- Extend the minimal Phase 0 `engagements`/`engagement_members` model with full
  engagement CRUD, `companies`, `target_assets`, and `scope_rules`.
- Add per-engagement roles/scope and validate authorization on all engagement
  resources; attach recipient metadata to engagement notifications.
- Wire OpenBao-backed `secret_refs` into LLM profile runtime resolution.
- Add audit-log verification, retention/archival, and secret redaction in
  Phase 2 as planned in the roadmap.
