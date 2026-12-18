# Phase 0 — Foundations: Implementation & Audit

Status: **complete**  
Date: 2026-12-18  
Scope source: [`docs/internal/roadmap.md`](../internal/roadmap.md)

This note records what was implemented for Phase 0, how each roadmap bullet is
satisfied, and the verification performed.

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Repo structure `apps/web`, `apps/api`, `apps/worker`, `packages/`, `deploy/compose` | Monorepo with `apps/web`, `apps/api`, `apps/worker`, `apps/sandbox-runner`, `packages/sekira-core`, `deploy/{compose,containers,caddy,otel,openbao}` | `uv sync --all-packages`; `npm --prefix apps/web ci`; Containerfiles build |
| PostgreSQL 16 + Alembic | `apps/api/migrations/versions/0001_phase0_foundations.py`; async SQLAlchemy 2 + asyncpg; migration retried by API entrypoint | `test_db_foundation.py`, including upgrade → downgrade → upgrade cycle on a throwaway database |
| Redis 7 | Compose service with AOF and password; API readiness probe; ARQ worker queue | Redis-backed worker heartbeat integration check; readiness test |
| MinIO | Compose service, bucket `sekira-artifacts`, pinned digest; readiness health probe | Container health endpoint and bucket verified locally |
| OpenBao | Compose service, KV v2 mount at `kv/` via local dev entrypoint; production config reference; `secret_refs` table | OpenBao 2.7.4 container bootstrapped; `bao secrets list` shows `kv/` |
| Local auth: Argon2id + TOTP + session cookie + RBAC | `sekira.security`, `sekira.auth`, `sekira.users`; Argon2id hashes; encrypted TOTP; JWT in HttpOnly/SameSite=Lax cookie with DB token hash; roles seeded; admin-only user API | `test_auth_api.py` covers login, wrong password/TOTP, inactive user, expiry, refresh rotation, logout invalidation, secure cookie, CSRF origin guard, RBAC |
| Podman 5 + podman-compose + Caddy 2 services | `deploy/compose/compose.yaml` with `caddy`, `web`, `api`, `worker`, `postgres`, `redis`, `minio`, `openbao`, `sandbox-runner`, `otel-collector`; every image digest-pinned | `docker compose config` (compose-spec compatible); Caddyfile `caddy validate`; API/worker/web/sandbox images built and smoke-tested |
| API v1 contract + consistent errors | `/api/v1` router; auth, me, users, health, engagement stream; `{error:{code,message,details}}` handlers for domain, HTTP, validation, and unexpected errors | `test_auth_api.py::test_origin_csrf_guard_and_security_headers`, validation tests |
| Basic SSE hub: events, heartbeat, replay | `events` table + `NOTIFY sekira_events`; LISTEN broadcaster with bounded per-connection queue; replay by `Last-Event-ID` (500 events / 5 min); `resync` gap and slow-client handling; 15s heartbeat; 1h max stream; type filters; Caddy `flush_interval -1` | `test_events_sse.py`: auth, replay, type filter, engagement isolation, live fan-out isolation, resync, heartbeat, overflow |
| SPA shell, login page, empty dashboard | React 19 + Vite 7 + TanStack Router 1/Query 5 + Tailwind 4 + shadcn/ui primitives + Zustand; `/login`, `/`, protected redirect, SSE status badge, empty state, sign-out | Vitest suite, TypeScript strict check, production build, Playwright config/spec, static server smoke test |
| `attack_techniques` catalog and kill-chain stage enum | Bundled ATT&CK 16.1 projection over the 14 canonical tactics (852 rows), seeded by migration; PostgreSQL `killchain_stage` enum + shared StrEnum/StageDefinition metadata | `test_core.py`, `test_db_foundation.py`; catalog count/tactics/parent links asserted |

## Additional foundation decisions

- **Session model:** the cookie carries a signed JWT with `sub`, `sid`, `jti`,
  `iat`, and `exp`; the `sessions` row stores only SHA-256 of the token. Refresh
  rotates both the JWT and DB hash, invalidating the previous cookie. Logout
  deletes the row.
- **TOTP storage:** the secret is encrypted at rest with a Fernet key derived
  from `SEKIRA_SECRET_KEY`; the plaintext secret is only returned once by the
  admin API/CLI bootstrap response.
- **Origin guard:** unsafe methods reject an `Origin` that does not match the
  request host, unless explicitly listed in `SEKIRA_TRUSTED_ORIGINS`; this
  complements `SameSite=Lax` and the HttpOnly cookie.
- **Event append-only:** `UPDATE`/`DELETE` on partitioned `events` raise a
  PostgreSQL exception through a row trigger. Monthly partitions for the current
  and next month plus a default partition are created by migration.
- **SSE replay correctness:** the stream subscribes to the live broadcaster
  before querying the replay window, then deduplicates by monotonic event id, so
  there is no gap between replay and live tail.
- **Shutdown behavior:** the LISTEN loop validates idle connections every 30s and
  reconnects with bounded backoff.
- **Worker heartbeat:** ARQ startup plus a 30-second cron writes a Redis key with
  a 90-second TTL; the container healthcheck reads the same key.

## Deferred stack components by phase

The fixed stack is introduced as the features that use it arrive; Phase 0 does
not install unused heavy dependencies:

- **Phase 1:** LiteLLM, LLM profiles, `metrics_daily`, agent planner/executor.
- **Phase 2:** Podman/gVisor sandbox execution, WireGuard egress, MCP Python SDK,
  PTY/xterm.js, audit log/hash chain, kill switch.
- **Phase 3:** Playbook/skill engines, agent chat, mitmproxy/tcpdump, MinIO
  evidence flow, Monaco editor.
- **Phase 4:** `@xyflow/react`, `dagre`, Recharts ATT&CK/coverage charts, graph
  CTE queries.
- **Phase 5:** WeasyPrint/Jinja2 reports, Prometheus/Grafana/Loki, OTel SDK
  instrumentation, backup/restore hardening.

## Known deviations / deferred items

1. **OpenBao dev mode in local compose.** The default local stack uses the
   unsealed dev server for a one-command bring-up. `deploy/README.md` documents
   the production file-storage path and `deploy/openbao/openbao.hcl.example`.
2. **MinIO image source.** The official anonymous MinIO registry repositories
   were unavailable in this environment, so the stack pins the Bitnami Legacy
   MinIO packaging (still MinIO, same health API and bucket env). Production
   should mirror the official release and update the digest.
3. **Vitest advisories.** The fixed stack mandates Vitest 3.x; current npm
   advisories affect its dev-only worker tooling (`tinypool`/`@vitest/mocker`)
   and are only fixed by Vitest 5. Runtime dependencies pass
   `npm audit --omit=dev`. Upgrade requires an ADR because it changes a fixed
   stack component.
4. **Prometheus/Grafana/Loki** are intentionally not in Phase 0; the roadmap
   assigns them to Phase 5. Only `otel-collector` is in the Phase 0 service set.
5. **Engagement existence check on the SSE route** arrives with the Phase 1
   engagement table; Phase 0 strictly filters events by the requested engagement
   UUID but cannot validate that the engagement exists yet.
6. **Per-engagement membership** is not modeled yet. Phase 0 RBAC is global; the
   `/me/stream` global notifications and engagement stream filters avoid mixing
   engagement event payloads, and this must be revisited with engagement ACLs in
   Phase 1.
7. **SSE `/me/stream`** currently matches global events (`engagement_id IS NULL`)
   and the documented global notification types (approvals, reports, kill
   switch). Phase 1 should attach recipient/ACL metadata when approvals become
   engagement-scoped.

## Verification evidence

Commands run from the repository root:

```text
uv sync --all-packages
uv run ruff check apps packages conftest.py            # pass
uv run ruff format --check apps packages conftest.py   # pass
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
uv run pytest                                          # 39 passed
npm --prefix apps/web run typecheck                    # pass
npm --prefix apps/web test                             # 7 passed
npm --prefix apps/web run build                        # pass
npm --prefix apps/web audit --omit=dev                 # 0 vulnerabilities
docker compose --env-file .env.example -f deploy/compose/compose.yaml config
caddy validate --config deploy/caddy/Caddyfile         # Valid configuration
docker build -f deploy/containers/{api,worker,web,sandbox-runner}.Containerfile
```

Backend tests use a real PostgreSQL 16 instance at
`postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test` (override with
`SEKIRA_TEST_DATABASE_URL`). The suite recreates the database and applies
migrations from scratch; it does not mock the source of truth.

Smoke checks performed on the built images:

- API image: migrations applied; `/api/v1/health/live` returns 200;
  unauthenticated `/api/v1/me` returns the documented 401 error envelope.
- Worker image: ARQ starts, writes its heartbeat, and
  `python -m sekira_worker.healthcheck` succeeds.
- Web image: static server returns 200 for `/` and SPA fallback for `/login`.
- Sandbox-runner image: `/healthz` returns 200 under read-only rootfs,
  `cap-drop ALL`, `no-new-privileges`, UID 65532.
- OpenBao image: dev entrypoint starts, unseals, and exposes KV v2 at `kv/`.
- MinIO image: health endpoint live and bucket created.
- Caddyfile and OTel collector config validate.
- Full compose stack (`sekira-phase0` project on alternate host ports): all ten
  services reached healthy/running state, `/api/v1/health/ready` returned 200
  through Caddy, TOTP login issued an HttpOnly/SameSite=Lax/Secure cookie,
  cross-origin logout returned `csrf_origin_denied`, and a published
  `system.killswitch` event was delivered live over Caddy SSE and replayed with
  `Last-Event-ID`.
- `npx playwright test --list` discovers the two configured specs; Chromium
  binaries were not installed in the audit environment, so browser execution is
  left for CI/operator verification.

## Follow-ups for Phase 1

- Add `engagements`, `companies`, `target_assets`, and `scope_rules` tables and
  validate engagement existence/authorization on streams.
- Introduce per-engagement access checks for SSE `/me/stream` notifications.
- Wire OpenBao-backed `secret_refs` into LLM profile runtime resolution and
  replace the dev OpenBao compose service with the production unseal flow.
- Add audit logging for login, session, and user-management events when the
  Phase 2 append-only audit table lands.