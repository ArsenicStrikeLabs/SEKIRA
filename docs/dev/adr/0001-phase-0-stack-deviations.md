# ADR 0001: Phase 0 stack deviations (object store and backend versions)

> **Status:** Accepted · **Audience:** Developer · **Phase:** 0 · **Last verified:** 2026-12-20

- **Status:** Accepted
- **Date:** 2026-12-19
- **Scope:** Phase 0 — Foundations

## Context

The fixed stack in [`docs/dev/architecture/tech-stack.md`](../architecture/tech-stack.md)
requires MinIO for artifact/evidence storage and originally pinned FastAPI
0.115.x and pytest 8.x. During the Phase 0 audit hardening:

1. The official anonymous MinIO image registries were unavailable in the build
   environment, and the only locally available MinIO image was the deprecated
   `bitnamilegacy/minio` packaging (Broadcom legacy notice).
2. `pip-audit` found known vulnerabilities in the pinned Starlette/FastAPI line
   and pytest 8.x used by the workspace.

The project requires changes to fixed stack components to be recorded through an
ADR before they are adopted.

## Decision

### Object storage: SeaweedFS mini instead of Bitnami Legacy MinIO

Phase 0 compose pins the Apache-2.0 `chrislusf/seaweedfs` image by digest as the
S3-compatible object store. A small entrypoint generates the S3 identity from
`MINIO_ROOT_USER`/`MINIO_ROOT_PASSWORD` environment values, creates the
`sekira-artifacts` bucket, disables the unauthenticated admin UI, and runs
`weed mini`.

- The application boundary remains S3-compatible (`SEKIRA_MINIO_ENDPOINT` is
  retained for configuration compatibility; readiness uses the S3-compatible
  endpoint).
- The container healthcheck verifies a signed S3 request to the bucket.
- The service keeps the compose name `objectstore` and stays on the `control`
  network with no host port exposure.
- A future production deployment may still mirror an official MinIO release
  and update the pinned digest; that replacement will be covered by a follow-up
  ADR or amendment rather than an undocumented swap.

### Backend dependency security updates

The locked Python versions are updated from the vulnerable audit baseline:

| Component | Previous | Updated | Reason |
| --- | --- | --- | --- |
| FastAPI | 0.115.14 | 0.168.3 | Requires a patched Starlette line |
| Starlette | 0.46.2 | 1.11.1 | Fixes multiple `pip-audit` advisories |
| pytest | 8.4.2 | 9.0.3 | Fixes `PYSEC-2026-1845` (dev dependency) |

`sse-starlette` remains on the 2.x line (`>=2.4.1,<4`, currently 2.4.1), which
is compatible with the updated Starlette line. Node dependencies are not
changed by this ADR; the fixed Vitest 3.x dev-only advisories remain a tracked
known deviation until a dedicated Vitest upgrade ADR.

## Consequences

- Phase 0 keeps an S3-compatible object-store contract while removing the
  deprecated Bitnami Legacy MinIO packaging.
- The API, tests, and docs reflect the actual FastAPI/pytest versions in
  `uv.lock`; `make pip-audit` reports no known vulnerabilities.
- The fixed stack documents, Phase 0 implementation matrix, and roadmap now
  reference the object store service and link to this ADR.
- Document locations were reorganized under `docs/dev/` in a later docs
  restructure; the decision itself is unchanged.
- Rollback requires reverting the pinned Python dependencies together with
  `uv.lock` and the object-store image/entrypoint; S3-compatible clients do not
  need application-level changes.
