# ADR-0001: Modular Monolith with Vertical Slices and Plugin Registry

- Status: Accepted
- Date: 2026-12-22
- Context: SEKIRA backend refactor (frontend excluded)

## Context

The API backend previously kept services and routes as flat files under
`sekira/` and `sekira/api/routes/`, with one large `api/schemas.py`. This made
feature boundaries, endpoint additions, and schema ownership hard to discover.
Transport and authorization helpers were also duplicated across route modules.

## Decision

1. Adopt a **modular monolith** with one **vertical slice** per feature.
   Each feature is a package `sekira/<feature>/` containing:
   - `__init__.py`: service/domain logic (legacy service import paths remain valid),
   - `routes.py`: feature HTTP handlers,
   - `schemas.py`: feature Pydantic request/response models,
   - `plugin.py`: `ModulePlugin` declaration containing the feature router(s).
2. Add `sekira/plugins.py` (plugin contract + registry) and
   `sekira/bootstrap.py` (static built-in plugin list). `api/router.py` mounts
   the platform health router first and then every registered plugin router.
3. Move API schemas into `sekira/<feature>/schemas.py`. Keep
   `sekira/api/schemas.py` as a **re-export facade** so existing public imports
   continue working without duplicating model definitions.
4. Keep the health route at `sekira/api/routes/health.py` as a platform route
   that readiness tests can monkeypatch.
5. Consolidate meaningfully duplicated helpers (rule of three): `client_ip`,
   `require_admin`, and `visible_engagement_ids` into `api/routing_helpers.py`
   and `access.py`.
6. Remove proven dead code (`FINGERPRINT_FIELDS`, `revoke_session`,
   `session_scope`, `fetch_event`, `decode_notification`,
   `objective_tactic_default`, `MAX_STEP_OUTPUT_CHARS`, unused readiness
   schemas) and ensure no experiment files or secrets remain in the repository.

## Consequences

- Positive: clear feature boundaries; route/schema/service live together;
  plugins are registered explicitly (no filesystem magic); legacy service and
  schema imports stay compatible.
- Negative: more files due to vertical slices and the schema facade. This is
  accepted because each file has a real responsibility (KISS/YAGNI).
- No HTTP contract or SSE event format changes were made by this ADR.
  A later decision (ADR-0005) intentionally changes the C2 API to real
  approval-gated actions.
