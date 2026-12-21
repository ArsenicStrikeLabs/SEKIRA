# ADR 0005 — Phase 5 Report & Hardening Implementation Notes

> **Status:** Accepted · **Audience:** Developer · **Phase:** 5 · **Last verified:** 2026-12-21

## Context

Phase 5 adds engagement reports, audit archive export, observability, and
backup/restore hardening to an already-complete control plane and execution
plane. The fixed stack requires Markdown/PDF/JSON reports (WeasyPrint + Jinja2),
Recharts, OpenTelemetry, Prometheus, Grafana, Loki, and single-node self-hosted
operation. Implementation choices needed to stay simple, avoid new state
duplication, and keep security boundaries intact.

## Decisions

1. **Synchronous, data-driven reports.** `POST /engagements/{id}/reports`
   builds one redacted report context from existing services (engagement,
   scope, objectives, findings, graph/paths, kill-chain/ATT&CK, coverage,
   artifacts), renders it in the requested format, stores the bytes through the
   existing artifact service, and writes an immutable `reports` metadata row.
   This avoids a new job queue contract, keeps report bytes in the same
   SHA-256-verified artifact path as evidence, and keeps one context as the
   single source of truth for every format.
2. **Report templates.** Jinja2 `SandboxedEnvironment` renders Markdown and
   HTML; HTML autoescapes evidence markup before WeasyPrint converts it to PDF.
   PDF rendering is API-side and its container installs the Debian Pango/
   HarfBuzz/JPEG/OpenJPEG runtime libraries required by WeasyPrint 70.0. The
   implementation pins WeasyPrint 70.0 instead of the originally listed 63.x
   line because `pip-audit` reports known vulnerabilities in 63.1 with fixes
   only in 68/70; this advances the fixed-stack minor version for security.
3. **Redaction at the context boundary.** The complete report context passes
   through `sekira.redaction.redact_data` and JSON validation before any format
   rendering, so JSON reports cannot bypass redaction. Report generation and
   download are audited and publish/observe `report.ready`.
4. **Audit archives are artifacts.** `POST /engagements/{id}/audit-logs/archive`
   verifies the global audit hash chain under the audit append lock and fails
   closed with `409 audit_chain_invalid` before storing a JSONL projection with
   each row's chain hashes. It reuses artifact storage rather than adding a new
   archive table.
5. **Authenticated metrics and no host-published observability ports.**
   `/metrics` requires `Authorization: Bearer $SEKIRA_METRICS_TOKEN` or an
   admin/auditor session. Prometheus, Grafana, and Loki run only on the internal
   `control` network; images are digest-pinned and container-hardening settings
   match every other service. The OTel collector exports metrics on `:8889` for
   Prometheus and pushes logs to Loki; traces remain on the collector debug
   exporter for v1.
6. **Backup/restore uses existing single-node primitives.** PostgreSQL is
   backed up with `pg_dump --format=custom`; SeaweedFS and OpenBao volumes are
   exported/imported with rootless Podman volume commands while stateful
   services are quiesced. `SHA256SUMS` is verified before restore and services
   are restarted through EXIT traps.

## Consequences

- Report generation is bounded and synchronous; large engagements still rely on
  the existing API list bounds (500 items) and `SEKIRA_REPORT_MAX_BYTES`.
- No schema change outside the new `reports` table and no new queue/worker
  contract is required.
- Observability data is authenticated/internal by default; operators access
  Grafana through a tunnel or port-forward rather than a new public route.
- Backups require the compose stack's Podman volume names and briefly interrupt
  API/worker/objectstore/OpenBao availability during a backup or restore.
- The Phase 5 security checklist is satisfied with explicit regression tests
  for isolation, scope, redaction, audit tamper detection, and budget limits.
