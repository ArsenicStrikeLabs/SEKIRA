# Phase 5 — Report & Hardening: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 5 · **Last verified:** 2026-12-21

Record status: **complete**

Date: 2026-12-21
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/).

This note records how each Phase 5 roadmap requirement is implemented, the
hardening decisions made to keep the new surfaces consistent and testable, and
the verification performed. Integration decisions are recorded in
[ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md).

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Markdown, WeasyPrint PDF, and JSON reports with redaction | Migration `0011_phase5_reports` adds immutable `reports` metadata; `sekira.reports` builds one redacted context from engagement/scope/objective/finding/graph/kill-chain/ATT&CK/artifact services, renders Markdown/Jinja2 HTML→WeasyPrint PDF/JSON, stores artifacts through `sekira.artifacts`, publishes `report.ready`, and audits generation; REST `GET/POST /engagements/{id}/reports`, `GET /reports/{id}`, `GET /reports/{id}/download`; SPA `/engagements/$engagementId/reports` | `test_phase5.py::test_phase5_reports_formats_redaction_rbac_and_events`, `test_phase5.py::test_phase5_report_render_and_html_escaping`, web Phase 5 API/page tests |
| Audit archive export to hash-verified object-store artifacts | `sekira.audit.export_audit_archive` locks audit append ordering, verifies the global chain, fails closed on tampering, and writes engagement JSONL artifact bytes; `POST /engagements/{id}/audit-logs/archive` requires admin/auditor and audits `audit.archive` | `test_phase5.py::test_phase5_audit_archive_verifies_chain_and_fails_closed` |
| gVisor isolation tests, escape tests, scope guard tests, prompt-injection evaluation | Sandbox command construction regression asserts `runsc`, read-only root, dropped caps, no-new-privileges, seccomp/AppArmor, non-root user, isolated network, and no host mounts; path/cwd escape checks; deny-wins/default-deny/blocked metadata scope tests; plan/tool-argument validation and untrusted tool result labeling; budget-guard unit checks | `test_phase5.py::test_phase5_sandbox_and_scope_escape_regressions`, `test_phase5.py::test_phase5_budget_guard_and_plan_validation` |
| Budget guard, rate limit, OpenTelemetry, Prometheus, Grafana, and Loki | BudgetGuard/API/shell rate limits existing + Phase 5 tests; `sekira.observability` adds OTel SDK tracing for API spans and worker runs, Prometheus registry counters/histograms, and authenticated `/metrics`; compose adds digest-pinned `prometheus`, `grafana`, `loki` on `control`, provisioned datasources/dashboard, collector Prometheus/Loki exporters | `test_phase5.py::test_phase5_metrics_endpoint_and_tracing`, `test_deploy_hardening.py::test_every_service_has_runtime_hardening`, `test_phase5.py::test_phase5_deployment_observability_and_backup_assets` |
| Backup and restore for PostgreSQL, the object store, and OpenBao | `deploy/backup/backup.sh` dumps PostgreSQL and exports SeaweedFS/OpenBao volumes around quiesced services with `SHA256SUMS`; `restore.sh` verifies checksums, restores all three, and restarts on EXIT; `make backup`/`make restore`; deployment docs | `test_phase5.py::test_phase5_deployment_observability_and_backup_assets`, `make validate-deploy` |
| Security checklist in `security.md` satisfied | Checklist updated with report redaction, audit archive, authenticated metrics, internal observability, and backup/restore evidence plus the existing auth/RBAC, sandbox, scope, C2 network, kill-switch, and audit-chain controls | backend Phase 0–5 tests, web tests/build, docs check |

## Audit hardening

- **Redaction and markup:** report context is redacted once before rendering;
  HTML/PDF templates autoescape evidence markup; JSON reports cannot bypass
  redaction. Audit archive rows were already redacted at append time.
- **RBAC:** report generation requires engagement write; reads/downloads require
  engagement read; audit archives require global admin/auditor; `/metrics`
  requires the configured bearer token or an admin/auditor session.
- **Fail-closed integrity:** report downloads verify artifact SHA-256; PDF
  rendering failures return `report_render_failed` without leaving metadata;
  audit archive export verifies the global chain before writing and returns
  `409` on tampering.
- **Isolation:** sandbox containers retain rootless `runsc`, read-only root,
  `--cap-drop=ALL`, `no-new-privileges`, non-root UID, seccomp/AppArmor,
  internal network, and no host control-plane mounts; observability services are
  internal-only and hardened like other compose services.
- **Observability safety:** traces record method/path/route/status only (no
  query strings or headers); metric labels are bounded route templates/tool
  names; Grafana provisioning/dashboard are read-only mounts.
- **Backup safety:** restore validates `SHA256SUMS` before touching state;
  stateful services are quiesced during snapshot/restore and restarted through
  an EXIT trap.

## Verification evidence

Commands run from the repository root with PostgreSQL 16 for backend tests:

```text
uv run pytest -q                                    # 128 passed
uv run ruff check apps packages conftest.py         # pass
uv run ruff format --check apps packages conftest.py  # pass
uv run mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
uv run pip-audit                                    # no known vulnerabilities
npm --prefix apps/web run typecheck                 # pass
npm --prefix apps/web test                          # 36 passed
npm --prefix apps/web run build                     # pass
PLAYWRIGHT_BASE_URL=... npm --prefix apps/web run test:e2e  # 4 passed
make docs-check                                     # pass
make validate-deploy                                # pass
```

## Known deviations

See [ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md): synchronous
reports, shared redacted context and artifact storage, authenticated internal
metrics/observability, and Podman-volume backup/restore. Traces use the collector
debug exporter in v1; a dedicated trace backend remains post-v1.
