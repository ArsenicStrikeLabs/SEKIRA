# Phase 3 — Chat, Skill, Playbook & Traffic: Implementation & Audit

> **Status:** Historical · **Audience:** Developer · **Phase:** 3 · **Last verified:** 2026-12-21

Record status: **complete**

Date: 2026-12-21
Scope source: [`docs/dev/architecture/roadmap.md`](../architecture/roadmap.md)

> This is a dated implementation/audit record, not a live contract. Current
> behavior is documented under [`../architecture/`](../architecture/).

This note records how each Phase 3 roadmap requirement is implemented, the
audit decisions made to keep the new surfaces fail-closed and testable, and the
verification performed. Integration deviations are recorded in
[ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md).

## Requirement matrix

| Roadmap requirement | Implementation | Verification |
| --- | --- | --- |
| Agent chat: threads, messages, tool calls, approvals, and objective intake | Migration `0007_phase3_chat_skill_playbook` creates `agent_threads`, `agent_chat_messages`, and `approvals`; `sekira.chat` persists engagement-scoped threads/messages with secret redaction, bounded API history, validated tool-call references, and `agent.chat.message` SSE; agent runs can link `thread_id` and mirror assistant/tool transcript entries into the thread. `sekira.approvals` provides fingerprinted, deduplicated, TTL-bounded, row-locked single-use approvals with audited decisions and `approval.requested`/`approval.decided` SSE; REST endpoints under `/engagements/{id}/threads`, `/threads/{id}/messages`, `/engagements/{id}/approvals`, `/approvals/{id}/decide`; SPA `/engagements/$engagementId/chat` combines threads/messages, approval queue, and findings. Natural-language objective intake from chat and full run-to-thread tool-call rendering remain out of scope per ADR 0003. | `test_phase3.py::test_phase3_chat_skills_findings_and_events`, `test_phase3.py::test_phase3_approval_shell_and_mcp_flow`, `test_phase3_audit.py::test_phase3_audit_chat_roles_history_and_run_link` |
| Skill loader + versioning with stage and ATT&CK metadata | Tables `skills` and `skill_versions`; `sekira.skills` validates slugs/versions/manifests, stores immutable versions with deterministic SHA-256 checksums, and never rewrites prior versions; endpoints `GET/POST /skills`, `GET /skills/{id}`, `GET/POST /skills/{id}/versions`; `skill.load` agent tool; SPA `/skills` | `test_phase3.py::test_phase3_chat_skills_findings_and_events`, `test_phase3.py::test_phase3_agent_tools_and_rbac` |
| YAML playbook engine with approval gates and kill-chain transitions | Tables `playbooks`, `playbook_runs`, `playbook_steps`; `sekira.playbooks` parses YAML via `safe_load`, validates the step DAG (unique IDs, dependency existence, cycle detection, bounded steps, allowed internal actions, success-criteria syntax, stage/ATT&CK metadata), resolves input templates and restricted success criteria, snapshots each run definition, redacts inputs/outputs, runs internal actions (`noop`, `create_finding`, `request_approval`) and `skill:<slug>` guidance, pauses on `approval_gate`/approval decisions, and publishes `playbook.run.updated`/`playbook.step.updated`; expiry/denial fails the run and skips dependents; `killchain.transition` tool validates stage/technique and publishes `killchain.updated`; endpoints `GET/POST /playbooks`, `POST /engagements/{id}/playbooks/{slug}/run` (execution prerequisites + kill switch), `GET /engagements/{id}/playbook-runs`, `GET /playbook-runs/{id}`, `POST /playbook-runs/{id}/resume`, `POST /playbook-runs/{id}/cancel`; SPA `/playbooks` and `/engagements/$engagementId/runs` | `test_phase3.py::test_phase3_playbooks_validation_gates_and_skills`, `test_phase3_audit.py::test_phase3_audit_playbook_validation_snapshot_and_gates` |
| Finding CRUD + S3-compatible object-store evidence artifacts | Tables `findings`, `artifacts`; `sekira.findings` validates severity/status/CVSS/ATT&CK metadata on create and update, redacts evidence/narrative text, requires evidence for `confirmed` and a reason for `false_positive` in every final state, validates owner membership and artifact/objective/company/target ownership, supports deletion, and publishes `finding.updated`; `sekira.artifacts` implements `ObjectStore` with S3-compatible boto3 SigV4 (`S3ObjectStore`) and test-only `InMemoryObjectStore` (rejected in production), bounded base64 uploads, filename/content-type validation, injection-safe/UTF-8 download names, SHA-256 metadata and download verification; endpoints `GET/POST /engagements/{id}/findings`, `GET/PATCH/DELETE /findings/{id}`, `GET/POST /engagements/{id}/artifacts`, `GET /artifacts/{id}`, `GET /artifacts/{id}/download` (audited); agent tools `finding.create`, `finding.update`, `artifact.store`; SPA findings panel and evidence upload/download | `test_phase3.py::test_phase3_chat_skills_findings_and_events`, `test_phase3_audit.py::test_phase3_audit_finding_rules_owner_and_delete`, `test_phase3_audit.py::test_phase3_audit_artifacts_config_and_skill_manifest` |
| Traffic records, viewer, and live SSE (capture adapters deployment-side per ADR 0003) | Monthly range-partitioned append-only `traffic_records` table (PK `(id, started_at)`) with explicit per-month partitions (no default partition), bounded `started_at`, `sekira_ensure_traffic_partition_for`/`sekira_drop_expired_traffic_partitions`, append-only triggers, database artifact FKs, and 90-day partition retention maintenance; `sekira.traffic` redacts headers/previews/metadata/paths, validates run/tool/C2/finding/artifact engagement ownership, truncates metadata previews, and publishes `traffic.record`; endpoints `GET/POST /engagements/{id}/traffic`, `GET /traffic/{id}`; `traffic.record` agent tool; SPA `/engagements/$engagementId/traffic` with filters, detail panel, correlations, headers/previews, and evidence list | `test_phase3.py::test_phase3_traffic_artifacts_and_append_only`, `test_phase3.py::test_phase3_traffic_partition_retention`, `test_phase3_audit.py::test_phase3_audit_traffic_refs_previews_and_partitions` |
| Approvals integrated with high-impact execution | High-impact shell executables and `requires_approval` MCP tools still fail closed with `403 approval_required`, now opening a deduplicated pending approval and returning `details.approval_id`; retrying with `approval_id` consumes the matching approved record (exact command/server/tool/arguments fingerprint) before execution, and replayed or mismatched approvals are rejected; expired approvals cannot be consumed and stale pending rows are expired on listing | `test_phase3.py::test_phase3_approval_shell_and_mcp_flow`, `test_phase3.py::test_phase3_approval_expiry_and_artifact_limits` |
| Phase 3 agent tools and SPA surfaces | New tools `skill.load`, `playbook.run`, `finding.create`, `finding.update`, `artifact.store`, `traffic.record`, `approval.request`, `killchain.transition`, `objective.update_progress`; `shell.exec`/`mcp.call_tool` accept `approval_id`; `ToolContext` carries the object store; SPA routes `/skills`, `/playbooks`, `/engagements/$engagementId/chat`, `/engagements/$engagementId/runs`, `/engagements/$engagementId/traffic` plus navigation and workspace links | `test_phase3.py::test_phase3_agent_tools_and_rbac`, `npm --prefix apps/web run typecheck`, `npm --prefix apps/web test`, `npm --prefix apps/web run build` |

## Audit hardening

- **Approval binding:** fingerprints hash subject/action/target and redacted
  arguments; single-use consumption marks `consumed_at` and rejects replays,
  expiry, or mismatches with `403 approval_required`; denial requires a reason;
  deciding an approval is engagement-write RBAC and audited.
- **Fail-closed artifact store:** production API/worker settings reject the
  in-memory backend; uploads validate plain filenames (no traversal), content
  types, base64, and configured byte limits; downloads verify SHA-256 and are
  audited; metadata insert failure attempts object cleanup.
- **Traffic immutability and redaction:** append-only triggers block UPDATE,
  DELETE, and TRUNCATE; headers/previews/metadata are redacted and previews are
  truncated before storage/SSE; artifact references must belong to the
  engagement.
- **Playbook validation:** YAML uses `safe_load`; Pydantic forbids unknown
  fields; duplicate/unknown/cyclic dependencies and excess steps are rejected
  with JSON-safe error details; step outputs are sanitized as untrusted data;
  approval-gated steps pause the run and deny/expire fails it.
- **Finding integrity:** confirmed findings require evidence; false positives
  require a reason; evidence is redacted; artifact/objective/company/target
  references are validated against the engagement; ATT&CK metadata is
  validated against the stage→tactic mapping and bundled catalog.
- **Chat/RBAC:** threads and messages are engagement-scoped with read/write
  membership checks, bounded message size, redaction, and audited mutations;
  the global skill library and playbook library mutations require
  operator/admin.
- **Schema/DB hardening:** migration `0007_phase3_chat_skill_playbook` adds
  check constraints, indexes, forward-reference foreign keys
  (`objectives.finding_id`, `agent_runs.thread_id`/`playbook_run_id`,
  `command_logs.stdout_artifact_id`/`stderr_artifact_id`), `sekira_app` grants,
  partition functions, and refreshes `ck_events_type` with the new SSE events.

## Audit follow-up (2026-12-21)

A post-merge Phase 3 audit found and fixed database/service/API/UI gaps. The
follow-up is migration `0008_phase3_audit_fixes` plus service hardening:
runtime `UPDATE` grants for skills/playbooks, unique pending-approval
fingerprints, traffic artifact/tool-call FKs, immutable skill-version triggers,
playbook run definition snapshots, explicit traffic partitions with bounded
timestamps (no default partition), row-locked single-use approvals, approval
target redaction, expiry/denial/cancel run cleanup, execution prerequisites for
playbook runs, stricter playbook/finding/chat/traffic/artifact validation,
production object-store credential validation, bounded list APIs, and hardened
SPA SSE/detail views. Regression coverage lives in
`apps/api/tests/test_phase3_audit.py`.

## Verification evidence

Commands run from the repository root with PostgreSQL 16 for backend tests:

```text
.venv/bin/pytest -q                                 # 111 passed (Phase 3 audit follow-up)
.venv/bin/ruff check apps packages conftest.py      # pass
.venv/bin/ruff format --check apps packages conftest.py  # pass
.venv/bin/mypy apps/api/src apps/worker/src packages/sekira-core/src  # pass
npm --prefix apps/web run typecheck                 # pass
npm --prefix apps/web test                          # 24 passed
npm --prefix apps/web run build                     # pass
make docs-check                                     # pass
```

## Known deviations

See [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md):
traffic capture adapters (mitmproxy/tcpdump) are deployment-side while the
redacted ingestion API/tool/viewer/SSE are implemented; playbooks execute
synchronously with a subset of design features (no conditional branches/retry
loops/ARQ job); chat messages are not auto-answered inline by an LLM and
natural-language objective intake from chat is not implemented; Monaco Editor
is replaced with accessible textareas.
