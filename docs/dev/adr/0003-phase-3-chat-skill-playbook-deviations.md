# ADR 0003 — Phase 3 Chat, Skill, Playbook & Traffic Deviations

> **Status:** Accepted · **Audience:** Developer · **Phase:** 3 · **Last verified:** 2026-12-21

## Context

Phase 3 adds agent chat, human-in-the-loop approvals, immutable skills, a YAML
playbook engine, findings with evidence artifacts, and append-only traffic
records. The target design in [`../design/features-and-modules.md`](../design/features-and-modules.md)
names mitmproxy 11, tcpdump 4.99, Monaco Editor, and worker-driven playbook
execution. This record captures the implementation decisions and deviations so
the live contract stays honest.

## Decisions

1. **Traffic capture ingestion is API/tool-driven; mitmproxy/tcpdump adapters
   are deployment-side.** `sekira.traffic` and `POST /engagements/{id}/traffic`
   (plus the `traffic.record` agent tool) accept already-captured HTTP(S), DNS,
   and PCAP metadata, validate it, redact headers/previews/metadata, and append
   it to the monthly range-partitioned `traffic_records` table. The repository
   does not bundle mitmproxy/tcpdump capture daemons or a PCAP uploader; a
   deployment can feed captures through the authenticated API or sandbox tools.
   Redaction, partitioning, append-only triggers, and 90-day partition
   maintenance are implemented and tested.
2. **Object storage uses boto3 with path-style SigV4.** `sekira.artifacts`
   provides an `ObjectStore` protocol with `S3ObjectStore` (lazy boto3 import,
   path-style addressing, SHA-256 metadata) and `InMemoryObjectStore`.
   `SEKIRA_ARTIFACT_STORE_BACKEND=memory` is rejected by production API and
   worker settings. Artifact uploads are bounded base64 payloads validated for
   filename, content type, and size; downloads verify the stored SHA-256 and
   are RBAC-authorized and audited. `boto3` and `PyYAML` are declared direct API
   dependencies.
3. **Approvals are single-use, fingerprinted, and engagement-scoped.** An
   approval fingerprint hashes `(subject_type, subject_id, action, target,
   redacted arguments)`. Open, unexpired pending approvals for the same
   fingerprint are deduplicated. Decisions require a reason on denial, are
   audited, publish `approval.decided`, and can be consumed once. High-impact
   shell executables and MCP tools marked `requires_approval` still return
   `403 approval_required`, but now also open a pending approval whose ID is
   returned in the error `details.approval_id`; retrying with `approval_id`
   consumes the matching approved record and executes the exact action.
   Deciding a gated playbook step resumes or fails the run in the same
   transaction.
4. **Playbook execution is synchronous in the API/worker process.** The YAML
   step DAG is parsed with `yaml.safe_load`, validated by Pydantic (unique
   steps, dependency existence, cycle detection, bounded step count), and
   executed in dependency order. Supported actions are `internal:noop`,
   `internal:create_finding`, `internal:request_approval`, and `skill:<slug>`
   (which resolves an immutable skill version and records guidance without
   executing it). Approval gates pause runs as `waiting_approval`. Conditional
   branches, step retry loops, and ARQ playbook jobs are not implemented; the
   `retry` and `timeout_seconds` fields are validated but not executed.
5. **Agent chat is a persisted, redacted collaboration surface.** Threads and
   messages are engagement-scoped; message content is redacted before storage
   and `agent.chat.message` SSE delivery, and history is bounded by
   `SEKIRA_CHAT_MAX_HISTORY_MESSAGES`. Messages are not auto-answered inline
   by an LLM; agent output continues to come from agent runs and playbook
   steps, while the SPA adds approvals and findings panels alongside chat.
   Streaming `agent.message.delta` remains unimplemented, and natural-language
   objective intake from chat is not implemented (objectives are still created
   through the API/SPA or C2 session intake).
6. **Skills are a global, operator-managed immutable library.** Versions carry
   a deterministic SHA-256 checksum over manifest and content; prior versions
   are never rewritten. Skill manifests validate known fields (`id`, `name`,
   `version`, `tags`, `allowed_tools`, `risk_level`, `requires_approval`,
   `inputs`, `outputs`, `killchain_stage`, `attack_technique`).
7. **The SPA uses native textareas for YAML/content editing.** Monaco Editor
   is not added in Phase 3; the playbook YAML, skill content, and JSON inputs
   use accessible textareas.
8. **Traffic records are append-only with a composite primary key.** Because
   PostgreSQL partitioned tables require the partition key in the primary key,
   `traffic_records` uses `(id, started_at)` and a `BIGSERIAL` id. Triggers
   reject `UPDATE`, `DELETE`, and `TRUNCATE`; expired monthly partitions are
   dropped by maintenance without mutating retained rows.

## Consequences

- The Phase 3 roadmap item "mitmproxy 11 and tcpdump 4.99 for traffic records,
  viewer, and live SSE" is satisfied at the data/API/redaction/viewer/SSE layer;
  capture daemon packaging is deferred to deployment work.
- Operators can review and decide approvals, inspect findings/evidence, and
  start/cancel playbook runs from the SPA; playbook runs and step statuses
  update live over SSE.
- Any future capture adapter must preserve the same redaction, scope, audit,
  and append-only invariants enforced by the API service layer.
