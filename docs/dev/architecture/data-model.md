# PostgreSQL Data Model

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

PostgreSQL 16 is the only source of truth. Redis 7 is only the ARQ queue and
cache. The S3-compatible object store stores artifacts. OpenBao stores secrets.

This document covers the implemented v1 schema in migrations `0001`–`0011`.

## Schema Principles

Principles for the target v1 schema; implemented tables follow them where the
feature exists:

- Every operational table has an `engagement_id` and an index.
- Secrets are not stored in plaintext. The `api_key_ref` and `secret_ref` columns
  contain OpenBao KV v2 paths.
- The `events`, `logs`, `traffic_records`, and `audit_logs` tables are
  append-only and partitioned by month.
- Large evidence is stored in the S3-compatible object store. The database stores metadata, hashes, and
  `artifact_id`.
- `audit_logs` uses a hash chain with `prev_hash` and `hash`. Triggers reject
  UPDATE and DELETE.
- The graph is stored in relational tables. Path queries use bounded cycle-free
  traversal in `sekira.graph` (see the Audit Follow-up notes below).
- Search uses `tsvector` and `pg_trgm`. PostgreSQL acts as the search store.

## Identity & Access (Current)

```sql
users(id, email UNIQUE, password_hash, totp_secret_enc, is_active, created_at)
roles(id, name)                       -- admin | operator | viewer | auditor
user_roles(user_id, role_id)
sessions(id, user_id, token_hash, expires_at, ip, user_agent)
secret_refs(id, name UNIQUE, openbao_path, created_at)
```

## Engagement, Scope, and Objective (Current)

`finding_id` on `objectives` is a nullable FK to `findings` (Phase 3), and
`c2_session_id` is a nullable FK to `c2_sessions` (Phase 2). `engagements`
also stores the kill-switch latch (`kill_switched_at`, `kill_switched_by`).

```sql
engagements(id, name, client_name, status, starts_at, ends_at,
            roe_artifact_id, created_by, settings JSONB, created_at, updated_at)
companies(id, engagement_id, name, notes)
target_assets(id, engagement_id, company_id, kind, value,
              discovered_at, tested_at, status, metadata JSONB)
scope_rules(id, engagement_id, action, target_pattern,
            ports, protocols, note)  -- action: allow | deny
objectives(id, engagement_id, company_id, finding_id, c2_session_id,
           title, description, target_stage, attack_tactic,
           attack_technique, success_criteria JSONB, constraints JSONB,
           risk_level, status, created_by)
```

`target_stage` uses the kill-chain stage enum:
`reconnaissance`, `resource_development`, `initial_access`, `execution`,
`persistence`, `privilege_escalation`, `defense_evasion`, `credential_access`,
`discovery`, `lateral_movement`, `collection`, `command_and_control`,
`exfiltration`, `impact`.

## Kill Chain & ATT&CK (Current — Phase 4)

`attack_techniques` is seeded from the bundled ATT&CK catalog.
`killchain_events` persists every objective stage transition; `stage` equals
`to_stage` and is indexed for per-stage coverage queries. `sekira_app` has
`SELECT, INSERT` only on `killchain_events`.

```sql
attack_techniques(id, tactic, technique, name, parent_id, url)
killchain_events(id UUID, engagement_id, run_id, objective_id, stage,
                 from_stage, to_stage, tactic, technique, status,
                 evidence JSONB, created_at)
```

`status` uses the values `planned`, `running`, `succeeded`, `failed`,
`skipped`, `blocked`. Database checks enforce `stage = to_stage`, tactic and
technique formats, and a 16,000-byte evidence bound; append-only triggers reject
UPDATE/DELETE/TRUNCATE while `sekira_app` receives only `SELECT, INSERT`.

## LLM, Agent, and Chat (Current)

`llm_profiles`, `llm_calls`, `agent_runs`, `agent_messages`, and `tool_calls`
are **(Current)**. `agent_threads` and `agent_chat_messages` are **(Current —
Phase 3)**. `agent_runs.thread_id` and `agent_runs.playbook_run_id` are
nullable FKs added in migration `0007`.

```sql
llm_profiles(id, engagement_id, name, model, base_url, api_key_ref,
             params JSONB, fallback JSONB, roles JSONB, is_default,
             created_by, created_at, updated_at)
llm_calls(id, engagement_id, run_id, profile_id, model, provider,
          role, request_tokens, response_tokens, cache_tokens, cost_usd,
          latency_ms, first_token_ms, status, error, is_fallback, attempt,
          created_at)
agent_threads(id, engagement_id, title, created_by, created_at, updated_at)
agent_chat_messages(id BIGSERIAL, thread_id, role, content, tool_call_id,
                    token_count, created_at)
agent_runs(id, engagement_id, objective_id, thread_id, playbook_run_id,
           status, stage, budget JSONB, usage JSONB, error, started_at,
           ended_at, created_at, updated_at)
agent_messages(id, run_id, role, content, tool_call_id, token_count,
               created_at)
tool_calls(id, engagement_id, run_id, tool_name, source, arguments JSONB,
           result_summary, status, started_at, ended_at)
```

`source` uses the values `internal`, `mcp`, `shell`, `c2`, `skill`,
`playbook`, `artifact`, and `traffic`. `agent_chat_messages.role` uses
`system`, `user`, `assistant`, and `tool`.

## Skill, Playbook, and Approval (Current — Phase 3)

```sql
skills(id, slug UNIQUE, name, description, risk_level, tags JSONB,
       created_by, created_at, updated_at)
skill_versions(id, skill_id, version, manifest JSONB, content,
               checksum, created_at)          -- unique (skill_id, version)
playbooks(id, slug UNIQUE, name, description, version, definition JSONB,
          created_by, created_at, updated_at)
playbook_runs(id, engagement_id, playbook_id, objective_id, status,
              inputs JSONB, outputs JSONB, definition JSONB, error,
              created_by, started_at, ended_at, created_at, updated_at)
playbook_steps(id, playbook_run_id, step_key, status, attempt,
               stage, attack_technique, output JSONB, approval_id,
               error, started_at, ended_at, created_at, updated_at)
approvals(id, engagement_id, subject_type, subject_id, action, target,
          arguments JSONB, rationale, impact, risk_level, status,
          fingerprint, requested_by, requested_by_actor, decided_by,
          decided_at, consumed_at, expires_at, reason,
          created_at, updated_at)
```

`skill_versions` rows are immutable and carry a deterministic SHA-256
checksum. `playbook_steps.status` uses `pending`, `running`,
`waiting_approval`, `succeeded`, `failed`, `cancelled`, and `skipped`;
`playbook_runs.status` uses `pending`, `running`, `waiting_approval`,
`succeeded`, `failed`, and `cancelled`. `approvals.status` uses `pending`,
`approved`, `denied`, `expired`, `cancelled`, and `consumed`; `fingerprint` is a SHA-256 over
the action scope (subject/action/redacted target/redacted arguments), a unique
partial index enforces one pending fingerprint per engagement, and `consumed_at`
plus the `consumed` status enforce single-use approval semantics. `playbook_runs.definition`
snapshots the validated playbook document used at run start so later playbook
replacements cannot change an in-flight approval gate.

## MCP, Shell, and C2 (Current — Phase 2)

```sql
mcp_servers(id, engagement_id, name, transport, config JSONB, image,
            status, last_health_at, created_by, created_at, updated_at)
mcp_tool_permissions(mcp_server_id, tool_name, permissions JSONB,
                     requires_approval, target_allowlist JSONB)
shell_sessions(id, engagement_id, run_id, c2_session_id, container_id,
               mode, status, created_by, started_at, ended_at,
               created_at, updated_at)
command_logs(id, engagement_id, shell_session_id, run_id, actor_type,
             actor_id, command, cwd, exit_code, duration_ms,
             stdout, stderr, stdout_artifact_id, stderr_artifact_id,
             redacted, created_at)
c2_sessions(id, engagement_id, target_asset_id, protocol, status,
            last_checkin_at, metadata JSONB, created_by, created_at,
            updated_at)
c2_events(id, c2_session_id, kind, payload JSONB, created_at)
```

`c2_sessions.status` uses `listening`, `checked_in`, `shell_open`, `stopped`,
and `killed`. `shell_sessions.status` uses `starting`, `active`, `closed`,
`killed`, and `error`; `mode` is `interactive` or `agent`. MCP `transport` is
`stdio` or `streamable_http`, permissions are `read`, `execute`, `network`,
and `write_artifact`, and `config` only holds non-secret values plus
`openbao://kv/sekira/mcp/...` references (resolved at runtime).

`command_logs` stores redacted `stdout`/`stderr` inline in Phase 2; the
`stdout_artifact_id`/`stderr_artifact_id` columns are nullable FKs to
`artifacts` added in migration `0007`. Decisions and denials are in
`audit_logs`; `c2_events` has 90-day retention while `audit_logs` stays
append-only.

## Graph (Current — Phase 4)

```sql
graph_nodes(id UUID, engagement_id, company_id, kind, label, properties JSONB,
            confidence, source, evidence_artifact_id,
            first_seen, last_seen)
graph_edges(id UUID, engagement_id, src_node_id, dst_node_id, kind,
            properties JSONB, confidence, source, evidence_artifact_id,
            first_seen, last_seen)
graph_snapshots(id UUID, engagement_id, reason, stats JSONB, data JSONB,
                created_by, created_at)
```

`properties` contains the natural node identity under `key` plus optional
`killchain_stage`, `attack_tactic`, and `attack_technique`. A unique expression
index on `(engagement_id, kind, (properties->>'key'))` makes node upserts
idempotent; edges are unique on `(engagement_id, src_node_id, dst_node_id,
kind)`. `graph_snapshots.data` stores the serialized nodes/edges payload so
diffs remain stable after later graph mutations; snapshots are capped at 1,000
nodes / 5,000 edges. Database checks enforce minimal per-kind identity
properties on `graph_nodes`. `graph_nodes` and `graph_edges` grant
`SELECT, INSERT, UPDATE, DELETE` to `sekira_app` for runtime cleanup;
`graph_snapshots` and `killchain_events` are `SELECT, INSERT` only with
append-only triggers preventing UPDATE/DELETE/TRUNCATE.

Required indexes:

```sql
CREATE UNIQUE INDEX uq_graph_nodes_natural_key
  ON graph_nodes (engagement_id, kind, (properties->>'key'))
  WHERE properties ? 'key';
CREATE INDEX idx_graph_edges_src ON graph_edges(engagement_id, src_node_id);
CREATE INDEX idx_graph_edges_dst ON graph_edges(engagement_id, dst_node_id);
CREATE INDEX ix_graph_nodes_engagement_kind ON graph_nodes(engagement_id, kind);
```

Details are in [`../design/attack-graph.md`](../design/attack-graph.md).

## Finding, Report, and Artifact (Current — Phase 3/5)

```sql
findings(id, engagement_id, objective_id, company_id, title, severity,
         cvss, status, category, cwe, owasp, killchain_stage,
         attack_tactic, attack_technique, target_asset_id, description,
         impact, remediation, reproduction_steps, evidence JSONB, node_id,
         owner_id, verified_by, verified_at, false_positive_reason,
         created_by, created_at, updated_at)
artifacts(id, engagement_id, sha256, filename, content_type, size_bytes,
          storage_key, created_by, created_at)
reports(id, engagement_id, objective_id, title, format, status,
        artifact_id, template_version, generated_by, created_at)
```

`findings.severity` uses `info`, `low`, `medium`, `high`, and `critical`;
`status` uses `open`, `confirmed`, `false_positive`, `remediated`, and
`closed`. `traffic_records.kind` uses `http`, `https`, `pcap`, `dns`, and
`other`. Confirmed findings require evidence and false positives require a
reason; evidence artifact references must belong to the same engagement.
`artifacts.sha256` is verified on download and bytes live in the S3-compatible
object store under `engagements/{engagement_id}/artifacts/{artifact_id}`.
`reports.format` uses `markdown`, `pdf`, and `json`; generation is synchronous so
persisted reports use `status = 'ready'`. Report bytes are immutable artifacts
linked by `artifact_id`, `template_version` records the shared template version,
and `sekira_app` receives only `SELECT, INSERT` on `reports`.

## Event, Log, Traffic, and Audit (Current)

`events`, `logs`, `traffic_records`, and `audit_logs` are **(Current)**.
`traffic_records` is monthly range-partitioned by `started_at` with composite
primary key `(id, started_at)`, explicit per-month partitions (no default
partition), append-only triggers rejecting `UPDATE`, `DELETE`, and `TRUNCATE`,
and artifact foreign keys for request/response/PCAP evidence. `started_at` is
bounded to the retention/partition window.

```sql
events(id BIGSERIAL, engagement_id, run_id, type, payload JSONB,
       created_at)
logs(id BIGSERIAL, engagement_id, run_id, source, level, message,
     attrs JSONB, created_at)
traffic_records(id BIGSERIAL, engagement_id, run_id, tool_call_id,
                c2_session_id, finding_id, kind, method, host, path,
                status_code, request_size, response_size, duration_ms,
                started_at, request_headers JSONB, response_headers JSONB,
                req_artifact_id, resp_artifact_id, pcap_artifact_id,
                metadata JSONB)          -- PK (id, started_at)
audit_logs(id BIGSERIAL, engagement_id, actor_type, actor_id, action,
           subject_type, subject_id, attrs JSONB, ip, created_at,
           prev_hash, hash)
audit_chain_state(id=1, last_id, row_count, head_hash, updated_at)
```

`audit_chain_state` is a singleton anchor updated in the same transaction as
each audit append; verification compares the replayed tail against it so tail
deletion or full-table truncation is detected.

`events.id` is used as the `Last-Event-ID` for SSE replay.

## Statistics Rollup (Current)

```sql
metrics_daily(id, day, engagement_id, company_id, profile_id, model,
              stage, tactic, technique, llm_calls, input_tokens,
              output_tokens, cost_usd, findings_open, findings_new,
              findings_closed, assets_in_scope, assets_tested,
              UNIQUE NULLS NOT DISTINCT (day, engagement_id, company_id,
              profile_id, model, stage, tactic, technique))
```

## Key Queries

### Attack Path (Current — Phase 4)

The audit follow-up replaced the unbounded recursive CTE with bounded
cycle-free traversal in `sekira.graph.find_paths`:

1. Load engagement nodes/edges and filter out nodes outside the requested
   `company_id` or failing current scope evaluation (all target-like properties
   are checked).
2. Traverse from an explicit start node or all `entry_point` nodes to
   `objective` nodes with cycle prevention, `depth <= max_depth` (edge count,
   default/hard maximum 10), at most 20,000 explorations, and at most 500
   candidate paths.
3. Score `min(edge.confidence) * product(node.weight) * objective_weight`, sort
   by score/depth, and return at most 100 paths.

### Company Coverage (Current)

```sql
SELECT c.id, c.name,
       COUNT(t.id) AS total_assets,
       COUNT(t.id) FILTER (WHERE t.tested_at IS NOT NULL) AS tested_assets,
       ROUND(100.0 * COUNT(t.id) FILTER (WHERE t.tested_at IS NOT NULL)
             / NULLIF(COUNT(t.id), 0), 1) AS coverage_pct
FROM companies c
LEFT JOIN target_assets t ON t.company_id = c.id
WHERE c.engagement_id = :engagement_id
GROUP BY c.id, c.name;
```

### ATT&CK Coverage (Current — Phase 4)

```sql
SELECT at.tactic, at.technique, at.name,
       COUNT(k.id) FILTER (WHERE k.status = 'succeeded') AS succeeded,
       COUNT(k.id) FILTER (WHERE k.status = 'failed') AS failed,
       COUNT(k.id) FILTER (WHERE k.status = 'planned') AS planned
FROM attack_techniques at
LEFT JOIN killchain_events k
  ON k.technique = at.technique
 AND k.engagement_id = :engagement_id
GROUP BY at.tactic, at.technique, at.name
ORDER BY at.tactic, at.technique;
```

### Active C2 Sessions (Current)

```sql
SELECT id, target_asset_id, protocol, status, last_checkin_at
FROM c2_sessions
WHERE engagement_id = :engagement_id
  AND status IN ('checked_in', 'shell_open')
ORDER BY last_checkin_at DESC;
```

## Retention & Operations

Current (Phase 0–2):

- `events`: expired monthly partitions are dropped by maintenance (30-day
  retention window).
- `logs`: 90-day retention, monthly partitions.
- `c2_events`: 90-day retention maintenance (`SEKIRA_C2_EVENT_RETENTION_DAYS`),
  also deleted with the engagement.
- `audit_logs`: append-only hash chain; hourly maintenance verifies the chain
  and reports rows past `SEKIRA_AUDIT_RETENTION_DAYS` without mutating the
  immutable chain. Admins/auditors can export an engagement projection as
  hash-verified JSONL through `POST /engagements/{id}/audit-logs/archive`.
- Backups: `deploy/backup/backup.sh` takes a PostgreSQL custom-format dump plus
  checksummed object-store/OpenBao volume archives; `restore.sh` verifies
  checksums and restores all three. See `deploy/README.md`.

Current (Phase 3):

- `traffic_records`: monthly partitions maintained by
  `sekira_ensure_traffic_partition_for`/`sekira_ensure_traffic_partitions` and
  `sekira_drop_expired_traffic_partitions`;
  expired partitions past `SEKIRA_TRAFFIC_RETENTION_DAYS` (default 90) are
  dropped whole while retained rows stay append-only. PCAP/evidence artifacts
  follow the engagement retention policy.
- `artifacts`: metadata rows are immutable; object-store bytes are verified by
  SHA-256 on download and object-store failures return `503`.

Operational policy:

- Keep encrypted host volumes; secrets remain in OpenBao.
- Run the backup script on a schedule and perform a restore drill monthly.
- `events`/`logs` remain bounded by their partition retention; audit archives
  are operator-initiated exported artifacts rather than mutable event rows.