# PostgreSQL Data Model

PostgreSQL 16 is the only source of truth. Redis 7 is only the ARQ queue and
cache. The S3-compatible object store stores artifacts. OpenBao stores secrets.

## Schema Principles

- Every operational table has an `engagement_id` and an index.
- Secrets are not stored in plaintext. The `api_key_ref` and `secret_ref` columns
  contain OpenBao KV v2 paths.
- The `events`, `logs`, `traffic_records`, and `audit_logs` tables are
  append-only and partitioned by month.
- Large evidence is stored in the S3-compatible object store. The database stores metadata, hashes, and
  `artifact_id`.
- `audit_logs` uses a hash chain with `prev_hash` and `hash`. Triggers reject
  UPDATE and DELETE.
- The graph is stored in relational tables. Path queries use recursive CTEs.
- Search uses `tsvector` and `pg_trgm`. PostgreSQL acts as the search store.

## Identity & Access

```sql
users(id, email UNIQUE, password_hash, totp_secret_enc, is_active, created_at)
roles(id, name)                       -- admin | operator | viewer | auditor
user_roles(user_id, role_id)
sessions(id, user_id, token_hash, expires_at, ip, user_agent)
secret_refs(id, name UNIQUE, openbao_path, created_at)
```

## Engagement, Scope, and Objective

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

## Kill Chain & ATT&CK

```sql
attack_techniques(id, tactic, technique, name, parent_id, url)
killchain_events(id, engagement_id, run_id, objective_id, stage,
                 from_stage, to_stage, tactic, technique, status,
                 evidence JSONB, created_at)
```

`status` uses the values `planned`, `running`, `succeeded`, `failed`,
`skipped`, `blocked`.

## LLM, Agent, and Chat

```sql
llm_profiles(id, engagement_id, name, model, base_url, api_key_ref,
             params JSONB, fallback JSONB, roles JSONB, is_default,
             created_by, created_at, updated_at)
llm_calls(id, engagement_id, run_id, profile_id, model, provider,
          role, request_tokens, response_tokens, cache_tokens, cost_usd,
          latency_ms, first_token_ms, status, error, is_fallback, attempt,
          created_at)
agent_threads(id, engagement_id, title, created_by, created_at)
agent_chat_messages(id, thread_id, role, content, tool_call_id,
                    token_count, created_at)
agent_runs(id, engagement_id, objective_id, thread_id, playbook_run_id,
           status, stage, budget JSONB, usage JSONB, error, started_at,
           ended_at, created_at, updated_at)
agent_messages(id, run_id, role, content, tool_call_id, token_count,
               created_at)
tool_calls(id, engagement_id, run_id, tool_name, source, arguments JSONB,
           result_summary, status, started_at, ended_at)
```

`source` uses the values `internal`, `mcp`, `shell`, and `c2`.

## Skill & Playbook

```sql
skills(id, slug UNIQUE, name, description, risk_level, tags, created_by)
skill_versions(id, skill_id, version, manifest JSONB, content,
               checksum, created_at)
playbooks(id, slug UNIQUE, name, description, version, definition JSONB,
          created_by)
playbook_runs(id, engagement_id, playbook_id, objective_id, status,
              inputs JSONB, outputs JSONB, started_at, ended_at)
playbook_steps(id, playbook_run_id, step_key, status, attempt,
               stage, attack_technique, output JSONB, approval_id,
               started_at, ended_at)
approvals(id, engagement_id, subject_type, subject_id, requested_by,
          status, decided_by, decided_at, reason)
```

## MCP, Shell, and C2

```sql
mcp_servers(id, engagement_id, name, transport, config JSONB, image,
            status, last_health_at)
mcp_tool_permissions(mcp_server_id, tool_name, permissions JSONB,
                     requires_approval)
shell_sessions(id, engagement_id, run_id, c2_session_id, container_id,
               status, created_by, started_at, ended_at)
command_logs(id, engagement_id, shell_session_id, run_id, actor_type,
             actor_id, command, cwd, exit_code, duration_ms,
             stdout_artifact_id, stderr_artifact_id, redacted, created_at)
c2_sessions(id, engagement_id, target_asset_id, protocol, status,
            last_checkin_at, metadata JSONB)
c2_events(id, c2_session_id, kind, payload JSONB, created_at)
```

`c2_sessions.status` uses the values `listening`, `checked_in`, `shell_open`,
`stopped`, and `killed`.

## Graph

```sql
graph_nodes(id, engagement_id, company_id, kind, label, properties JSONB,
            confidence, source, evidence_artifact_id,
            first_seen, last_seen)
graph_edges(id, engagement_id, src_node_id, dst_node_id, kind,
            properties JSONB, confidence, source, evidence_artifact_id,
            first_seen, last_seen)
graph_snapshots(id, engagement_id, created_at, reason, stats JSONB)
```

`properties` contains `killchain_stage` and `attack_technique`. Required
indexes:

```sql
CREATE INDEX idx_graph_edges_src ON graph_edges(engagement_id, src_node_id);
CREATE INDEX idx_graph_edges_dst ON graph_edges(engagement_id, dst_node_id);
CREATE INDEX idx_graph_nodes_kind ON graph_nodes(engagement_id, kind);
```

Details are in [attack-graph.md](attack-graph.md).

## Finding, Report, and Artifact

```sql
findings(id, engagement_id, objective_id, company_id, title, severity,
         cvss, status, category, killchain_stage, attack_tactic,
         attack_technique, target_asset_id, description, impact,
         remediation, evidence JSONB, node_id, created_by, verified_by,
         created_at, updated_at)
reports(id, engagement_id, objective_id, title, format, status,
        artifact_id, template_version, generated_by, created_at)
artifacts(id, engagement_id, sha256, filename, content_type, size_bytes,
          storage_key, created_at)
```

`format` uses the values `markdown`, `pdf`, and `json`.

## Event, Log, Traffic, and Audit

```sql
events(id BIGSERIAL, engagement_id, run_id, type, payload JSONB,
       created_at)
logs(id BIGSERIAL, engagement_id, run_id, source, level, message,
     attrs JSONB, created_at)
traffic_records(id BIGSERIAL, engagement_id, run_id, tool_call_id,
                c2_session_id, kind, method, host, path, status_code,
                request_size, response_size, duration_ms, started_at,
                request_headers JSONB, response_headers JSONB,
                req_artifact_id, resp_artifact_id, pcap_artifact_id,
                metadata JSONB)
audit_logs(id BIGSERIAL, engagement_id, actor_type, actor_id, action,
           subject_type, subject_id, attrs JSONB, ip, created_at,
           prev_hash, hash)
```

`events.id` is used as the `Last-Event-ID` for SSE replay.

## Statistics Rollup

```sql
metrics_daily(id, day, engagement_id, company_id, profile_id, model,
              stage, tactic, technique, llm_calls, input_tokens,
              output_tokens, cost_usd, findings_open, findings_new,
              findings_closed, assets_in_scope, assets_tested,
              UNIQUE NULLS NOT DISTINCT (day, engagement_id, company_id,
              profile_id, model, stage, tactic, technique))
```

## Key Queries

### Attack Path

```sql
WITH RECURSIVE paths AS (
  SELECT e.src_node_id AS start_id,
         e.dst_node_id AS node_id,
         ARRAY[e.src_node_id, e.dst_node_id] AS path,
         0 AS depth,
         e.confidence AS min_conf
  FROM graph_edges e
  WHERE e.engagement_id = :engagement_id
    AND e.src_node_id = :start_node

  UNION ALL

  SELECT p.start_id,
         e.dst_node_id,
         p.path || e.dst_node_id,
         p.depth + 1,
         LEAST(p.min_conf, e.confidence)
  FROM paths p
  JOIN graph_edges e
    ON e.engagement_id = :engagement_id
   AND e.src_node_id = p.node_id
  WHERE NOT e.dst_node_id = ANY(p.path)
    AND p.depth < :max_depth
)
SELECT path, min_conf, depth
FROM paths
WHERE node_id = :objective_node
ORDER BY min_conf DESC, depth ASC
LIMIT 100;
```

### Company Coverage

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

### ATT&CK Coverage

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

### Active C2 Sessions

```sql
SELECT id, target_asset_id, protocol, status, last_checkin_at
FROM c2_sessions
WHERE engagement_id = :engagement_id
  AND status IN ('checked_in', 'shell_open')
ORDER BY last_checkin_at DESC;
```

## Retention & Operations

- `events`: 30-day retention and JSONL archive to the S3-compatible object store.
- `logs`: 90-day retention, monthly partitions.
- `traffic_records`: 90-day metadata retention; PCAP follows the engagement
  policy.
- `audit_logs`: minimum 1-year retention; archive before dropping partitions.
- `c2_events`: 90-day retention, deleted with the engagement.
- Backups: daily `pg_dump` and WAL archiving.
- Encryption: encrypted volumes and secrets in OpenBao.
- A restore test is required every month.