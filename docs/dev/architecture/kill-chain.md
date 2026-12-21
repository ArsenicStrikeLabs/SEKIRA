# Adaptive Kill Chain, ATT&CK, and Objective-Driven Execution

> **Status:** Current + Planned · **Audience:** Developer · **Phase:** 0–4 current; 5 planned · **Last verified:** 2026-12-21

SEKIRA = **Synthetic Entity for Kill-chain Reasoning & Attack**. SEKIRA's
operating model is not a linear command list. The operator sets the end goal,
then the agent composes an adaptive chain of steps with reference to the MITRE
ATT&CK Matrix.

**Implemented today (Phase 0–4):** the 14 canonical stages and their
stage→tactic mapping, the bundled ATT&CK catalog, objective validation
(stage/tactic/technique, risk, success criteria, constraints), a validated
backward plan plus forward execution with read-only and policy-guarded
shell/MCP/C2 tools, terminal and C2 objective intake, the kill switch, agent
chat threads/messages with approvals, validated skills/playbooks with approval
gates, findings with ATT&CK metadata, persisted `killchain_events`, critical
stage approval gating, the attack graph with attack paths/snapshots/diffs, the
catalog-wide ATT&CK coverage matrix, and the `killchain.transition` tool
emitting `killchain.updated`. Report generation remains planned for Phase 5.

## 1. Kill Chain Stages (Current)

Canonical stages used in the database, graph, and UI:

| Order | Stage | ATT&CK Tactic | Simulation Focus |
| --- | --- | --- | --- |
| 1 | `reconnaissance` | Reconnaissance (TA0043) | Map assets and attack surface within scope |
| 2 | `resource_development` | Resource Development (TA0042) | Prepare playbooks, skills, and simulation tools |
| 3 | `initial_access` | Initial Access (TA0001) | Gain the first entry point |
| 4 | `execution` | Execution (TA0002) | Execute actions on the simulated target |
| 5 | `persistence` | Persistence (TA0003) | Simulate persistence on a lab/dummy target |
| 6 | `privilege_escalation` | Privilege Escalation (TA0004) | Simulated privilege escalation |
| 7 | `defense_evasion` | Defense Evasion (TA0005) | Visibility and controlled evasion testing |
| 8 | `credential_access` | Credential Access (TA0006) | Simulated credential access |
| 9 | `discovery` | Discovery (TA0007) | Enumerate hosts, accounts, and services |
| 10 | `lateral_movement` | Lateral Movement (TA0008) | Move between hosts within scope |
| 11 | `collection` | Collection (TA0009) | Collect dummy data |
| 12 | `command_and_control` | Command and Control (TA0011) | Simulated C2 channel |
| 13 | `exfiltration` | Exfiltration (TA0010) | Exfiltrate dummy data to a lab destination |
| 14 | `impact` | Impact (TA0040) | Controlled impact simulation on a dummy target |

Each stage defines entry evidence (`entry_evidence`), success criteria
(`success_criteria`), and preconditions (`preconditions`). The `impact` and
`exfiltration` stages only run in isolated labs with dummy data and explicit
approval.

## 2. Adaptive, Not Linear (Current — Phase 4)

`killchain_events` persists each objective transition with from/to stage,
tactic, technique, status, run/objective references, and redacted evidence.
The event history makes the following shapes observable even though the
planner still proposes the route:

- **Skip**: the stage is irrelevant to the objective, e.g., an objective that
  stops at `execution`.
- **Loop**: return to `discovery` after finding a new host.
- **Branch**: two parallel access paths toward the same objective, represented
  as separate graph paths.
- **Replan**: switch techniques when evidence fails or approval is denied.
- **Rollback**: cancel a simulation step that is no longer relevant.

Transition rules:

1. The destination stage and optional technique must validate against the
   canonical stage→tactic mapping and bundled ATT&CK catalog.
2. Every transition—agent tool, operator
   `POST /engagements/{id}/killchain/transition`, or `PATCH /objectives/{id}`
   stage change—writes `killchain_events` and an SSE event `killchain.updated`;
   the objective graph node is refreshed in the same transaction.
3. `persistence`, `exfiltration`, and `impact` require an approved, unexpired,
   single-use approval bound to the exact objective/from/to/technique scope
   (including through objective PATCH).
4. The scope guard validates all target-like properties on graph nodes/edges
   and execution targets at every step, including steps proposed by the
   planner; graph paths exclude out-of-scope and other-company nodes.

## 3. Objective as the Final Step (Current)

The operator provides an objective as the outcome to prove, not as a command
list. Objectives can be created through the API/SPA objective page or from a
C2 session and executed through the planner–executor loop; playbooks and the
`killchain.transition`/`objective.update_progress` tools advance stages and
report progress. Example objectives:

- "Prove read access to dummy data in application X without modifying data."
- "Prove that host Y in subnet Z is reachable from entry point W."
- "Prove that a simulated C2 session can maintain access for 10 minutes in the
  lab."

Objective fields:

```yaml
title: "Validate read access to dummy data"
engagement_id: "..."
scope:
  company_id: "..."
  target_asset_ids: ["..."]
target_stage: collection          # final kill-chain stage
attack_tactic: TA0009             # ATT&CK tactic
success_criteria:
  - "evidence.read_confirmed == true"
  - "data_modified == false"
constraints:
  - "no state changes"
  - "no real data exfiltration"
risk_level: high
```

### Objective-Driven Flow

> Phases 1–4 implement objective intake via the API/SPA and C2 sessions,
> backward planning, forward execution with read-only and policy-guarded tools,
> chat/approval/finding/playbook surfaces, graph nodes/paths, and
> terminal-state closure. Report generation shown below remains planned for
> Phase 5; replanning is driven by the planner/executor and recorded as
> kill-chain events rather than a separate autonomous scheduler.

1. **Intake** — the operator writes the objective via agent chat, terminal, the
   objective page, or a simulated C2/backdoor session.
2. **Backward planning** — the planner reads the objective, scope, graph,
   findings, and access sessions. The planner computes prerequisites backward
   from `target_stage` to the current stage.
3. **Task graph** — the planner creates a task DAG with dependencies, risk
   levels, approval gates, ATT&CK techniques, and success criteria.
4. **Forward execution** — the worker runs low-risk tasks, requests approval for
   high-risk tasks, then updates findings, the graph, and the kill chain.
5. **Reflection** — the agent evaluates evidence. If it fails, the planner
   replans or marks the objective `not_achieved`.
6. **Closure** — the objective becomes `achieved`, `partially_achieved`, or
   `not_achieved`; a report is generated from the path and evidence.

Objectives can be scoped to:

- **Engagement** — the main simulation goal.
- **Finding** — prove or deepen a single finding.
- **Access session** — leverage an existing simulated shell/C2 session.

## 4. Operator Execution Surfaces (Current — Phase 2–3)

### 4.1 Agent Chat (Current — Phase 3)

- Persisted engagement-scoped conversation threads and messages with secret
  redaction before storage/SSE (`agent.chat.message`).
- The operator writes messages and objectives; agent output continues to arrive
  from agent runs and playbook steps (messages are not auto-answered inline by
  an LLM).
- Approvals and findings panels sit alongside chat in the SPA; tool calls still
  pass through the policy guard.
- Chat does not grant additional permissions. Permissions still come from RBAC
  and scope.

### 4.2 Terminal (Current — Phase 2)

- Interactive line-oriented PTY bridge in the sandbox (xterm.js + WebSocket
  `/api/v1/sessions/{id}/pty`); attach/detach/resize supported.
- Objective creation from the terminal internal command is deferred; objective
  intake is available through the API/SPA and C2 sessions.
- Operator input passes through the same shell policy/scope guard and audit as
  the agent.
- Command summaries and redacted output are stored in `command_logs`;
  object-store evidence artifacts are available via Phase 3 artifact uploads
  and downloads.

### 4.3 Simulated C2 / Backdoor Session (Current — Phase 2)

- SEKIRA provides a **C2 simulator**, not production malware.
- The simulator consists of `c2_listener` and `implant_simulator` running on
  the engagement sandbox network.
- `c2_sessions` records the engagement, target host, simulation protocol,
  check-in status, last-seen time, and label.
- The operator can **spawn a shell** from an active session. The shell runs in
  the target sandbox container and is recorded in `shell_sessions`.
- An objective can be created directly from a session: "use this session to
  prove access to X".
- Persistence, beacon intervals, and encrypted channels are simulated in the
  lab. No implant is planted on production systems.
- All sessions are stopped by the engagement kill switch.

## 5. ATT&CK Mapping (Current — Phase 4)

Objectives, findings, playbook steps, kill-chain events, and graph nodes carry
validated ATT&CK tactic/technique metadata. `GET /engagements/{id}/attack-matrix`
returns every bundled technique with objective, finding, planned, running,
succeeded, failed, blocked, skipped, and not-tested counts for the operator
matrix.

Every action, finding, playbook step, and graph node carries ATT&CK metadata:

```json
{
  "tactic": "TA0008",
  "technique": "T1021",
  "sub_technique": "T1021.001",
  "procedure": "Simulated remote service within scope",
  "detection_opportunity": "Authentication log on target host"
}
```

Rules:

- One action can map to one primary tactic and multiple techniques.
- Technique IDs are validated against the ATT&CK catalog stored in
  `attack_techniques`.
- The UI displays the ATT&CK matrix with simulation coverage: techniques
  tested, succeeded, failed, and not yet tested.
- Reports include detection opportunities for the blue team.

## 6. Data Integration (Current — Phase 4)

`attack_techniques`, `c2_sessions`/`c2_events` (Phase 2),
`agent_threads`/`agent_chat_messages`/findings/playbooks (Phase 3), and
`graph_nodes`/`graph_edges`/`graph_snapshots`/`killchain_events` (Phase 4) exist
in the current schema (see [`data-model.md`](data-model.md)).

Additional tables:

```sql
killchain_events(id, engagement_id, run_id, objective_id, stage,
                 from_stage, to_stage, tactic, technique, status,
                 evidence JSONB, created_at)
graph_nodes(id, engagement_id, company_id, kind, label, properties JSONB,
            confidence, source, evidence_artifact_id, first_seen, last_seen)
graph_edges(id, engagement_id, src_node_id, dst_node_id, kind,
            properties JSONB, confidence, source, evidence_artifact_id,
            first_seen, last_seen)
graph_snapshots(id, engagement_id, reason, stats JSONB, data JSONB,
                created_by, created_at)
attack_techniques(id, tactic, technique, name, parent_id, url)
c2_sessions(id, engagement_id, target_asset_id, protocol, status,
            last_checkin_at, metadata JSONB)
c2_events(id, c2_session_id, kind, payload JSONB, created_at)
agent_threads(id, engagement_id, title, created_by, created_at)
agent_chat_messages(id, thread_id, role, content, tool_call_id, created_at)  -- current Phase 3
```

Additional fields on existing tables:

- `objectives.target_stage`, `objectives.attack_tactic`,
  `objectives.attack_technique`.
- `findings.killchain_stage`, `findings.attack_tactic`,
  `findings.attack_technique`.
- `playbook_steps.killchain_stage`, `playbook_steps.attack_technique`.
- `graph_nodes.properties.killchain_stage` and
  `graph_nodes.properties.attack_technique`.
- `graph_edges.properties.killchain_stage`.

## 7. C2 and Impact-Specific Guardrails (Current — Phase 2–4)

Implemented in `sekira.c2`, scope guard, kill switch, and the approval
workflow; high-impact/critical actions and critical kill-chain transitions
remain fail-closed until a matching single-use approval is granted.

- The C2 simulator only runs on the engagement sandbox network.
- C2 egress is limited to lab endpoints recorded in scope.
- There is no public internet connection from the C2 simulator.
- Exfiltration only moves dummy files marked `synthetic: true`.
- Impact simulation uses dummy targets, not production services.
- Actions `persistence`, `exfiltration`, and `impact` require `critical`
  approval and are recorded in the audit log.
- `killchain.transition`, operator transition, and objective PATCH transitions
  into `persistence`, `exfiltration`, or `impact` require a matching single-use
  approval and record kill-chain events; planner plans may include critical
  stages because execution remains approval-gated.
- The kill switch stops the listener, implant simulator, shell sessions, and
  objective runs in sequence.

## 8. Simulation Output (Findings/Graph Current — Phase 3–4; Reports Planned — Phase 5)

- **Findings** linked to objectives, target assets, graph nodes, and evidence
  artifacts with ATT&CK/kill-chain metadata.
- **Attack Graph** with nodes/edges containing stage, technique, confidence,
  provenance, and optional evidence links.
- **Attack Paths** from entry point to objective node, scored and highlighted in
  the SPA.
- **ATT&CK coverage matrix** per engagement across the bundled catalog.
- **Reports** in Markdown, PDF, and JSON with an executive summary, path,
  techniques, detection opportunities, and recommendations (Phase 5).