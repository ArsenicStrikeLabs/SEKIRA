# ADR-0008: Pragmatic Agent Architecture with Living Attack Graph, HTN-lite, and AST-lite

- Status: Accepted
- Date: 2026-12-24
- Context: The current agent uses a one-shot planner and a bounded closed-loop
  executor over relational graph state, kill-chain events, playbook DAGs, and
  in-transaction domain events. A broader proposal introduces a Living Attack
  Graph (LAG), Hierarchical Task Network (HTN) planning, Attack Search Tree
  (AST) with MCTS-PUCT, Best-of-N expansion, grounded reward, reasoning graph,
  attack-path DAG, ATT&CK heatmap, Sankey kill-chain flow, and execution
  metrics. Implementing all of these at once would add substantial LLM cost,
  latency, data-model complexity, and safety risk without evidence that the
  current loop is insufficient.

## Decision

1. **Architecture posture: hybrid, bounded, and incremental.**
   Keep PostgreSQL relational state as the source of truth, keep the
   in-transaction event log plus `pg_notify`/SSE for notifications and
   observability, and keep synchronous service orchestration for state changes.
   Do not adopt full event sourcing. The target loop is a bounded closed-loop
   executor with open-loop doctrine/planning and one-shot HTN decomposition per
   run or bounded replan trigger.

2. **Layer 1 - Living Attack Graph as a PostgreSQL projection.**
   Extend the existing `graph_nodes` and `graph_edges` rather than introducing
   a separate graph database. Add explicit lifecycle state
   (`undiscovered`, `discovered`, `targeted`, `compromised`, `lost_access`),
   edge verification status (`hypothesis`, `verified`, `stale`), freshness
   timestamps, confidence, and evidence references. Keep graph mutations
   idempotent via natural keys, reconcile updates from findings, objectives,
   kill-chain transitions, shell/C2 sessions, and assets, and expose bounded
   read queries (`frontier`, `subgraph`, `neighbors`, `find_paths`) instead of
   injecting the whole graph into prompts.

3. **Layer 2a - HTN-lite for strategic decomposition.**
   Use versioned YAML/JSON doctrine definitions that map objectives to task
   hierarchies aligned with ATT&CK/kill-chain stages. Preconditions and effects
   are evaluated deterministically against the LAG. HTN produces a task
   skeleton and constraints, not final tool calls. The LLM may select or
   parameterize methods within the allowed catalog but must not invent doctrine.
   Replanning is limited to explicit triggers such as significant LAG change,
   terminal task failure, or approval denial/expiry.

4. **Layer 2b - AST-lite before MCTS.**
   Start with bounded Best-of-N candidate generation (N=2..5) and a
   deterministic scorer covering scope validity, LAG/HTN precondition fit,
   empirical technique success prior, expected information gain, risk/cost,
   approval requirement, and repeated/dead-end penalties. Execute only the
   selected candidate after guard checks; never execute all candidates
   speculatively against real targets. Use shallow beam search or one-step
   lookahead first. Add PUCT/MCTS only as an optional, feature-flagged,
   offline/simulated capability after evaluation shows a measurable benefit;
   real-target rollouts are prohibited.

5. **Grounded reward and reasoning trace.**
   Compute reward server-side from structured observations and persisted
   outcomes (new verified assets/access/credentials, confirmed findings with
   evidence, objective/kill-chain progress, access loss/detection, repeated
   actions, cost/time). Do not derive reward from free-form LLM self-assessment.
   Persist candidates, scores, chosen action, outcome, reward, and parent
   decision in an append-only decision trace (`agent_decisions`) for debugging,
   loop detection, and offline analysis. Online reinforcement-learning weight
   updates are out of scope initially.

6. **Layer 3 - Derived outputs and metrics as read models.**
   Derive outputs from LAG, kill-chain events, tool calls, and decisions rather
   than duplicating state:
   - Attack Path DAG filtered by node/edge status and evidence.
   - Dynamic ATT&CK heatmap with explicit `success`, `failed`,
     `blocked/detected`, and `untested` outcomes, distinguishing attempted
     from verified techniques.
   - Sankey kill-chain flow aggregated from `killchain_events` and decision
     outcomes, with an explicit denominator (attempts vs successes vs unique
     objectives).
   - Metrics: Technique Success Rate (TSR), Time-to-Compromise/Time-to-Pivot
     (TTC), stealth/evasion score (only when a detection signal exists; mark
     unavailable otherwise), tactic coverage vs depth, and dead-end/fallback
     rate. Compute initially with SQL/materialized views.

7. **Minimal data-model additions.**
   Add LAG lifecycle/verification fields to graph nodes and edges; task/HTN
   plan storage (for example `objective_tasks` or a plan snapshot); an
   `agent_decisions` decision trace; append-only outcome/reward records; and
   TTP/stage metadata on decisions or tool calls. Keep raw assets, findings,
   approvals, and kill-chain events in their existing tables. No separate
   message broker, graph database, or metrics pipeline is introduced.

8. **Safety, audit, and budgets remain hard boundaries.**
   Scope guard (default deny, deny wins, metadata/control-plane blocking),
   approval/SoD/single-use consumption, kill-switch, budget guards, redaction,
   and untrusted-content handling continue to gate every action. Planning,
   search, and reward can rank candidates but cannot bypass guards. All new
   search/scoring capabilities are feature-flagged and budgeted per decision
   and per run.

9. **Staged rollout with evaluation gates.**
   Deliver in phases: (0) LAG lifecycle, decision trace, grounded outcomes,
   TTP mapping, and basic metrics; (1) HTN-lite doctrine with bounded replan;
   (2) AST-lite BoN plus deterministic scorer and shallow search; (3) optional
   offline PUCT/MCTS only if benchmarks justify it; (4) derived DAG, heatmap,
   Sankey, and metrics read models. Compare each phase against the baseline on
   TSR, TTC, token cost, human interventions, dead-end rate, and safety
   violations.

## Diagrams

### Target architecture

```mermaid
flowchart TD
    subgraph L1["Layer 1 - Living Attack Graph (PostgreSQL projection)"]
        LAG["LAG nodes and edges<br/>lifecycle status, confidence, evidence, freshness"]
    end

    subgraph L2["Layer 2 - Planning and Decision"]
        HTN["HTN-lite doctrine<br/>versioned YAML/JSON methods<br/>preconditions and effects vs LAG"]
        AST["AST-lite<br/>BoN candidates, deterministic scorer<br/>optional shallow beam or offline PUCT"]
        DEC["Decision trace<br/>agent_decisions: candidates, scores, outcome, reward"]
    end

    subgraph L3["Layer 3 - Derived Outputs and Metrics"]
        APD["Attack Path DAG"]
        HEAT["Dynamic ATT&CK Heatmap"]
        SANKEY["Kill Chain Sankey"]
        METRICS["TSR, TTC, Stealth, Coverage/Depth, Dead-End"]
    end

    subgraph RT["Runtime and Safety"]
        EXEC["Bounded closed-loop executor"]
        TOOLS["Tools: shell, MCP, C2, graph, finding, killchain"]
        GUARD["Scope guard, approval/SoD, killswitch, budget, audit"]
        EVENTS["In-transaction event log + pg_notify/SSE"]
    end

    LAG -->|frontier, subgraph, paths| HTN
    HTN -->|task skeleton and constraints| AST
    AST -->|one selected action| EXEC
    EXEC --> TOOLS
    TOOLS --> GUARD
    GUARD -->|allowed, denied, approval_required| EXEC
    TOOLS -->|structured observation| LAG
    EXEC --> DEC
    AST --> DEC
    DEC -->|grounded reward and outcome| LAG
    LAG --> APD
    LAG --> HEAT
    TOOLS -->|execution outcomes| HEAT
    EVENTS --> SANKEY
    LAG --> SANKEY
    DEC --> METRICS
    EVENTS --> METRICS
    LAG --> METRICS
```

### Closed-loop decision and grounded reward sequence

```mermaid
sequenceDiagram
    autonumber
    participant HTN as HTN-lite
    participant AST as AST-lite
    participant EX as Bounded Executor
    participant G as Scope/Approval Guard
    participant T as Tools/Sandbox
    participant LAG as Living Attack Graph
    participant EV as Event Log/SSE

    HTN->>LAG: read frontier and preconditions
    HTN-->>AST: task skeleton and constraints
    AST->>AST: generate N candidates (BoN)
    AST->>AST: deterministic score and optional lookahead
    AST-->>EX: selected action
    EX->>G: check scope, budget, approval, killswitch
    alt denied or approval required
        G-->>EX: denied or approval_required
        EX->>LAG: record blocked or dead-end outcome
        EX->>EV: publish decision and outcome events
    else allowed
        G-->>EX: allow
        EX->>T: execute one selected action
        T-->>EX: structured observation
        EX->>LAG: reconcile node/edge lifecycle and evidence
        EX->>EV: publish tool, state, and decision events
        EX->>AST: grounded reward and outcome
    end
```

### Staged rollout

```mermaid
flowchart LR
    P0["Phase 0<br/>LAG lifecycle, decision trace<br/>outcomes/reward, TTP mapping"]
    P1["Phase 1<br/>HTN-lite doctrine<br/>bounded replan"]
    P2["Phase 2<br/>AST-lite: BoN N=3<br/>deterministic scorer and shallow beam"]
    P3["Phase 3<br/>Optional offline PUCT/MCTS<br/>only if benchmarks justify"]
    P4["Phase 4<br/>Derived DAG, heatmap<br/>Sankey, metrics read models"]
    P0 --> P1 --> P2 --> P3 --> P4
```

## Implementation Notes

- Migration `0014_agent_lag_htn_ast` adds LAG lifecycle/verification columns,
  `objective_tasks`, and the append-only `agent_decisions` trace; migration
  `0015_graph_scope_tagging` adds `scope_status`/`scope_reason` plus indexes
  and check constraints on `graph_nodes` and `graph_edges`.
- LAG lifecycle and edge verification are maintained by graph sync paths,
  target-asset CRUD, finding confirmation, objective/kill-chain updates, and
  shell/C2 session sync; bounded frontier/neighborhood queries and graph tools
  are exposed to the executor.
- HTN-lite loads `apps/api/src/sekira/agent/doctrines/default.yaml`, persists
  versioned task decompositions, and supports bounded replanning after LAG
  changes or task failures.
- AST-lite implements deterministic candidate scoring (scope validity, HTN/LAG
  alignment, information gain, risk, repetition, empirical priors), Best-of-N
  selection (`SEKIRA_AGENT_AST_BON_CANDIDATES`; default 1 preserves legacy 20k
  token budgets, opt in to 2-5 with a larger budget; tests pin 1 for
  deterministic legacy fixtures and explicitly exercise N=3), decision traces,
  and grounded reward.
- Derived read models are exposed under `/engagements/{id}/attack-paths`,
  `/attack-heatmap`, `/killchain/flow`, and `/agent-metrics`; decision traces
  are exposed at `/runs/{id}/decisions` and HTN tasks at
  `/objectives/{id}/tasks`.
- Context efficiency/stability: compact tool catalog, HTML-to-text observation
  compaction, bounded observation history, deterministic progress/repeat
  control notes, and a bounded invalid-JSON repair retry with hidden thinking
  disabled for the repair call.
- Graph creation never rejects out-of-scope observations: nodes/edges are
  stored with `scope_status` (`in_scope`/`out_of_scope`/`not_applicable`) and
  `scope_reason`, while planning/path traversal excludes `out_of_scope` nodes
  and LAG effects count only in-scope state.
- Phase 3 offline PUCT/MCTS remains intentionally deferred until benchmark
  evidence justifies it; no real-target MCTS rollouts or online RL are enabled.

## Consequences

- Positive: evolution builds on existing graph, kill-chain, playbook, event,
  and SSE foundations; planning/search remain auditable and budgeted; the LAG
  provides a single context for planning and outputs; grounded rewards prevent
  LLM self-scoring; derived metrics can be added without new infrastructure;
  irreversible actions stay behind scope/approval/kill-switch boundaries.
- Negative: LAG lifecycle and freshness reconciliation add state-management
  complexity; HTN doctrine requires authored and versioned content; AST/BoN
  increases LLM cost and latency even with N=2..5; metrics are only as good as
  outcome/TTP instrumentation; MCTS and RL remain deferred and may never be
  justified.
- Out of scope: full event sourcing, graph database migration, online
  reinforcement learning, real-target MCTS rollouts, and frontend
  visualization implementation. Those require separate ADRs and evidence.
