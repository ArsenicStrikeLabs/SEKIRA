# ADR-0009: End-to-End Authorized Kill-Chain Execution and Concrete Reporting

- Status: Accepted
- Date: 2026-12-24
- Context: The agent must not stop at detection or informational findings. For
  an authorized engagement it must be able to execute a concrete kill chain
  from reconnaissance through execution, persistence, C2, collection, and
  controlled impact validation, while still preserving explicit human approval
  for critical/high-impact actions. Findings and reports must carry concrete
  reproduction steps and evidence. This supersedes the "agent may only
  plant/connect C2 and must leave all post-exploitation to the operator" parts
  of ADR-0005; interactive C2-linked PTY shells remain operator-only.

## Decision

1. **Authorized real impact is permitted with approval.** Out-of-scope actions
   and unapproved high-impact actions remain prohibited, but within an
   authorized engagement the agent may perform concrete actions across the
   full kill chain, including real impact validation, when the action is
   in-scope and explicitly approved by a human user through the approval flow.
2. **Approval-gated concrete C2 execution.** Add `c2.exec`: an approval-gated
   tool that executes a bounded command inside an active C2 session container,
   with scope enforcement, redaction, `c2_events`, logs, and audit records.
   `c2.deploy`, `persistence.plant`, `c2.exec`, and critical kill-chain stages
   all require single-use approval; the approval fingerprint binds the exact
   command/arguments. `c2.deploy`/`persistence.plant` responses expose
   `agent_followup_allowed=true` and are no longer marked manual-only.
3. **Interactive C2 PTY remains operator-only.** C2-linked interactive
   shells/PTY remain restricted to the human operator; the agent uses
   approval-gated `c2.exec` for concrete post-exploitation execution instead
   of operating a C2 PTY session.
4. **Full-stage HTN doctrine and LAG effects.** Extend the default HTN-lite
   doctrine with persistence, defense evasion, credential access, lateral
   movement, exfiltration, and impact tasks. The LAG computes
   `persistence_installed` from C2 persistence events so task preconditions and
   effects track concrete execution progress.
5. **Concrete findings with reproduction.** Findings record concrete
   `reproduction_steps`, evidence references (response excerpts, command log
   IDs, artifacts, traffic), impact, remediation, and ATT&CK metadata.
   Confirmed findings still require evidence. Taxonomy normalization derives
   tactic/stage from a valid ATT&CK technique when the caller supplies an
   inconsistent stage, preventing a valid concrete finding from being lost.
6. **Reports render reproduction and evidence.** Markdown/HTML/JSON reports
   include each finding's reproduction steps and evidence payload, not only an
   evidence count, so readers can replay the concrete validation/exploitation.
7. **Prompts and loop controls favor concrete execution.** Planner/executor
   prompts require a concrete path from reconnaissance to the objective's
   target stage, warn against stopping at landing-page/info findings, and
   require trying discovered vulnerable apps/ports and recording reproduction
   commands. Runtime loop controls warn on repeated/no-progress steps, compact
   observations, and repair invalid executor JSON (with hidden thinking
   disabled for repair retries) to keep long-horizon runs stable and efficient.

## Consequences

- Positive: the agent can execute concrete recon-to-impact chains within
  authorization and approval boundaries; findings/reports are replayable;
  C2/persistence/impact actions are auditable and single-use approved.
- Negative: C2/impact actions now require an explicit approval turn in the
  loop; operators must be prepared to review concrete commands. Approval and
  audit trails become more important.
- Security: scope guard, kill switch, approval SoD/single-use binding,
  redaction, and audit logging remain hard boundaries; no approval bypass is
  introduced.
