# Sandbox & Security

## Purpose

SEKIRA executes instructions from the LLM, shell, MCP, network traffic, and the
C2 simulator. Main threats:

1. **Prompt injection** from target content attempting to change scope,
   approval, or leak secrets.
2. **Sandbox escape** and dangerous execution outside the engagement.
3. **Scope creep** to targets outside the allowlist.
4. **Data exfiltration** and accidental secret storage.
5. **Abuse of the C2/backdoor simulator** outside the lab.
6. **Runaway cost** and LLM loops.

## Authorization Boundaries

- Every engagement must have an owner, period, RoE document, company/target
  list, and `scope_rules` allow/deny.
- Targets may only be accessed if they match the allowlist and do not match the
  denylist. Default is **deny**.
- Activities prohibited by the RoE are rejected in the policy layer. Examples:
  production data changes, DoS, real persistence, and real data exfiltration.
- SEKIRA is for authorized adversary simulation only. SEKIRA does not provide
  public targets outside the engagement.

## Execution Plane Isolation

Fixed isolation stack: **Podman 5 rootless**, **gVisor `runsc`**, **crun**,
seccomp, AppArmor, and **WireGuard**.

- **Ephemeral containers**: one container per shell session and agent run. No
  Podman socket mounts and no host filesystem access.
- **Rootless**: containers run as a non-root user, with `--cap-drop=ALL` and
  `--security-opt no-new-privileges`.
- **gVisor**: the `runsc` OCI runtime is used for all execution containers.
  Non-execution containers use `crun`.
- **seccomp and AppArmor**: strict profiles from the repo.
- **Resource limits**: CPU, memory, pids, workspace, duration, and output.
  Containers are killed when limits are exceeded.
- **Filesystem**: read-only root, separate writable workspace, tmpfs for temp.
  Artifacts are collected through controlled volumes.
- **Network**: isolated network namespace. Egress only goes through the
  WireGuard gateway that enforces destination and DNS allowlists. Access to
  cloud metadata, link-local, databases, Redis, the object store, and OpenBao are blocked.
- **MCP servers**: separate containers. Target output must not become execution
  directives. Tool permissions are explicit.
- **C2 simulator**: listener and implant simulator run on the engagement sandbox
  network. There is no public internet connection.

## Layered Scope Guard

1. **Agent layer**: system policy explains scope and prohibitions. This layer is
   not the primary safeguard.
2. **Tool middleware**: before `shell.exec`, `mcp.call_tool`, `c2.open_shell`,
   and traffic requests, the target is extracted and verified against
   `scope_rules`. Verification includes DNS resolution, CIDR, domain allowlist,
   and rejection of unauthorized internal IPs.
3. **Network layer**: the WireGuard gateway only allows destinations that pass
   scope. Link-local, metadata endpoints, and the control plane are blocked.
4. **Sandbox layer**: no access to the database, Redis, the object store, OpenBao, or
   control-plane secrets.

Guard decisions are written to the audit log with allow/deny reasons.

## Human-in-the-Loop

- Risk classification: `low`, `medium`, `high`, `critical`.
- `high` and `critical` actions require operator approval. Examples: persistence
  simulation, sensitive data access, dummy exfiltration, and impact simulation.
- Approval displays the action, target, arguments, agent rationale, impact, and
  time limit. The decision is recorded in `decided_by` and `reason`.
- Fully automatic mode still blocks `high` and `critical` actions unless the
  playbook has been approved by an admin.

## C2 / Backdoor Simulator

- The simulator only runs on the engagement sandbox network.
- `c2_listener` only accepts connections from implant simulators registered to
  the engagement.
- Simulator egress is limited to lab endpoints recorded in scope.
- Shells spawned from a C2 session enter the target sandbox container and pass
  through the scope guard.
- Persistence is simulated with dummy artifacts. No implant is planted on
  production systems.
- Exfiltration only moves dummy files marked `synthetic: true`.
- Actions `persistence`, `exfiltration`, and `impact` require `critical`
  approval.
- The kill switch stops the listener, implant simulator, shell sessions, and
  objective runs.

## Secrets & Data

- LLM API keys and MCP credentials are stored in **OpenBao KV v2**. The database
  only stores the `api_key_ref` path.
- Secrets are not sent to the agent, prompt, or sandbox. Tools that need
  credentials inject them in the executor with output masking.
- Automatic redaction for `Authorization`, `Cookie`, tokens, passwords, and
  secret patterns before logs, traffic, reports, and artifacts are stored.
- Target data is treated as client confidential. Access uses RBAC, limited
  retention, and archiving after the engagement ends.

## Prompt Injection & Output Handling

- Tool and target output is labeled **untrusted data**. Instructions inside it
  must not change policy, scope, approval, or budget.
- The agent cannot elevate its own permissions. Policy changes are made only by
  an operator or admin through a validated API.
- Tool arguments are validated with Pydantic and JSON Schema. Unknown arguments
  and path traversal are rejected.
- Output size is limited. Full content is stored in the S3-compatible object store; a redacted summary is
  sent to the LLM.

## Kill Switch

- Available in the UI and API for sessions, runs, playbook runs, C2 sessions,
  and engagements.
- Stops containers, PTYs, the C2 listener, implant simulators, and worker jobs.
- Rejects subsequent tool calls and sends `system.killswitch` over SSE.
- Only `operator` and `admin` roles can trigger the kill switch.
- The action is recorded in the audit log.

## Audit Log

- Append-only. Records logins, scope/profile changes, run starts and stops,
  command execution, tool calls, kill-chain transitions, approvals, artifact
  access, report generation, graph/finding changes, and C2 actions.
- The hash chain `hash = sha256(prev_hash || canonical(row))` detects tampering.
  Verification runs periodically.
- Audit read access is limited to `auditor` and `admin` roles.
- Audit exports use object-store artifacts with hashes.

## Budget & Rate Limit

- Per-run and per-engagement limits: agent iterations, tokens, LLM cost, tool
  calls, duration, and output size.
- Per-user and per-session rate limits.
- Circuit breaker for failing LLM providers.
- When the budget is exhausted, the run stops with `budget_exhausted` and the
  reason is recorded.

## Minimum Release Checklist

- [ ] All endpoints require auth and RBAC. SSE does not leak data across
      engagements.
- [ ] Sandbox containers have no access to the host, database, Redis, object store, or
      OpenBao.
- [ ] The scope guard is tested with targets outside the allowlist and must
      reject them.
- [ ] The C2 simulator cannot leave the sandbox network.
- [ ] The kill switch stops processes, the C2 listener, and the event stream.
- [ ] Secret redaction is tested on logs, traffic, and reports.
- [ ] The audit log cannot be modified through the API and the hash chain is
      validated.
- [ ] Backup and restore for PostgreSQL, the object store, and OpenBao are tested.