# ADR-0005: Real C2 and Persistence with a Human-in-the-Loop Boundary

- Status: Accepted
- Date: 2026-12-23
- Context: Requirement to replace simulated/synthetic C2 and persistence with
  real execution while limiting the agent to planting/connecting C2/backdoors
  only after human approval; post-exploitation operations remain manual and
  operator-driven after a shell/terminal is spawned. External tools such as
  Sliver from GitHub must be usable adaptively.

## Decision

1. Remove synthetic C2 behaviour (`simulated`, `synthetic`, fake auto-checkin).
   `create_c2_session` now accepts `provider`, `action` (`plant`/`connect`), and
   a real external `command`. A sandbox container is created through
   `SandboxRuntime.create_session`, then the command is started detached through
   `SandboxRuntime.spawn`. The command can download/use an external tool (for
   example Sliver) or a listener/connector; real execution is recorded in
   `c2_events`, `logs`, and `audit_logs`.
2. Add `install_persistence` and the operator endpoint
   `POST /c2-sessions/{id}/persistence`. Persistence/backdoor commands execute
   for real inside the C2 container, recording output/exit code (redacted) as
   `persistence_installed` or `persistence_failed` events.
3. The agent only gets `c2.deploy` and `persistence.plant`, both requiring human
   approval (`approval_required` on first call; retry with `approval_id` after
   operator approval; single-use). The approval fingerprint binds the exact
   provider/action/protocol/command/metadata or method/command/metadata.
4. Remove the agent `c2.open_shell` tool. `create_shell_session` and
   `execute_shell_command` reject the `agent` actor for C2-linked shells
   (`operator_required`, 403). Operators can still open a manual shell/PTY via
   operator endpoints and run commands after the terminal is spawned.
5. Update the agent `SYSTEM_POLICY`: real exfiltration/impact remain prohibited;
   C2 plant/connect and persistence are allowed only through approval-gated
   tools; after a shell is spawned, the agent must not perform
   post-exploitation operations.
6. `c2.deploy` accepts external command argv (including `sh -c` for approved
   tool download/installation) with bounded argument count/length, secret-free
   metadata validation, target-asset scope guard, audit logging, and container
   kill-switch support.

## Consequences

- Positive: C2/persistence are no longer synthetic; the agent can prepare and
  plant adaptive external tooling after approval; the operator keeps full
  control over post-exploitation operations; every action is auditable and
  kill-switchable.
- Negative: real external command execution depends on the sandbox image/runtime
  and the availability of external tools downloaded by the operator/agent.
  Automated tests still use `SimulatedSandboxRuntime` for determinism, while
  real verification uses the Docker/Podman backend.
- Security: there is no agent approval bypass; the approval fingerprint binds
  the exact command so it cannot be swapped after approval.
