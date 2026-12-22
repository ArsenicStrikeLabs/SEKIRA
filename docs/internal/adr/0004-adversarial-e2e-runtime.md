# ADR-0004: Local Verification Runtime and E2E Reasoning/Attack Fixes

- Status: Accepted
- Date: 2026-12-22
- Context: Real E2E verification against local Docker lab targets requires real
  command execution, but the verification host has no Podman/gVisor. Reasoning
  models on OpenAI-compatible endpoints can also exhaust `max_tokens` on hidden
  reasoning, and the agent hit scope false positives on graph/command metadata
  (`ip`, `/eval` paths, URLs inside SOAP/XML bodies) and plan stage spelling
  variations.

## Decision

1. Add `DockerSandboxRuntime` for `sandbox_backend=docker` local verification.
   It applies the same container hardening as the Podman backend (read-only
   rootfs, `cap-drop=ALL`, no-new-privileges, non-root user, CPU/memory/pids
   limits, configured network) without gVisor/AppArmor host profiles. Both API
   and worker production validation reject the `docker` backend; production
   still requires `podman` + `runsc`.
2. Add an optional LLM profile parameter `enable_thinking`, forwarded to
   OpenAI-compatible providers as `chat_template_kwargs.enable_thinking`, so
   hidden reasoning can be disabled per profile when needed.
3. Normalize plan stage/tactic spelling variants (`Initial Access`,
   `initial-access`) to canonical values and include the canonical stage list
   in planner context.
4. Fix scope extraction so entity IDs, URL paths, and URLs inside command
   payloads are not mistaken for network targets; add `redis-cli` support
   including `-h/--host` and `-u/--uri` forms. `graph.*` relies on its own
   normalized scope enforcement; `finding.create`/`finding.update` also skip
   generic argument scope middleware because evidence/description are recorded
   data rather than execution destinations (linked assets are still validated).
5. Fix graph behaviour: common node-kind aliases, key derivation aligned with
   each kind's required identity properties (including `hostname`, `cve`,
   `cwe`, `type`, `session_id`, `tool_call_id`, `playbook_step`, `action`,
   `target`, and integer `port`), target-node scope using `value`, and IP
   metadata no longer overriding an in-scope hostname. `finding.create` returns
   the auto-synced vulnerability `node_id` so the agent can add chain edges.
6. Add `redis-tools` to the sandbox image and `redis-cli` to the default shell
   allowlist. Update planner/executor prompts with a general methodology
   (enumeration -> fingerprinting -> validation -> findings -> graph chain)
   without target-specific step directions.
7. Add regression tests for plan normalization, Docker sandbox args, command
   payload target extraction, report kill-chain timestamps, and scope
   extraction metadata.

## Consequences

- Positive: the unguided agent found real critical vulnerabilities on local
  Docker lab targets (RestFlaw `/eval`, DVWA Command Injection, WebLogic
  CVE-2023-21839/CVE-2020-14882) and built a complete graph chain
  `target -> host -> service -> vulnerability -> objective` that appears in
  reports.
- Negative: the Docker backend is for local verification only and must not be
  used in production; disabling thinking depends on provider support for
  `chat_template_kwargs`.
