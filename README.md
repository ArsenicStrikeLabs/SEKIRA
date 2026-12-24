<div align="center">
  <h1>SEKIRA</h1>
</div>

SEKIRA (Synthetic Entity for Kill-chain Reasoning & Attack) is an agentic
offensive security framework designed to assist security researchers and red
teams in conducting authorized adversary simulations.

> [!WARNING]
> **Authorized Use Only.** SEKIRA must not be used against any system without
> explicit authorization from its owner. This framework is intended solely for
> lawful security research and authorized security assessments. The authors and
> contributors assume no responsibility for any misuse of this software.

## Features

- **Engagement & scope control** — manage engagements, companies, targets,
  scope rules, and objectives with a default-deny scope guard.
- **Agentic planning & execution** — LLM-backed planner/executor runs with
  budgets, persisted messages, tool calls, approvals, and audit history.
- **LLM profiles** — configure models, endpoints, fallback models, roles, and
  write-only API keys stored through OpenBao.
- **Isolated sandbox execution** — policy-guarded shell sessions, MCP tools,
  and network utilities inside an isolated container runtime.
- **Human-in-the-loop C2, persistence, and end-to-end execution** — real,
  approval-gated C2/backdoor deployment, persistence, and `c2.exec`
  post-exploitation/collection/impact commands. Authorized in-scope impact is
  allowed with explicit human approval; interactive C2-linked PTY shells remain
  operator-only.
- **Findings & attack graph** — evidence-backed findings with concrete
  reproduction steps, CVSS/ATT&CK metadata, attack graph nodes/edges/paths/
  snapshots, and kill-chain tracking. Reports render reproduction steps and
  evidence references.
- **Playbooks & skills** — reusable YAML playbooks with approval gates,
  retries, timeouts, immutable skill versions, and findings integration.
- **Evidence & reporting** — artifacts with SHA-256 verification, traffic
  records, Markdown/JSON/PDF reports, audit chain verification, and archives.
- **Operations** — kill switch, observability, SSE event streams, and ARQ worker
  execution.

## Requirements

- **Python 3.12** and [`uv`](https://docs.astral.sh/uv/)
- **PostgreSQL 16**
- **Redis** (ARQ worker queue/cache)
- **OpenBao** (secret storage for LLM API keys and MCP credentials)
- **S3-compatible object store** (artifacts and reports)
- **Podman rootless + gVisor (`runsc`)** for production sandbox execution.
  Docker is supported only for local verification; the `simulated` sandbox
  backend is intended for tests/local development only.
- **Node.js/npm** only when working on the web frontend.

## License

SEKIRA is licensed under the **GNU Affero General Public License v3.0
(AGPL-3.0)**. See [`LICENSE`](LICENSE) for the full license text.
