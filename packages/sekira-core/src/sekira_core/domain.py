"""Shared domain vocabularies.

These enums are used by the API, worker, database checks, and tests so that
status values cannot drift between processes. They intentionally mirror the
values documented in ``docs/dev/design/features-and-modules.md`` and
``docs/dev/architecture/data-model.md``.
"""

from __future__ import annotations

from enum import StrEnum


class AgentRole(StrEnum):
    """LLM roles used for profile selection and per-role statistics."""

    PLANNER = "planner"
    EXECUTOR = "executor"
    REPORTER = "reporter"
    JUDGE = "judge"


AGENT_ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in AgentRole)


class RiskLevel(StrEnum):
    """Human-in-the-loop risk classification from the security model."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


RISK_LEVEL_VALUES: tuple[str, ...] = tuple(level.value for level in RiskLevel)


class EngagementStatus(StrEnum):
    """Lifecycle states of an authorized engagement."""

    DRAFT = "draft"
    ACTIVE = "active"
    CLOSED = "closed"
    ARCHIVED = "archived"


ENGAGEMENT_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in EngagementStatus)


class ObjectiveStatus(StrEnum):
    """Lifecycle states of an operator objective."""

    DRAFT = "draft"
    ACTIVE = "active"
    ACHIEVED = "achieved"
    PARTIALLY_ACHIEVED = "partially_achieved"
    NOT_ACHIEVED = "not_achieved"
    CANCELLED = "cancelled"


OBJECTIVE_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ObjectiveStatus)


class TargetAssetKind(StrEnum):
    """Accepted target asset kinds for engagement scope modelling."""

    HOST = "host"
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"
    SERVICE = "service"
    OTHER = "other"


TARGET_ASSET_KIND_VALUES: tuple[str, ...] = tuple(kind.value for kind in TargetAssetKind)


class TargetAssetStatus(StrEnum):
    """Coverage status values for a target asset."""

    NEW = "new"
    DISCOVERED = "discovered"
    TESTED = "tested"
    FINDING = "finding"
    CLEAN = "clean"
    NOT_APPLICABLE = "not_applicable"


TARGET_ASSET_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in TargetAssetStatus)


class ScopeAction(StrEnum):
    """Allow/deny semantics of a scope rule (default is deny)."""

    ALLOW = "allow"
    DENY = "deny"


SCOPE_ACTION_VALUES: tuple[str, ...] = tuple(action.value for action in ScopeAction)


class RunStatus(StrEnum):
    """Agent run lifecycle and stop reasons."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"


RUN_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in RunStatus)

# Statuses that can still be stopped by a kill switch/cancel request.
ACTIVE_RUN_STATUSES: frozenset[RunStatus] = frozenset({RunStatus.QUEUED, RunStatus.RUNNING})


class ShellSessionStatus(StrEnum):
    """Lifecycle states of an ephemeral sandbox shell session."""

    STARTING = "starting"
    ACTIVE = "active"
    CLOSED = "closed"
    KILLED = "killed"
    ERROR = "error"


SHELL_SESSION_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ShellSessionStatus)
SHELL_SESSION_ACTIVE_STATUSES: frozenset[str] = frozenset(
    {ShellSessionStatus.STARTING.value, ShellSessionStatus.ACTIVE.value}
)


class ShellSessionMode(StrEnum):
    """Who drives a shell session: an operator terminal or the agent runtime."""

    INTERACTIVE = "interactive"
    AGENT = "agent"


SHELL_SESSION_MODE_VALUES: tuple[str, ...] = tuple(mode.value for mode in ShellSessionMode)


class C2SessionStatus(StrEnum):
    """Lifecycle states of a real external C2 listener/implant session."""

    LISTENING = "listening"
    CHECKED_IN = "checked_in"
    SHELL_OPEN = "shell_open"
    STOPPED = "stopped"
    KILLED = "killed"


C2_SESSION_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in C2SessionStatus)
C2_SESSION_ACTIVE_STATUSES: frozenset[str] = frozenset(
    {
        C2SessionStatus.LISTENING.value,
        C2SessionStatus.CHECKED_IN.value,
        C2SessionStatus.SHELL_OPEN.value,
    }
)


class C2Protocol(StrEnum):
    """Supported external C2 transport protocol labels."""

    TCP = "tcp"
    HTTP = "http"
    HTTPS = "https"
    DNS = "dns"


C2_PROTOCOL_VALUES: tuple[str, ...] = tuple(protocol.value for protocol in C2Protocol)


class McpTransport(StrEnum):
    """Supported MCP server transports."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"


MCP_TRANSPORT_VALUES: tuple[str, ...] = tuple(transport.value for transport in McpTransport)


class McpServerStatus(StrEnum):
    """Registry health lifecycle for an MCP server."""

    REGISTERED = "registered"
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"
    STOPPED = "stopped"


MCP_SERVER_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in McpServerStatus)


class McpPermission(StrEnum):
    """Explicit per-tool permissions for MCP tools."""

    READ = "read"
    EXECUTE = "execute"
    NETWORK = "network"
    WRITE_ARTIFACT = "write_artifact"


MCP_PERMISSION_VALUES: tuple[str, ...] = tuple(permission.value for permission in McpPermission)


class ApprovalStatus(StrEnum):
    """Lifecycle states of a human-in-the-loop approval request."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    CONSUMED = "consumed"


APPROVAL_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ApprovalStatus)
APPROVAL_OPEN_STATUSES: frozenset[str] = frozenset({ApprovalStatus.PENDING.value})


class PlaybookRunStatus(StrEnum):
    """Lifecycle states of one YAML playbook run."""

    PENDING = "pending"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


PLAYBOOK_RUN_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in PlaybookRunStatus)
PLAYBOOK_RUN_ACTIVE_STATUSES: frozenset[str] = frozenset(
    {
        PlaybookRunStatus.PENDING.value,
        PlaybookRunStatus.RUNNING.value,
        PlaybookRunStatus.WAITING_APPROVAL.value,
    }
)


class PlaybookStepStatus(StrEnum):
    """Lifecycle states of one playbook step."""

    PENDING = "pending"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


PLAYBOOK_STEP_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in PlaybookStepStatus)


class FindingSeverity(StrEnum):
    """Finding severity classification."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


FINDING_SEVERITY_VALUES: tuple[str, ...] = tuple(item.value for item in FindingSeverity)


class FindingStatus(StrEnum):
    """Lifecycle states of an engagement finding."""

    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    REMEDIATED = "remediated"
    CLOSED = "closed"


FINDING_STATUS_VALUES: tuple[str, ...] = tuple(item.value for item in FindingStatus)


class TrafficKind(StrEnum):
    """Captured traffic record kinds."""

    HTTP = "http"
    HTTPS = "https"
    PCAP = "pcap"
    DNS = "dns"
    OTHER = "other"


TRAFFIC_KIND_VALUES: tuple[str, ...] = tuple(item.value for item in TrafficKind)


class ReportFormat(StrEnum):
    """Supported report formats."""

    MARKDOWN = "markdown"
    PDF = "pdf"
    JSON = "json"


REPORT_FORMAT_VALUES: tuple[str, ...] = tuple(fmt.value for fmt in ReportFormat)


class ReportStatus(StrEnum):
    """Lifecycle state of one stored report.

    Report generation is synchronous, so a persisted report is
    always ``ready``; the column remains explicit for future async generation.
    """

    READY = "ready"


REPORT_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ReportStatus)


class ToolCallSource(StrEnum):
    """Source module recorded on each agent tool invocation."""

    INTERNAL = "internal"
    SHELL = "shell"
    C2 = "c2"
    MCP = "mcp"
    SKILL = "skill"
    PLAYBOOK = "playbook"
    ARTIFACT = "artifact"
    TRAFFIC = "traffic"


TOOL_CALL_SOURCE_VALUES: tuple[str, ...] = tuple(source.value for source in ToolCallSource)


class GraphNodeKind(StrEnum):
    """Node kinds accepted by the attack graph."""

    TARGET = "target"
    HOST = "host"
    SERVICE = "service"
    VULNERABILITY = "vulnerability"
    CREDENTIAL = "credential"
    ACCESS_SESSION = "access_session"
    ACTION = "action"
    OBJECTIVE = "objective"
    ENTRY_POINT = "entry_point"


GRAPH_NODE_KIND_VALUES: tuple[str, ...] = tuple(item.value for item in GraphNodeKind)


class GraphEdgeKind(StrEnum):
    """Edge kinds accepted by the attack graph."""

    RESOLVES_TO = "resolves_to"
    RUNS_SERVICE = "runs_service"
    EXPOSES = "exposes"
    REACHES = "reaches"
    EXPLOITABLE_VIA = "exploitable_via"
    REQUIRES = "requires"
    YIELDS_ACCESS = "yields_access"
    SUPPORTS_OBJECTIVE = "supports_objective"
    LEADS_TO = "leads_to"
    RELATED_TO = "related_to"
    SPAWNED_SHELL = "spawned_shell"
    C2_CHECKIN = "c2_checkin"


GRAPH_EDGE_KIND_VALUES: tuple[str, ...] = tuple(item.value for item in GraphEdgeKind)


class GraphSource(StrEnum):
    """Provenance of a graph node/edge."""

    AGENT = "agent"
    PLAYBOOK = "playbook"
    TOOL = "tool"
    MANUAL = "manual"


GRAPH_SOURCE_VALUES: tuple[str, ...] = tuple(item.value for item in GraphSource)


class GraphLifecycleStatus(StrEnum):
    """Living Attack Graph lifecycle for one graph node."""

    UNDISCOVERED = "undiscovered"
    DISCOVERED = "discovered"
    TARGETED = "targeted"
    COMPROMISED = "compromised"
    LOST_ACCESS = "lost_access"


GRAPH_LIFECYCLE_STATUS_VALUES: tuple[str, ...] = tuple(item.value for item in GraphLifecycleStatus)


class GraphEdgeStatus(StrEnum):
    """Verification state for one directed graph edge."""

    HYPOTHESIS = "hypothesis"
    VERIFIED = "verified"
    STALE = "stale"


GRAPH_EDGE_STATUS_VALUES: tuple[str, ...] = tuple(item.value for item in GraphEdgeStatus)


class ObjectiveTaskStatus(StrEnum):
    """Execution status of one HTN-lite task."""

    PENDING = "pending"
    READY = "ready"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


OBJECTIVE_TASK_STATUS_VALUES: tuple[str, ...] = tuple(item.value for item in ObjectiveTaskStatus)


class AgentDecisionOutcome(StrEnum):
    """Observed outcome of one AST-lite decision."""

    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    BLOCKED = "blocked"
    FINAL = "final"
    COMPLETED = "completed"


AGENT_DECISION_OUTCOME_VALUES: tuple[str, ...] = tuple(item.value for item in AgentDecisionOutcome)


class KillchainEventStatus(StrEnum):
    """Lifecycle states recorded for one kill-chain transition/event."""

    PLANNED = "planned"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"


KILLCHAIN_EVENT_STATUS_VALUES: tuple[str, ...] = tuple(item.value for item in KillchainEventStatus)


CHAT_MESSAGE_ROLE_VALUES: tuple[str, ...] = ("system", "user", "assistant", "tool")
