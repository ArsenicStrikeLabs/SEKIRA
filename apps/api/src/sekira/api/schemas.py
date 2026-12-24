"""Compatibility facade for API v1 request/response schemas.

The schemas live in each feature module's ``schemas.py`` (vertical slice). This
module re-exports the full public schema surface so existing imports keep
working without duplicating model definitions.
"""

from __future__ import annotations

from sekira.agent.schemas import (
    AgentMessageOut,
    AgentRunOut,
    CreateRunRequest,
    ToolCallOut,
)
from sekira.approvals.schemas import (
    ApprovalDecisionRequest,
    ApprovalOut,
)
from sekira.artifacts.schemas import (
    ArtifactCreateRequest,
    ArtifactOut,
)
from sekira.audit.schemas import (
    AuditArchiveOut,
    AuditLogOut,
    AuditLogsPageOut,
    AuditVerificationOut,
)
from sekira.auth.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    SessionOut,
    TotpRotateRequest,
    TotpRotateResponse,
)
from sekira.c2.schemas import (
    C2EventOut,
    C2PersistenceOut,
    C2PersistenceRequest,
    C2SessionCreateRequest,
    C2SessionOut,
)
from sekira.chat.schemas import (
    ChatMessageCreateRequest,
    ChatMessageOut,
    ThreadCreateRequest,
    ThreadOut,
)
from sekira.engagements.schemas import (
    CompanyCreateRequest,
    CompanyOut,
    CompanyUpdateRequest,
    EngagementCreateRequest,
    EngagementMemberCreateRequest,
    EngagementMemberOut,
    EngagementMemberUpdateRequest,
    EngagementOut,
    EngagementUpdateRequest,
    ScopeRuleCreateRequest,
    ScopeRuleOut,
    ScopeRuleUpdateRequest,
    TargetAssetCreateRequest,
    TargetAssetOut,
    TargetAssetUpdateRequest,
)
from sekira.findings.schemas import (
    FindingCreateRequest,
    FindingOut,
    FindingUpdateRequest,
)
from sekira.graph.schemas import (
    GraphEdgeCreateRequest,
    GraphEdgeOut,
    GraphNodeCreateRequest,
    GraphNodeOut,
    GraphOut,
    GraphPathOut,
    GraphPathsOut,
    GraphSnapshotCreateRequest,
    GraphSnapshotDiffOut,
    GraphSnapshotOut,
)
from sekira.killchain.schemas import (
    AttackCoverageOut,
    AttackMatrixOut,
    AttackMatrixTacticOut,
    AttackMatrixTechniqueOut,
    AttackMatrixTotalsOut,
    AttackTacticCoverageOut,
    AttackTechniqueCoverageOut,
    KillChainCoverageOut,
    KillchainEventOut,
    KillChainStageCoverageOut,
    KillchainTransitionRequest,
)
from sekira.killswitch.schemas import (
    KillSwitchOut,
)
from sekira.llm_profiles.schemas import (
    LLMMetricsOut,
    LLMModelStatsOut,
    LLMProfileCreateRequest,
    LLMProfileOut,
    LLMProfileUpdateRequest,
    LLMRoleStatsOut,
    LLMTestResponse,
)
from sekira.logs.schemas import (
    LogOut,
    LogsPageOut,
)
from sekira.mcp_servers.schemas import (
    McpHealthOut,
    McpServerCreateRequest,
    McpServerOut,
    McpServerUpdateRequest,
    McpToolPermissionInput,
    McpToolPermissionOut,
)
from sekira.objectives.schemas import (
    ExecuteObjectiveRequest,
    ObjectiveCreateRequest,
    ObjectiveOut,
    ObjectiveUpdateRequest,
    RunBudgetRequest,
)
from sekira.playbooks.schemas import (
    PlaybookCreateRequest,
    PlaybookOut,
    PlaybookRunOut,
    PlaybookRunRequest,
    PlaybookStepOut,
)
from sekira.reports.schemas import (
    ReportCreateRequest,
    ReportOut,
)
from sekira.shell.schemas import (
    CommandLogOut,
    ShellExecOut,
    ShellExecRequest,
    ShellSessionCreateRequest,
    ShellSessionOut,
)
from sekira.skills.schemas import (
    SkillCreateRequest,
    SkillOut,
    SkillVersionCreateRequest,
    SkillVersionOut,
)
from sekira.stats.schemas import (
    CompanyCoverageOut,
    CoverageGapOut,
    CoverageResponse,
    CoverageTotalsOut,
    DailyStatsOut,
    LLMStatsResponse,
    RunStatsOut,
)
from sekira.traffic.schemas import (
    TrafficRecordCreateRequest,
    TrafficRecordOut,
)
from sekira.users.schemas import (
    CreateUserRequest,
    UpdateUserRequest,
    UserCreatedResponse,
    UserOut,
    UserTotpResetResponse,
)

__all__ = [
    "AgentMessageOut",
    "AgentRunOut",
    "ApprovalDecisionRequest",
    "ApprovalOut",
    "ArtifactCreateRequest",
    "ArtifactOut",
    "AttackCoverageOut",
    "AttackMatrixOut",
    "AttackMatrixTacticOut",
    "AttackMatrixTechniqueOut",
    "AttackMatrixTotalsOut",
    "AttackTacticCoverageOut",
    "AttackTechniqueCoverageOut",
    "AuditArchiveOut",
    "AuditLogOut",
    "AuditLogsPageOut",
    "AuditVerificationOut",
    "C2EventOut",
    "C2PersistenceOut",
    "C2PersistenceRequest",
    "C2SessionCreateRequest",
    "C2SessionOut",
    "ChangePasswordRequest",
    "ChatMessageCreateRequest",
    "ChatMessageOut",
    "CommandLogOut",
    "CompanyCoverageOut",
    "CompanyCreateRequest",
    "CompanyOut",
    "CompanyUpdateRequest",
    "CoverageGapOut",
    "CoverageResponse",
    "CoverageTotalsOut",
    "CreateRunRequest",
    "CreateUserRequest",
    "DailyStatsOut",
    "EngagementCreateRequest",
    "EngagementMemberCreateRequest",
    "EngagementMemberOut",
    "EngagementMemberUpdateRequest",
    "EngagementOut",
    "EngagementUpdateRequest",
    "ExecuteObjectiveRequest",
    "FindingCreateRequest",
    "FindingOut",
    "FindingUpdateRequest",
    "GraphEdgeCreateRequest",
    "GraphEdgeOut",
    "GraphNodeCreateRequest",
    "GraphNodeOut",
    "GraphOut",
    "GraphPathOut",
    "GraphPathsOut",
    "GraphSnapshotCreateRequest",
    "GraphSnapshotDiffOut",
    "GraphSnapshotOut",
    "KillChainCoverageOut",
    "KillChainStageCoverageOut",
    "KillSwitchOut",
    "KillchainEventOut",
    "KillchainTransitionRequest",
    "LLMMetricsOut",
    "LLMModelStatsOut",
    "LLMProfileCreateRequest",
    "LLMProfileOut",
    "LLMProfileUpdateRequest",
    "LLMRoleStatsOut",
    "LLMStatsResponse",
    "LLMTestResponse",
    "LogOut",
    "LoginRequest",
    "LoginResponse",
    "LogsPageOut",
    "McpHealthOut",
    "McpServerCreateRequest",
    "McpServerOut",
    "McpServerUpdateRequest",
    "McpToolPermissionInput",
    "McpToolPermissionOut",
    "ObjectiveCreateRequest",
    "ObjectiveOut",
    "ObjectiveUpdateRequest",
    "PlaybookCreateRequest",
    "PlaybookOut",
    "PlaybookRunOut",
    "PlaybookRunRequest",
    "PlaybookStepOut",
    "ReportCreateRequest",
    "ReportOut",
    "RunBudgetRequest",
    "RunStatsOut",
    "ScopeRuleCreateRequest",
    "ScopeRuleOut",
    "ScopeRuleUpdateRequest",
    "SessionOut",
    "ShellExecOut",
    "ShellExecRequest",
    "ShellSessionCreateRequest",
    "ShellSessionOut",
    "SkillCreateRequest",
    "SkillOut",
    "SkillVersionCreateRequest",
    "SkillVersionOut",
    "TargetAssetCreateRequest",
    "TargetAssetOut",
    "TargetAssetUpdateRequest",
    "ThreadCreateRequest",
    "ThreadOut",
    "ToolCallOut",
    "TotpRotateRequest",
    "TotpRotateResponse",
    "TrafficRecordCreateRequest",
    "TrafficRecordOut",
    "UpdateUserRequest",
    "UserCreatedResponse",
    "UserOut",
    "UserTotpResetResponse",
]
