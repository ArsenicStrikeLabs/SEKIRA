"""Per-event payload schemas used before persisting events."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sekira_core.events import PERSISTABLE_EVENT_TYPES, EventType


class _EventData(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class RunStartedData(_EventData):
    run_id: str
    objective_id: str
    stage: str


class RunFinishedData(_EventData):
    run_id: str
    status: str
    usage: dict[str, Any] = Field(default_factory=dict)


class AgentMessageDeltaData(_EventData):
    run_id: str
    message_id: str
    delta: str


class AgentChatMessageData(_EventData):
    thread_id: str
    message_id: str
    role: str


class ToolCallData(_EventData):
    run_id: str
    tool_name: str
    status: str


class ToolResultData(_EventData):
    run_id: str
    tool_name: str
    status: str


class ShellOutputData(_EventData):
    session_id: str
    chunk: str
    seq: int


class C2SessionUpdatedData(_EventData):
    c2_session_id: str
    status: str
    last_checkin_at: str


class LogData(_EventData):
    level: str = "info"
    source: str = "sekira"
    message: str
    attrs: dict[str, Any] = Field(default_factory=dict)


class TrafficRecordData(_EventData):
    traffic_id: str
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)


class GraphUpdatedData(_EventData):
    node_ids: list[str] = Field(default_factory=list)
    edge_ids: list[str] = Field(default_factory=list)
    stage: str | None = None
    technique: str | None = None


class KillchainUpdatedData(_EventData):
    objective_id: str
    from_stage: str
    to_stage: str
    tactic: str
    technique: str


class ObjectiveUpdatedData(_EventData):
    objective_id: str
    status: str
    progress: float | int | str


class FindingUpdatedData(_EventData):
    finding_id: str
    status: str
    severity: str


class StatsUpdatedData(_EventData):
    model_config = ConfigDict(extra="allow", allow_inf_nan=False)


class PlaybookRunUpdatedData(_EventData):
    run_id: str
    playbook_id: str
    status: str


class PlaybookStepUpdatedData(_EventData):
    run_id: str
    step_key: str
    status: str
    attempt: int = 1


class ApprovalRequestedData(_EventData):
    approval_id: str
    risk_level: str


class ApprovalDecidedData(_EventData):
    approval_id: str
    status: str


class ReportReadyData(_EventData):
    report_id: str
    artifact_id: str


class SystemKillswitchData(_EventData):
    scope: str
    target_id: str | None = None


class ResourceChangedData(_EventData):
    resource: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=32)
    resource_id: str | None = None


PAYLOAD_MODELS: dict[EventType, type[BaseModel]] = {
    EventType.RUN_STARTED: RunStartedData,
    EventType.RUN_FINISHED: RunFinishedData,
    EventType.AGENT_MESSAGE_DELTA: AgentMessageDeltaData,
    EventType.AGENT_CHAT_MESSAGE: AgentChatMessageData,
    EventType.TOOL_CALL: ToolCallData,
    EventType.TOOL_RESULT: ToolResultData,
    EventType.SHELL_OUTPUT: ShellOutputData,
    EventType.C2_SESSION_UPDATED: C2SessionUpdatedData,
    EventType.LOG: LogData,
    EventType.TRAFFIC_RECORD: TrafficRecordData,
    EventType.GRAPH_UPDATED: GraphUpdatedData,
    EventType.KILLCHAIN_UPDATED: KillchainUpdatedData,
    EventType.OBJECTIVE_UPDATED: ObjectiveUpdatedData,
    EventType.FINDING_UPDATED: FindingUpdatedData,
    EventType.STATS_UPDATED: StatsUpdatedData,
    EventType.PLAYBOOK_RUN_UPDATED: PlaybookRunUpdatedData,
    EventType.PLAYBOOK_STEP_UPDATED: PlaybookStepUpdatedData,
    EventType.APPROVAL_REQUESTED: ApprovalRequestedData,
    EventType.APPROVAL_DECIDED: ApprovalDecidedData,
    EventType.REPORT_READY: ReportReadyData,
    EventType.SYSTEM_KILLSWITCH: SystemKillswitchData,
    EventType.RESOURCE_CHANGED: ResourceChangedData,
}


def validate_event_payload(event_type: EventType, data: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize an event payload, rejecting non-finite JSON."""

    if event_type not in PERSISTABLE_EVENT_TYPES:
        raise ValueError("resync events cannot be persisted")
    if not isinstance(data, dict):
        raise ValueError("event payload must be a JSON object")
    model = PAYLOAD_MODELS[event_type]
    validated = model.model_validate(data).model_dump(mode="json")
    # NaN/Infinity are accepted by Python's json module but rejected by JSONB.
    json.dumps(validated, allow_nan=False)
    return validated


__all__ = ["PAYLOAD_MODELS", "ValidationError", "validate_event_payload"]
