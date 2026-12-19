"""Shared SEKIRA domain primitives.

This package is imported by both the control plane (API) and the execution
worker so that kill-chain stages, roles, and event names cannot drift between
processes.
"""

from sekira_core.events import EventEnvelope, EventType
from sekira_core.killchain import STAGE_DEFINITIONS, KillChainStage, StageDefinition
from sekira_core.model_ref import SUPPORTED_LLM_PROVIDERS, ModelRef, parse_model_ref
from sekira_core.roles import Role

__all__ = [
    "STAGE_DEFINITIONS",
    "SUPPORTED_LLM_PROVIDERS",
    "EventEnvelope",
    "EventType",
    "KillChainStage",
    "ModelRef",
    "Role",
    "StageDefinition",
    "parse_model_ref",
]
