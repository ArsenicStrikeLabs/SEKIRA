"""Canonical SEKIRA kill-chain stages and their MITRE ATT&CK tactic mapping.

The order and values are fixed by ``docs/dev/architecture/kill-chain.md``. They are used
verbatim in the PostgreSQL ``killchain_stage`` enum, the graph, and the UI.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class KillChainStage(StrEnum):
    """The 14 canonical kill-chain stages, in forward execution order."""

    RECONNAISSANCE = "reconnaissance"
    RESOURCE_DEVELOPMENT = "resource_development"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


@dataclass(frozen=True, slots=True)
class StageDefinition:
    """Static metadata for one kill-chain stage."""

    order: int
    stage: KillChainStage
    tactic: str
    tactic_name: str
    simulation_focus: str

    @property
    def requires_critical_approval(self) -> bool:
        """High-impact stages that always require ``critical`` approval."""

        return self.stage in CRITICAL_APPROVAL_STAGES


STAGE_DEFINITIONS: tuple[StageDefinition, ...] = (
    StageDefinition(
        1,
        KillChainStage.RECONNAISSANCE,
        "TA0043",
        "Reconnaissance",
        "Map assets and attack surface within scope",
    ),
    StageDefinition(
        2,
        KillChainStage.RESOURCE_DEVELOPMENT,
        "TA0042",
        "Resource Development",
        "Prepare playbooks, skills, and simulation tools",
    ),
    StageDefinition(
        3,
        KillChainStage.INITIAL_ACCESS,
        "TA0001",
        "Initial Access",
        "Gain the first entry point",
    ),
    StageDefinition(
        4,
        KillChainStage.EXECUTION,
        "TA0002",
        "Execution",
        "Execute actions on the simulated target",
    ),
    StageDefinition(
        5,
        KillChainStage.PERSISTENCE,
        "TA0003",
        "Persistence",
        "Simulate persistence on a lab/dummy target",
    ),
    StageDefinition(
        6,
        KillChainStage.PRIVILEGE_ESCALATION,
        "TA0004",
        "Privilege Escalation",
        "Simulated privilege escalation",
    ),
    StageDefinition(
        7,
        KillChainStage.DEFENSE_EVASION,
        "TA0005",
        "Defense Evasion",
        "Visibility and controlled evasion testing",
    ),
    StageDefinition(
        8,
        KillChainStage.CREDENTIAL_ACCESS,
        "TA0006",
        "Credential Access",
        "Simulated credential access",
    ),
    StageDefinition(
        9,
        KillChainStage.DISCOVERY,
        "TA0007",
        "Discovery",
        "Enumerate hosts, accounts, and services",
    ),
    StageDefinition(
        10,
        KillChainStage.LATERAL_MOVEMENT,
        "TA0008",
        "Lateral Movement",
        "Move between hosts within scope",
    ),
    StageDefinition(
        11,
        KillChainStage.COLLECTION,
        "TA0009",
        "Collection",
        "Collect dummy data",
    ),
    StageDefinition(
        12,
        KillChainStage.COMMAND_AND_CONTROL,
        "TA0011",
        "Command and Control",
        "Simulated C2 channel",
    ),
    StageDefinition(
        13,
        KillChainStage.EXFILTRATION,
        "TA0010",
        "Exfiltration",
        "Exfiltrate dummy data to a lab destination",
    ),
    StageDefinition(
        14,
        KillChainStage.IMPACT,
        "TA0040",
        "Impact",
        "Controlled impact simulation on a dummy target",
    ),
)

CRITICAL_APPROVAL_STAGES: frozenset[KillChainStage] = frozenset(
    {
        KillChainStage.PERSISTENCE,
        KillChainStage.EXFILTRATION,
        KillChainStage.IMPACT,
    }
)

STAGE_BY_STAGE: dict[KillChainStage, StageDefinition] = {
    definition.stage: definition for definition in STAGE_DEFINITIONS
}
STAGE_BY_TACTIC: dict[str, StageDefinition] = {
    definition.tactic: definition for definition in STAGE_DEFINITIONS
}


def definition_for_stage(stage: KillChainStage | str) -> StageDefinition:
    """Return the definition for a stage value, raising ``ValueError`` if unknown."""

    try:
        normalized = KillChainStage(stage)
    except ValueError as exc:
        raise ValueError(f"Unknown kill-chain stage: {stage!r}") from exc
    return STAGE_BY_STAGE[normalized]


def definition_for_tactic(tactic: str) -> StageDefinition:
    """Return the stage definition mapped to a MITRE ATT&CK tactic ID."""

    try:
        return STAGE_BY_TACTIC[tactic]
    except KeyError as exc:
        raise ValueError(f"Unknown ATT&CK tactic: {tactic!r}") from exc


def stage_for_tactic(tactic: str) -> KillChainStage:
    """Return the kill-chain stage mapped to a MITRE ATT&CK tactic ID."""

    return definition_for_tactic(tactic).stage


def tactic_for_stage(stage: KillChainStage | str) -> str:
    """Return the MITRE ATT&CK tactic ID for a kill-chain stage."""

    return definition_for_stage(stage).tactic


# SQLAlchemy / Alembic consume this ordered tuple to create the PostgreSQL enum.
KILL_CHAIN_STAGE_VALUES: tuple[str, ...] = tuple(stage.value for stage in KillChainStage)
