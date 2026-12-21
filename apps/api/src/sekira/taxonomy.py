"""Kill-chain stage and ATT&CK catalog validation shared by Phase 1-3 services.

This module is intentionally dependency-light (only ``sekira_core`` and
``sekira.validation``) so services such as findings and playbooks can validate
stage/tactic/technique triples without importing the heavier objective/agent
runtime modules and creating an import cycle.
"""

from __future__ import annotations

from sekira_core.catalog import load_attack_catalog
from sekira_core.killchain import KillChainStage, definition_for_stage

from sekira.errors import AppError
from sekira.validation import ensure_no_nul


def validate_stage_and_tactic(
    target_stage: KillChainStage | str,
    attack_tactic: str | None,
    attack_technique: str | None,
) -> tuple[KillChainStage, str, str | None]:
    """Validate a kill-chain stage, its matching tactic, and catalog technique.

    ``attack_tactic`` may be omitted (it is derived from the stage). When it is
    supplied it must equal the stage's canonical tactic. ``attack_technique``
    must exist in the bundled ATT&CK catalog under that tactic.
    """

    try:
        stage = (
            target_stage
            if isinstance(target_stage, KillChainStage)
            else KillChainStage(target_stage)
        )
    except ValueError as exc:
        raise AppError(
            "validation_error", f"unknown target_stage: {target_stage!r}", status_code=422
        ) from exc
    definition = definition_for_stage(stage)
    tactic = definition.tactic
    if attack_tactic is not None and attack_tactic != tactic:
        raise AppError(
            "validation_error",
            f"attack_tactic must be {tactic} for stage {stage.value}",
            status_code=422,
        )
    technique = (
        ensure_no_nul(attack_technique, "attack_technique").strip() if attack_technique else None
    )
    if technique is not None:
        catalog = load_attack_catalog()
        valid = any(
            item.tactic == tactic and item.technique == technique for item in catalog.techniques
        )
        if not valid:
            raise AppError(
                "validation_error",
                f"attack_technique {technique!r} is not in the ATT&CK catalog for {tactic}",
                status_code=422,
            )
    return stage, tactic, technique


__all__ = ["validate_stage_and_tactic"]
