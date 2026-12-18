"""Loader for the bundled MITRE ATT&CK technique catalog."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

from sekira_core.killchain import KillChainStage, tactic_for_stage


@dataclass(frozen=True, slots=True)
class CatalogTechnique:
    tactic: str
    technique: str
    name: str
    parent: str | None
    url: str


@dataclass(frozen=True, slots=True)
class AttackCatalog:
    source: str
    source_file: str
    license: str
    tactics: tuple[dict[str, str], ...]
    techniques: tuple[CatalogTechnique, ...]

    def tactics_for_stage(self, stage: KillChainStage | str) -> tuple[CatalogTechnique, ...]:
        tactic = tactic_for_stage(stage)
        return tuple(item for item in self.techniques if item.tactic == tactic)


@lru_cache(maxsize=1)
def load_attack_catalog() -> AttackCatalog:
    """Load and validate the bundled catalog (cached per process)."""

    resource = files("sekira_core").joinpath("data/attack_techniques.json")
    raw: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    techniques = tuple(
        CatalogTechnique(
            tactic=str(row["tactic"]),
            technique=str(row["technique"]),
            name=str(row["name"]),
            parent=str(row["parent"]) if row.get("parent") else None,
            url=str(row["url"]),
        )
        for row in raw["techniques"]
    )
    return AttackCatalog(
        source=str(raw["source"]),
        source_file=str(raw["source_file"]),
        license=str(raw["license"]),
        tactics=tuple(raw["tactics"]),
        techniques=techniques,
    )
