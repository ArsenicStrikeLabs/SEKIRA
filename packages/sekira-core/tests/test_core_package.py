"""Tests for the shared sekira-core package."""

from __future__ import annotations

from sekira_core.catalog import load_attack_catalog
from sekira_core.events import EventEnvelope, EventType
from sekira_core.killchain import KILL_CHAIN_STAGE_VALUES, KillChainStage
from sekira_core.roles import Role


def test_killchain_stage_values() -> None:
    assert len(KillChainStage) == 14
    assert len(KILL_CHAIN_STAGE_VALUES) == 14
    assert KillChainStage.COMMAND_AND_CONTROL.value == "command_and_control"


def test_catalog_contains_all_canonical_tactics() -> None:
    catalog = load_attack_catalog()
    tactics = {item.tactic for item in catalog.techniques}
    assert len(tactics) == 14
    assert all(item.technique for item in catalog.techniques)
    assert len(catalog.techniques) == 852


def test_event_and_role_enums() -> None:
    assert EventType.KILLCHAIN_UPDATED.value == "killchain.updated"
    envelope = EventEnvelope(type=EventType.LOG, data={"message": "ok"})
    assert envelope.v == 1
    assert Role.ADMIN.value == "admin"
