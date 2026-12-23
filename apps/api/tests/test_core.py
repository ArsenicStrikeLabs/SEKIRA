"""Pure-domain tests for kill-chain, roles, catalog, and event contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sekira_core.catalog import load_attack_catalog
from sekira_core.events import PERSISTABLE_EVENT_TYPES, EventEnvelope, EventType
from sekira_core.killchain import (
    KILL_CHAIN_STAGE_VALUES,
    KillChainStage,
    definition_for_stage,
    definition_for_tactic,
    stage_for_tactic,
    tactic_for_stage,
)
from sekira_core.roles import ROLE_VALUES, Role, has_any_role, normalize_roles

from sekira.config import Settings
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types
from sekira.security import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_totp,
)


def test_killchain_stage_order_and_tactic_mapping() -> None:
    expected = [
        "reconnaissance",
        "resource_development",
        "initial_access",
        "execution",
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "collection",
        "command_and_control",
        "exfiltration",
        "impact",
    ]
    assert list(KILL_CHAIN_STAGE_VALUES) == expected
    assert [definition.order for definition in map(definition_for_stage, KillChainStage)] == list(
        range(1, 15)
    )
    assert tactic_for_stage(KillChainStage.LATERAL_MOVEMENT) == "TA0008"
    assert stage_for_tactic("TA0011") is KillChainStage.COMMAND_AND_CONTROL
    assert definition_for_tactic("TA0040").requires_critical_approval is True
    assert definition_for_stage("persistence").requires_critical_approval is True
    assert definition_for_stage("reconnaissance").requires_critical_approval is False
    with pytest.raises(ValueError, match="Unknown kill-chain stage"):
        definition_for_stage("not-a-stage")
    with pytest.raises(ValueError, match="Unknown ATT&CK tactic"):
        definition_for_tactic("TA9999")


def test_attack_catalog_covers_every_stage_and_validates_technique_shape() -> None:
    catalog = load_attack_catalog()
    assert len(catalog.techniques) > 700
    tactics = {item.tactic for item in catalog.techniques}
    expected_tactics = {definition_for_stage(stage).tactic for stage in KillChainStage}
    assert tactics == expected_tactics
    for stage in KillChainStage:
        assert catalog.tactics_for_stage(stage), f"no techniques for {stage}"
    for item in catalog.techniques:
        assert item.technique.startswith("T")
        assert item.tactic.startswith("TA")
        assert item.name
        assert item.url.startswith("https://attack.mitre.org/techniques/")
        if "." in item.technique:
            assert item.parent == item.technique.split(".")[0]
    assert catalog.techniques[0].tactic == "TA0001"


def test_roles_normalization_and_membership() -> None:
    assert set(ROLE_VALUES) == {"admin", "operator", "viewer", "auditor"}
    assert normalize_roles(["admin", Role.VIEWER]) == frozenset({Role.ADMIN, Role.VIEWER})
    assert has_any_role({"viewer"}, {"admin", "operator"}) is False
    assert has_any_role({"operator"}, {"admin", "operator"}) is True
    with pytest.raises(ValueError, match="Unknown role"):
        normalize_roles(["root"])


def test_event_envelope_contract() -> None:
    engagement_id = uuid4()
    envelope = EventEnvelope(
        type=EventType.KILLCHAIN_UPDATED,
        ts=datetime(2026, 12, 18, 10, 0, tzinfo=UTC),
        engagement_id=engagement_id,
        data={"from_stage": "discovery", "to_stage": "lateral_movement"},
    )
    payload = envelope.model_dump(mode="json")
    assert payload["v"] == 1
    assert payload["type"] == "killchain.updated"
    assert payload["ts"] == "2026-12-18T10:00:00.000Z"
    assert payload["engagement_id"] == str(engagement_id)
    assert EventType.RESYNC not in PERSISTABLE_EVENT_TYPES
    with pytest.raises(ValidationError):
        EventEnvelope(type="not.an.event")  # type: ignore[arg-type]


def test_stream_scope_matching() -> None:
    engagement_a = uuid4()
    engagement_b = uuid4()
    scope = StreamScope(engagement_id=engagement_a, event_types=frozenset({EventType.LOG}))
    record = EventEnvelope(
        type=EventType.LOG, engagement_id=engagement_a, data={"message": "hello"}
    )
    from sekira.events.service import EventRecord

    event = EventRecord(
        id=1,
        engagement_id=engagement_a,
        run_id=None,
        type=EventType.LOG,
        data={"message": "hello"},
        created_at=datetime.now(UTC),
        envelope=record,
    )
    assert scope.matches(event) is True
    other = EventRecord(
        id=2,
        engagement_id=engagement_b,
        run_id=None,
        type=EventType.LOG,
        data={},
        created_at=datetime.now(UTC),
        envelope=record.model_copy(update={"engagement_id": engagement_b}),
    )
    assert scope.matches(other) is False
    filtered = StreamScope(engagement_id=engagement_a, event_types=frozenset({EventType.TOOL_CALL}))
    assert filtered.matches(event) is False
    global_scope = StreamScope(engagement_id=None, allow_global_notifications=True)
    global_event = EventRecord(
        id=3,
        engagement_id=None,
        run_id=None,
        type=EventType.SYSTEM_KILLSWITCH,
        data={},
        created_at=datetime.now(UTC),
        envelope=record.model_copy(update={"type": EventType.SYSTEM_KILLSWITCH}),
    )
    assert global_scope.matches(global_event) is True

    viewer_scope = StreamScope(engagement_id=None, allow_global_notifications=False)
    resource_event = EventRecord(
        id=4,
        engagement_id=None,
        run_id=None,
        type=EventType.RESOURCE_CHANGED,
        data={"resource": "findings", "action": "delete", "resource_id": None},
        created_at=datetime.now(UTC),
        envelope=record.model_copy(
            update={
                "type": EventType.RESOURCE_CHANGED,
                "engagement_id": None,
                "data": {"resource": "findings", "action": "delete", "resource_id": None},
            }
        ),
    )
    assert viewer_scope.matches(resource_event) is True


def test_parse_stream_filters() -> None:
    assert parse_last_event_id(None) is None
    assert parse_last_event_id("") is None
    assert parse_last_event_id("42") == 42
    assert parse_types(None) is None
    assert parse_types("") is None
    assert parse_types("log, killchain.updated") == frozenset(
        {EventType.LOG, EventType.KILLCHAIN_UPDATED}
    )
    from sekira.errors import AppError

    with pytest.raises(AppError):
        parse_last_event_id("abc")
    with pytest.raises(AppError):
        parse_last_event_id("-1")
    with pytest.raises(AppError):
        parse_types("log,nope")
    with pytest.raises(AppError):
        parse_types("resync")


def test_llm_generation_params_support_enable_thinking_toggle() -> None:
    from sekira.llm_runtime import LLMGenerationParams

    params = LLMGenerationParams.model_validate({"enable_thinking": False})
    assert params.enable_thinking is False
    with pytest.raises(ValidationError):
        LLMGenerationParams.model_validate({"enable_thinking": "not-a-bool"})


def test_password_and_totp_primitives() -> None:
    password = "correct-horse-battery"
    password_hash = hash_password(password)
    assert password_hash.startswith("$argon2id$")
    assert verify_password(password, password_hash) is True
    assert verify_password("wrong-password", password_hash) is False
    with pytest.raises(ValueError, match="at least"):
        validate_password_strength("short")

    secret = generate_totp_secret()
    encrypted = encrypt_totp_secret(secret, "x" * 32)
    assert secret not in encrypted
    assert decrypt_totp_secret(encrypted, "x" * 32) == secret
    with pytest.raises(ValueError, match="could not be decrypted"):
        decrypt_totp_secret(encrypted, "y" * 32)

    import pyotp

    code = pyotp.TOTP(secret).now()
    assert verify_totp(secret, code, valid_window=0) is True
    assert verify_totp(secret, "000000", valid_window=0) is False
    assert verify_totp(secret, "abc", valid_window=0) is False


def test_settings_validate_secret_and_production_cookie() -> None:
    totp_key = "t" * 40
    with pytest.raises(ValidationError):
        Settings(secret_key="too-short", totp_encryption_key=totp_key)
    with pytest.raises(ValidationError):
        Settings(
            secret_key="x" * 32,
            totp_encryption_key=totp_key,
            env="production",
            session_cookie_secure=False,
        )
    http_settings = Settings(
        secret_key="x" * 32,
        totp_encryption_key=totp_key,
        session_cookie_secure=False,
        trusted_origins="",
    )
    assert http_settings.trusted_origin_set == frozenset()
    trusted = Settings(
        secret_key="x" * 32,
        totp_encryption_key=totp_key,
        trusted_origins="https://a.test, https://b.test/",
    )
    assert trusted.trusted_origin_set == frozenset({"https://a.test", "https://b.test"})
    with pytest.raises(ValidationError):
        Settings(secret_key="x" * 32, totp_encryption_key=totp_key, api_prefix="api/v1")
    with pytest.raises(ValidationError):
        Settings(
            secret_key="x" * 32,
            totp_encryption_key=totp_key,
            session_ttl_seconds=10,
        )
