"""Engagement finding CRUD, validation, evidence linking, and SSE events.

Findings are the durable record of validated security observations. A finding
may link to an objective, company, target asset, graph node, evidence
artifacts, and ATT&CK/kill-chain metadata. Every create/update publishes
``finding.updated`` in the caller's transaction so dashboards and clients stay
in sync. Confirmed findings require evidence, and false positives require a
reason, matching the design contract.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import (
    FindingSeverity,
    FindingStatus,
)
from sekira_core.events import EventType
from sekira_core.killchain import KillChainStage, stage_for_tactic
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.graph import delete_finding_node, load_node, sync_finding_node
from sekira.models import (
    Artifact,
    Company,
    EngagementMember,
    Finding,
    GraphNode,
    Objective,
    TargetAsset,
)
from sekira.redaction import redact_data, redact_text
from sekira.taxonomy import validate_stage_and_tactic
from sekira.validation import ensure_json_safe, ensure_no_nul

MAX_TITLE_LENGTH = 500
MAX_TEXT_LENGTH = 16_000
MAX_EVIDENCE_ITEMS = 50


def _validate_severity(value: str) -> str:
    try:
        return FindingSeverity(value).value
    except ValueError as exc:
        raise AppError("validation_error", f"invalid severity: {value!r}", status_code=422) from exc


def _validate_status(value: str) -> str:
    try:
        return FindingStatus(value).value
    except ValueError as exc:
        raise AppError("validation_error", f"invalid status: {value!r}", status_code=422) from exc


def _clean_optional_text(
    value: str | None, field: str, *, limit: int = MAX_TEXT_LENGTH
) -> str | None:
    if value is None:
        return None
    normalized = redact_text(ensure_no_nul(value, field)).strip()
    if not normalized:
        return None
    if len(normalized) > limit:
        raise AppError(
            "validation_error", f"{field} must be at most {limit} characters", status_code=422
        )
    return normalized


def _normalize_evidence(evidence: Any) -> list[dict[str, Any]]:
    """Redact and validate evidence references (artifact/tool-call links)."""

    if evidence is None:
        return []
    if not isinstance(evidence, list):
        raise AppError("validation_error", "evidence must be a list", status_code=422)
    if len(evidence) > MAX_EVIDENCE_ITEMS:
        raise AppError(
            "validation_error",
            f"evidence must contain at most {MAX_EVIDENCE_ITEMS} items",
            status_code=422,
        )
    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(evidence):
        if not isinstance(item, dict):
            raise AppError(
                "validation_error", f"evidence[{index}] must be an object", status_code=422
            )
        safe_item = ensure_json_safe(item, f"evidence[{index}]")
        redacted = redact_data(safe_item)
        if not isinstance(redacted, dict):
            raise AppError(
                "validation_error", f"evidence[{index}] must be an object", status_code=422
            )
        normalized.append(redacted)
    return normalized


async def _validate_foreign_refs(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    objective_id: uuid.UUID | None,
    company_id: uuid.UUID | None,
    target_asset_id: uuid.UUID | None,
) -> None:
    if objective_id is not None:
        exists = (
            await db.execute(
                select(Objective.id).where(
                    Objective.id == objective_id, Objective.engagement_id == engagement_id
                )
            )
        ).scalar_one_or_none()
        if exists is None:
            raise AppError("not_found", "objective not found in this engagement", status_code=404)
    if company_id is not None:
        exists = (
            await db.execute(
                select(Company.id).where(
                    Company.id == company_id, Company.engagement_id == engagement_id
                )
            )
        ).scalar_one_or_none()
        if exists is None:
            raise AppError("not_found", "company not found in this engagement", status_code=404)
    if target_asset_id is not None:
        exists = (
            await db.execute(
                select(TargetAsset.id).where(
                    TargetAsset.id == target_asset_id, TargetAsset.engagement_id == engagement_id
                )
            )
        ).scalar_one_or_none()
        if exists is None:
            raise AppError(
                "not_found", "target asset not found in this engagement", status_code=404
            )


async def _validate_artifact_refs(
    db: AsyncSession, *, engagement_id: uuid.UUID, evidence: list[dict[str, Any]]
) -> None:
    """Ensure any artifact IDs referenced by evidence belong to the engagement."""

    artifact_ids: list[uuid.UUID] = []
    for item in evidence:
        raw = item.get("artifact_id")
        if isinstance(raw, str) and raw:
            try:
                artifact_ids.append(uuid.UUID(raw))
            except ValueError as exc:
                raise AppError(
                    "validation_error", "evidence.artifact_id must be a UUID", status_code=422
                ) from exc
    if not artifact_ids:
        return
    found = set(
        (
            await db.execute(
                select(Artifact.id).where(
                    Artifact.id.in_(artifact_ids), Artifact.engagement_id == engagement_id
                )
            )
        ).scalars()
    )
    missing = [str(item) for item in artifact_ids if item not in found]
    if missing:
        raise AppError(
            "not_found",
            "evidence references an artifact not found in this engagement",
            status_code=404,
            details={"artifact_ids": missing},
        )


async def _validate_graph_node(
    db: AsyncSession, *, engagement_id: uuid.UUID, node_id: uuid.UUID | None
) -> None:
    """Ensure an explicit finding graph-node link belongs to the engagement."""

    if node_id is None:
        return
    await load_node(db, node_id, engagement_id=engagement_id)


async def _sync_finding_graph(
    db: AsyncSession, finding: Finding, *, explicit_node_id: bool, source: str = "manual"
) -> None:
    """Keep an auto-created finding node in sync without overwriting manual links."""

    if explicit_node_id:
        # An explicit node_id (including null to unlink) always wins.
        return
    if finding.node_id is not None:
        linked = await db.get(GraphNode, finding.node_id)
        if linked is None or linked.kind != "vulnerability":
            return
        properties = linked.properties or {}
        if properties.get("finding_id") != str(finding.id):
            return
    node = await sync_finding_node(db, finding, source=source)
    finding.node_id = node.id
    # Setting node_id triggers an UPDATE; stamp updated_at explicitly so the
    # onupdate server expression does not expire the attribute for the caller.
    finding.updated_at = datetime.now(UTC)
    await db.flush()


async def _validate_owner(
    db: AsyncSession, *, engagement_id: uuid.UUID, owner_id: uuid.UUID | None
) -> None:
    """Ensure a finding owner is a member of the finding's engagement."""

    if owner_id is None:
        return
    exists = (
        await db.execute(
            select(EngagementMember.user_id).where(
                EngagementMember.engagement_id == engagement_id,
                EngagementMember.user_id == owner_id,
            )
        )
    ).scalar_one_or_none()
    if exists is None:
        raise AppError("not_found", "owner not found in this engagement", status_code=404)


async def publish_finding_updated(db: AsyncSession, finding: Finding) -> None:
    await publish_event(
        db,
        EventType.FINDING_UPDATED,
        {
            "finding_id": str(finding.id),
            "status": finding.status,
            "severity": finding.severity,
        },
        engagement_id=finding.engagement_id,
    )


def _technique_tactic(technique: str | None) -> str | None:
    if not technique:
        return None
    normalized = technique.strip().upper()
    for item in load_attack_catalog().techniques:
        if item.technique == normalized:
            return item.tactic
    return None


def _resolve_attack_metadata(
    stage_value: KillChainStage | str | None,
    tactic: str | None,
    technique: str | None,
) -> tuple[KillChainStage | None, str | None, str | None]:
    """Normalize ATT&CK metadata; infer stage/tactic from a valid technique.

    LLM/agent callers often know the technique ID (for example T1190) while
    picking the wrong kill-chain stage. Prefer the catalog taxonomy when it
    resolves the technique so a slightly inconsistent request does not discard
    a valid finding; strict validation still runs on the normalized triple.
    """

    normalized_tactic = tactic.strip().upper() if tactic else None
    normalized_technique = technique.strip().upper() if technique else None
    if stage_value is None:
        if normalized_tactic is None and normalized_technique is None:
            return None, None, None
        inferred_tactic = normalized_tactic or _technique_tactic(normalized_technique)
        if inferred_tactic is None:
            raise AppError(
                "validation_error",
                "killchain_stage is required when attack metadata is supplied",
                status_code=422,
            )
        try:
            inferred_stage = stage_for_tactic(inferred_tactic)
        except ValueError as exc:
            raise AppError(
                "validation_error", f"unknown ATT&CK tactic: {tactic!r}", status_code=422
            ) from exc
        return validate_stage_and_tactic(inferred_stage, inferred_tactic, normalized_technique)
    try:
        return validate_stage_and_tactic(stage_value, normalized_tactic, normalized_technique)
    except AppError:
        technique_tactic = _technique_tactic(normalized_technique)
        if technique_tactic:
            inferred_stage = stage_for_tactic(technique_tactic)
            return validate_stage_and_tactic(inferred_stage, technique_tactic, normalized_technique)
        raise


async def create_finding(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    title: str,
    severity: str = FindingSeverity.MEDIUM.value,
    cvss: float | None = None,
    status: str = FindingStatus.OPEN.value,
    category: str | None = None,
    cwe: str | None = None,
    owasp: str | None = None,
    killchain_stage: KillChainStage | str | None = None,
    attack_tactic: str | None = None,
    attack_technique: str | None = None,
    objective_id: uuid.UUID | None = None,
    company_id: uuid.UUID | None = None,
    target_asset_id: uuid.UUID | None = None,
    description: str | None = None,
    impact: str | None = None,
    remediation: str | None = None,
    reproduction_steps: str | None = None,
    evidence: Any = None,
    node_id: uuid.UUID | None = None,
    owner_id: uuid.UUID | None = None,
    false_positive_reason: str | None = None,
    created_by: uuid.UUID | None = None,
    verified_by: uuid.UUID | None = None,
    source: str = "manual",
) -> Finding:
    """Create one finding and publish ``finding.updated``."""

    normalized_title = redact_text(ensure_no_nul(title, "title")).strip()
    if not normalized_title:
        raise AppError("validation_error", "title must not be empty", status_code=422)
    if len(normalized_title) > MAX_TITLE_LENGTH:
        raise AppError(
            "validation_error",
            f"title must be at most {MAX_TITLE_LENGTH} characters",
            status_code=422,
        )
    normalized_severity = _validate_severity(severity)
    normalized_status = _validate_status(status)
    if cvss is not None and not (0.0 <= cvss <= 10.0):
        raise AppError("validation_error", "cvss must be between 0 and 10", status_code=422)
    stage, tactic, technique = _resolve_attack_metadata(
        killchain_stage, attack_tactic, attack_technique
    )
    await _validate_foreign_refs(
        db,
        engagement_id=engagement_id,
        objective_id=objective_id,
        company_id=company_id,
        target_asset_id=target_asset_id,
    )
    await _validate_owner(db, engagement_id=engagement_id, owner_id=owner_id)
    await _validate_graph_node(db, engagement_id=engagement_id, node_id=node_id)
    normalized_evidence = _normalize_evidence(evidence)
    await _validate_artifact_refs(db, engagement_id=engagement_id, evidence=normalized_evidence)
    normalized_false_positive = _clean_optional_text(
        false_positive_reason, "false_positive_reason", limit=4_000
    )
    now = datetime.now(UTC)
    # A confirmed finding needs validated evidence; a false positive needs a reason.
    verified_at = now if normalized_status == FindingStatus.CONFIRMED.value else None
    if normalized_status == FindingStatus.CONFIRMED.value and not normalized_evidence:
        raise AppError(
            "validation_error",
            "a confirmed finding requires at least one evidence item",
            status_code=422,
        )
    if normalized_status == FindingStatus.FALSE_POSITIVE.value and not normalized_false_positive:
        raise AppError(
            "validation_error",
            "a false positive finding requires false_positive_reason",
            status_code=422,
        )
    finding = Finding(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        objective_id=objective_id,
        company_id=company_id,
        title=normalized_title,
        severity=normalized_severity,
        cvss=cvss,
        status=normalized_status,
        category=_clean_optional_text(category, "category", limit=128),
        cwe=_clean_optional_text(cwe, "cwe", limit=32),
        owasp=_clean_optional_text(owasp, "owasp", limit=64),
        killchain_stage=stage,
        attack_tactic=tactic,
        attack_technique=technique,
        target_asset_id=target_asset_id,
        description=_clean_optional_text(description, "description"),
        impact=_clean_optional_text(impact, "impact"),
        remediation=_clean_optional_text(remediation, "remediation"),
        reproduction_steps=_clean_optional_text(reproduction_steps, "reproduction_steps"),
        evidence=normalized_evidence,
        node_id=node_id,
        owner_id=owner_id,
        verified_by=verified_by if verified_at is not None else None,
        verified_at=verified_at,
        false_positive_reason=normalized_false_positive,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(finding)
    await db.flush()
    await _sync_finding_graph(db, finding, explicit_node_id=node_id is not None, source=source)
    await publish_finding_updated(db, finding)
    return finding


async def load_finding(db: AsyncSession, finding_id: uuid.UUID) -> Finding:
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if finding is None:
        raise AppError("not_found", "finding not found", status_code=404)
    return finding


async def list_findings(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    severity: str | None = None,
    status: str | None = None,
    objective_id: uuid.UUID | None = None,
    company_id: uuid.UUID | None = None,
    target_asset_id: uuid.UUID | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Finding]:
    query = select(Finding).where(Finding.engagement_id == engagement_id)
    if severity is not None:
        query = query.where(Finding.severity == _validate_severity(severity))
    if status is not None:
        query = query.where(Finding.status == _validate_status(status))
    if objective_id is not None:
        query = query.where(Finding.objective_id == objective_id)
    if company_id is not None:
        query = query.where(Finding.company_id == company_id)
    if target_asset_id is not None:
        query = query.where(Finding.target_asset_id == target_asset_id)
    rows = await db.execute(
        query.order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(max(1, min(limit, 500)))
        .offset(max(0, offset))
    )
    return list(rows.scalars())


async def update_finding(
    db: AsyncSession,
    *,
    finding: Finding,
    title: str | None = None,
    severity: str | None = None,
    cvss: float | None = None,
    cvss_provided: bool = False,
    status: str | None = None,
    category: str | None = None,
    category_provided: bool = False,
    cwe: str | None = None,
    cwe_provided: bool = False,
    owasp: str | None = None,
    owasp_provided: bool = False,
    killchain_stage: KillChainStage | str | None = None,
    killchain_stage_provided: bool = False,
    attack_tactic: str | None = None,
    attack_technique: str | None = None,
    objective_id: uuid.UUID | None = None,
    objective_id_provided: bool = False,
    company_id: uuid.UUID | None = None,
    company_id_provided: bool = False,
    target_asset_id: uuid.UUID | None = None,
    target_asset_id_provided: bool = False,
    description: str | None = None,
    description_provided: bool = False,
    impact: str | None = None,
    impact_provided: bool = False,
    remediation: str | None = None,
    remediation_provided: bool = False,
    reproduction_steps: str | None = None,
    reproduction_steps_provided: bool = False,
    evidence: Any = None,
    evidence_provided: bool = False,
    node_id: uuid.UUID | None = None,
    node_id_provided: bool = False,
    owner_id: uuid.UUID | None = None,
    owner_id_provided: bool = False,
    verified_by: uuid.UUID | None = None,
    false_positive_reason: str | None = None,
    false_positive_reason_provided: bool = False,
    source: str = "manual",
) -> Finding:
    """Apply a partial update and publish ``finding.updated``."""

    now = datetime.now(UTC)
    if title is not None:
        normalized_title = redact_text(ensure_no_nul(title, "title")).strip()
        if not normalized_title or len(normalized_title) > MAX_TITLE_LENGTH:
            raise AppError(
                "validation_error",
                f"title must be between 1 and {MAX_TITLE_LENGTH} characters",
                status_code=422,
            )
        finding.title = normalized_title
    if severity is not None:
        finding.severity = _validate_severity(severity)
    if cvss_provided:
        if cvss is not None and not (0.0 <= cvss <= 10.0):
            raise AppError("validation_error", "cvss must be between 0 and 10", status_code=422)
        finding.cvss = cvss
    if objective_id_provided:
        finding.objective_id = objective_id
    if company_id_provided:
        finding.company_id = company_id
    if target_asset_id_provided:
        finding.target_asset_id = target_asset_id
    if node_id_provided:
        await _validate_graph_node(db, engagement_id=finding.engagement_id, node_id=node_id)
        if node_id is None:
            await delete_finding_node(db, finding)
        finding.node_id = node_id
    await _validate_foreign_refs(
        db,
        engagement_id=finding.engagement_id,
        objective_id=finding.objective_id,
        company_id=finding.company_id,
        target_asset_id=finding.target_asset_id,
    )
    if killchain_stage_provided or attack_tactic is not None or attack_technique is not None:
        if killchain_stage_provided and killchain_stage is None:
            finding.killchain_stage = None
            finding.attack_tactic = None
            finding.attack_technique = None
        else:
            stage_input = (
                killchain_stage if killchain_stage is not None else finding.killchain_stage
            )
            tactic_input = attack_tactic if attack_tactic is not None else finding.attack_tactic
            technique_input = (
                attack_technique if attack_technique is not None else finding.attack_technique
            )
            stage, tactic, technique = _resolve_attack_metadata(
                stage_input, tactic_input, technique_input
            )
            finding.killchain_stage = stage
            finding.attack_tactic = tactic
            finding.attack_technique = technique
    if category_provided:
        finding.category = _clean_optional_text(category, "category", limit=128)
    if cwe_provided:
        finding.cwe = _clean_optional_text(cwe, "cwe", limit=32)
    if owasp_provided:
        finding.owasp = _clean_optional_text(owasp, "owasp", limit=64)
    if description_provided:
        finding.description = _clean_optional_text(description, "description")
    if impact_provided:
        finding.impact = _clean_optional_text(impact, "impact")
    if remediation_provided:
        finding.remediation = _clean_optional_text(remediation, "remediation")
    if reproduction_steps_provided:
        finding.reproduction_steps = _clean_optional_text(reproduction_steps, "reproduction_steps")
    if evidence_provided:
        normalized_evidence = _normalize_evidence(evidence)
        await _validate_artifact_refs(
            db, engagement_id=finding.engagement_id, evidence=normalized_evidence
        )
        finding.evidence = normalized_evidence
    if owner_id_provided:
        await _validate_owner(db, engagement_id=finding.engagement_id, owner_id=owner_id)
        finding.owner_id = owner_id
    if false_positive_reason_provided:
        finding.false_positive_reason = _clean_optional_text(
            false_positive_reason, "false_positive_reason", limit=4_000
        )
    if status is not None:
        normalized_status = _validate_status(status)
        if normalized_status == FindingStatus.CONFIRMED.value:
            finding.verified_by = verified_by
            finding.verified_at = now
        else:
            # Verification metadata belongs only to confirmed findings.
            finding.verified_by = None
            finding.verified_at = None
        finding.status = normalized_status
    # Re-check invariants against the final state so a PATCH that only clears
    # evidence/reason cannot bypass the confirmed/false-positive rules.
    if finding.status == FindingStatus.CONFIRMED.value and not finding.evidence:
        raise AppError(
            "validation_error",
            "a confirmed finding requires at least one evidence item",
            status_code=422,
        )
    if finding.status == FindingStatus.FALSE_POSITIVE.value and not finding.false_positive_reason:
        raise AppError(
            "validation_error",
            "a false positive finding requires false_positive_reason",
            status_code=422,
        )
    finding.updated_at = now
    await db.flush()
    await _sync_finding_graph(db, finding, explicit_node_id=node_id_provided, source=source)
    await publish_finding_updated(db, finding)
    return finding


async def delete_finding(db: AsyncSession, finding: Finding) -> None:
    """Delete one finding and its auto-created graph node/edges."""

    await delete_finding_node(db, finding)
    await db.delete(finding)
    await db.flush()


def finding_evidence_summary(finding: Finding) -> list[dict[str, Any]]:
    """Return redacted evidence metadata safe to render in APIs/SSE."""

    items = finding.evidence if isinstance(finding.evidence, list) else []
    return [redact_data(item) for item in items if isinstance(item, dict)]


__all__ = [
    "MAX_TEXT_LENGTH",
    "MAX_TITLE_LENGTH",
    "create_finding",
    "delete_finding",
    "finding_evidence_summary",
    "list_findings",
    "load_finding",
    "publish_finding_updated",
    "update_finding",
]
