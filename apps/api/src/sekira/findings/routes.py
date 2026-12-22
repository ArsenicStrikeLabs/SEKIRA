"""Engagement finding listing, creation, and updates."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.findings import (
    create_finding,
    delete_finding,
    list_findings,
    load_finding,
    update_finding,
)
from sekira.findings.schemas import (
    FindingCreateRequest,
    FindingOut,
    FindingUpdateRequest,
)

router = APIRouter(tags=["findings"])


@router.get("/engagements/{engagement_id}/findings", response_model=list[FindingOut])
async def get_findings(
    engagement_id: uuid.UUID,
    severity: str | None = Query(default=None, max_length=16),
    status_filter: str | None = Query(default=None, alias="status", max_length=24),
    objective_id: uuid.UUID | None = Query(default=None),
    company_id: uuid.UUID | None = Query(default=None),
    target_asset_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[FindingOut]:
    await require_engagement_read(db, engagement_id, context)
    findings = await list_findings(
        db,
        engagement_id=engagement_id,
        severity=severity,
        status=status_filter,
        objective_id=objective_id,
        company_id=company_id,
        target_asset_id=target_asset_id,
        limit=limit,
        offset=offset,
    )
    return [FindingOut.from_finding(finding) for finding in findings]


@router.post(
    "/engagements/{engagement_id}/findings",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_finding(
    engagement_id: uuid.UUID,
    payload: FindingCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> FindingOut:
    await require_engagement_write(db, engagement_id, context)
    finding = await create_finding(
        db,
        engagement_id=engagement_id,
        title=payload.title,
        severity=payload.severity,
        cvss=payload.cvss,
        status=payload.status,
        category=payload.category,
        cwe=payload.cwe,
        owasp=payload.owasp,
        killchain_stage=payload.killchain_stage,
        attack_tactic=payload.attack_tactic,
        attack_technique=payload.attack_technique,
        objective_id=payload.objective_id,
        company_id=payload.company_id,
        target_asset_id=payload.target_asset_id,
        description=payload.description,
        impact=payload.impact,
        remediation=payload.remediation,
        reproduction_steps=payload.reproduction_steps,
        evidence=payload.evidence,
        node_id=payload.node_id,
        owner_id=payload.owner_id,
        false_positive_reason=payload.false_positive_reason,
        created_by=context.user.id,
        verified_by=context.user.id,
    )
    await write_audit_log(
        db,
        action="finding.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="finding",
        subject_id=str(finding.id),
        attrs={"severity": finding.severity, "status": finding.status},
        ip=client_ip(request),
    )
    await db.commit()
    return FindingOut.from_finding(finding)


@router.get("/findings/{finding_id}", response_model=FindingOut)
async def get_finding(
    finding_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> FindingOut:
    finding = await load_finding(db, finding_id)
    await require_engagement_read(db, finding.engagement_id, context)
    return FindingOut.from_finding(finding)


@router.delete("/findings/{finding_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_finding(
    finding_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    finding = await load_finding(db, finding_id)
    await require_engagement_write(db, finding.engagement_id, context)
    await write_audit_log(
        db,
        action="finding.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=finding.engagement_id,
        subject_type="finding",
        subject_id=str(finding.id),
        attrs={"title": finding.title, "status": finding.status},
        ip=client_ip(request),
    )
    await delete_finding(db, finding)
    await db.commit()


@router.patch("/findings/{finding_id}", response_model=FindingOut)
async def patch_finding(
    finding_id: uuid.UUID,
    payload: FindingUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> FindingOut:
    finding = await load_finding(db, finding_id)
    await require_engagement_write(db, finding.engagement_id, context)
    fields = payload.model_fields_set
    updated = await update_finding(
        db,
        finding=finding,
        title=payload.title,
        severity=payload.severity,
        cvss=payload.cvss,
        cvss_provided="cvss" in fields,
        status=payload.status,
        category=payload.category,
        category_provided="category" in fields,
        cwe=payload.cwe,
        cwe_provided="cwe" in fields,
        owasp=payload.owasp,
        owasp_provided="owasp" in fields,
        killchain_stage=payload.killchain_stage,
        killchain_stage_provided="killchain_stage" in fields,
        attack_tactic=payload.attack_tactic,
        attack_technique=payload.attack_technique,
        objective_id=payload.objective_id,
        objective_id_provided="objective_id" in fields,
        company_id=payload.company_id,
        company_id_provided="company_id" in fields,
        target_asset_id=payload.target_asset_id,
        target_asset_id_provided="target_asset_id" in fields,
        description=payload.description,
        description_provided="description" in fields,
        impact=payload.impact,
        impact_provided="impact" in fields,
        remediation=payload.remediation,
        remediation_provided="remediation" in fields,
        reproduction_steps=payload.reproduction_steps,
        reproduction_steps_provided="reproduction_steps" in fields,
        evidence=payload.evidence,
        evidence_provided="evidence" in fields,
        node_id=payload.node_id,
        node_id_provided="node_id" in fields,
        owner_id=payload.owner_id,
        owner_id_provided="owner_id" in fields,
        verified_by=context.user.id,
        false_positive_reason=payload.false_positive_reason,
        false_positive_reason_provided="false_positive_reason" in fields,
    )
    await write_audit_log(
        db,
        action="finding.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=finding.engagement_id,
        subject_type="finding",
        subject_id=str(finding.id),
        attrs={"fields": sorted(fields), "status": updated.status},
        ip=client_ip(request),
    )
    await db.commit()
    return FindingOut.from_finding(updated)
