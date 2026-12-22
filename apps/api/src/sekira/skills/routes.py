"""Skill library and immutable skill-version endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_operator
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.skills import (
    add_skill_version,
    create_skill,
    latest_versions_by_skill,
    list_skill_versions,
    list_skills,
    load_skill,
    load_skill_version,
)
from sekira.skills.schemas import (
    SkillCreateRequest,
    SkillOut,
    SkillVersionCreateRequest,
    SkillVersionOut,
)

router = APIRouter(tags=["skills"])


@router.get("/skills", response_model=list[SkillOut])
async def get_skills(
    tag: str | None = Query(default=None, max_length=64),
    risk_level: str | None = Query(default=None, max_length=16),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[SkillOut]:
    """Skills are a global library; any authenticated user may read them."""

    skills = await list_skills(db, tag=tag, risk_level=risk_level)
    latest = await latest_versions_by_skill(db, [skill.id for skill in skills])
    return [SkillOut.from_skill(skill, latest=latest.get(skill.id)) for skill in skills]


@router.post("/skills", response_model=SkillOut, status_code=status.HTTP_201_CREATED)
async def post_skill(
    payload: SkillCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SkillOut:
    require_operator(context)
    skill, version = await create_skill(
        db,
        slug=payload.slug,
        name=payload.name,
        description=payload.description,
        risk_level=payload.risk_level.value,
        tags=payload.tags,
        version=payload.version,
        manifest=payload.manifest,
        content=payload.content,
        created_by=context.user.id,
    )
    await write_audit_log(
        db,
        action="skill.create",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="skill",
        subject_id=str(skill.id),
        attrs={"slug": skill.slug, "version": version.version, "checksum": version.checksum},
        ip=client_ip(request),
    )
    await db.commit()
    return SkillOut.from_skill(skill, latest=version)


@router.get("/skills/{skill_id}", response_model=SkillOut)
async def get_skill(
    skill_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SkillOut:
    skill = await load_skill(db, skill_id)
    latest = await load_skill_version(db, skill.id)
    return SkillOut.from_skill(skill, latest=latest)


@router.get("/skills/{skill_id}/versions", response_model=list[SkillVersionOut])
async def get_skill_versions(
    skill_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[SkillVersionOut]:
    await load_skill(db, skill_id)
    versions = await list_skill_versions(db, skill_id)
    return [SkillVersionOut.from_version(row) for row in versions]


@router.post(
    "/skills/{skill_id}/versions",
    response_model=SkillVersionOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_skill_version(
    skill_id: uuid.UUID,
    payload: SkillVersionCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SkillVersionOut:
    require_operator(context)
    skill = await load_skill(db, skill_id)
    version = await add_skill_version(
        db,
        skill=skill,
        version=payload.version,
        manifest=payload.manifest,
        content=payload.content,
    )
    await write_audit_log(
        db,
        action="skill.version.create",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="skill",
        subject_id=str(skill.id),
        attrs={"version": version.version, "checksum": version.checksum},
        ip=client_ip(request),
    )
    await db.commit()
    return SkillVersionOut.from_version(version)
