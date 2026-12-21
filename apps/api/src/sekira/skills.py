"""Skill library with immutable versions.

A skill is a reusable capability manifest (``skill.yaml``) plus guidance
(``SKILL.md``). Versions are immutable: every new version gets a SHA-256
checksum and an existing version row is never rewritten. Skills provide
guidance only; any execution still goes through the policy-guarded sandbox
tools.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.domain import RISK_LEVEL_VALUES, RiskLevel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.models import Skill, SkillVersion
from sekira.taxonomy import validate_stage_and_tactic
from sekira.validation import ensure_json_safe, ensure_no_nul

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
MAX_NAME_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 4_000
MAX_CONTENT_LENGTH = 64_000
MAX_TAGS = 32
MAX_MANIFEST_LIST_ITEMS = 64


def validate_slug(slug: str, field: str = "slug") -> str:
    normalized = ensure_no_nul(slug, field).strip().lower()
    if not normalized or ".." in normalized or not _SLUG.match(normalized):
        raise AppError(
            "validation_error",
            f"{field} must be lowercase letters, digits, '.', '_', '-' or '/'",
            status_code=422,
        )
    return normalized


def validate_version(version: str, field: str = "version") -> str:
    normalized = ensure_no_nul(version, field).strip()
    if not normalized or not _VERSION.match(normalized):
        raise AppError(
            "validation_error",
            f"{field} must be 1-64 characters of letters, digits, '.', '_', '+' or '-'",
            status_code=422,
        )
    return normalized


def _validate_risk(value: str) -> str:
    try:
        return RiskLevel(value).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid risk_level: {value!r}",
            status_code=422,
            details={"allowed": list(RISK_LEVEL_VALUES)},
        ) from exc


def _validate_tags(tags: Any) -> list[str]:
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise AppError("validation_error", "tags must be a list", status_code=422)
    if len(tags) > MAX_TAGS:
        raise AppError(
            "validation_error", f"tags must contain at most {MAX_TAGS} items", status_code=422
        )
    normalized: list[str] = []
    for item in tags:
        if not isinstance(item, str) or not item.strip():
            raise AppError(
                "validation_error", "tags entries must be non-empty strings", status_code=422
            )
        clean = ensure_no_nul(item, "tags").strip()
        if len(clean) > 64:
            raise AppError(
                "validation_error", "tags entries must be at most 64 characters", status_code=422
            )
        normalized.append(clean)
    return sorted(set(normalized))


def _validate_string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise AppError("validation_error", f"{field} must be a list", status_code=422)
    if len(value) > MAX_MANIFEST_LIST_ITEMS:
        raise AppError(
            "validation_error",
            f"{field} must contain at most {MAX_MANIFEST_LIST_ITEMS} items",
            status_code=422,
        )
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise AppError(
                "validation_error", f"{field} entries must be non-empty strings", status_code=422
            )
        normalized.append(ensure_no_nul(item, field).strip()[:256])
    return normalized


def _validate_io_map(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AppError("validation_error", f"{field} must be an object", status_code=422)
    safe = ensure_json_safe(value, field)
    if not isinstance(safe, dict):
        raise AppError("validation_error", f"{field} must be an object", status_code=422)
    return safe


def validate_skill_manifest(manifest: dict[str, Any], *, slug: str, version: str) -> dict[str, Any]:
    """Validate and normalize a skill manifest.

    Known manifest keys from the design are validated and normalized; unknown
    keys are preserved after a JSON-safety check so narrower skill metadata can
    evolve without breaking stored versions.
    """

    if not isinstance(manifest, dict):
        raise AppError("validation_error", "manifest must be an object", status_code=422)
    safe = ensure_json_safe(manifest, "manifest")
    normalized: dict[str, Any] = dict(safe)
    normalized["id"] = validate_slug(str(normalized.get("id") or slug), "manifest.id")
    if normalized["id"] != slug:
        raise AppError("validation_error", "manifest.id must match the skill slug", status_code=422)
    manifest_version = str(normalized.get("version") or version)
    normalized["version"] = validate_version(manifest_version, "manifest.version")
    normalized["name"] = str(normalized.get("name") or slug)
    normalized["risk_level"] = _validate_risk(str(normalized.get("risk_level") or "low"))
    normalized["tags"] = _validate_tags(normalized.get("tags"))
    normalized["allowed_tools"] = _validate_string_list(
        normalized.get("allowed_tools"), "manifest.allowed_tools"
    )
    normalized["requires_approval"] = bool(normalized.get("requires_approval", False))
    normalized["inputs"] = _validate_io_map(normalized.get("inputs"), "manifest.inputs")
    normalized["outputs"] = _validate_io_map(normalized.get("outputs"), "manifest.outputs")
    stage_value = normalized.get("killchain_stage")
    technique_value = normalized.get("attack_technique")
    technique = (
        ensure_no_nul(str(technique_value), "manifest.attack_technique").strip()
        if technique_value is not None
        else None
    )
    if technique and stage_value is None:
        raise AppError(
            "validation_error",
            "manifest.attack_technique requires manifest.killchain_stage",
            status_code=422,
        )
    if stage_value is not None:
        stage, _tactic, validated_technique = validate_stage_and_tactic(
            str(stage_value), None, technique or None
        )
        normalized["killchain_stage"] = stage.value
        normalized["attack_technique"] = validated_technique
    elif "attack_technique" in normalized:
        normalized["attack_technique"] = None
    return normalized


def skill_checksum(*, manifest: dict[str, Any], content: str) -> str:
    body = json.dumps(
        {"manifest": manifest, "content": content},
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    )
    return hashlib.sha256(body.encode()).hexdigest()


async def create_skill(
    db: AsyncSession,
    *,
    slug: str,
    name: str,
    description: str | None = None,
    risk_level: str = RiskLevel.LOW.value,
    tags: list[str] | None = None,
    version: str | None = None,
    manifest: dict[str, Any] | None = None,
    content: str = "",
    created_by: uuid.UUID | None = None,
) -> tuple[Skill, SkillVersion]:
    """Create a skill and its initial immutable version."""

    normalized_slug = validate_slug(slug)
    normalized_name = ensure_no_nul(name, "name").strip()
    if not normalized_name or len(normalized_name) > MAX_NAME_LENGTH:
        raise AppError(
            "validation_error",
            f"name must be between 1 and {MAX_NAME_LENGTH} characters",
            status_code=422,
        )
    normalized_description = (
        ensure_no_nul(description, "description").strip()[:MAX_DESCRIPTION_LENGTH]
        if description
        else None
    )
    normalized_risk = _validate_risk(risk_level)
    normalized_tags = _validate_tags(tags)
    normalized_content = ensure_no_nul(content, "content")
    if len(normalized_content) > MAX_CONTENT_LENGTH:
        raise AppError(
            "validation_error",
            f"content must be at most {MAX_CONTENT_LENGTH} characters",
            status_code=422,
        )
    resolved_version = validate_version(version or "1.0.0")
    resolved_manifest = validate_skill_manifest(
        manifest or {"name": normalized_name, "risk_level": normalized_risk},
        slug=normalized_slug,
        version=resolved_version,
    )
    # Outer skill columns are canonical; keep the manifest synchronized so
    # risk/name/tags cannot disagree between the skill row and its version.
    resolved_manifest["name"] = normalized_name
    resolved_manifest["risk_level"] = normalized_risk
    final_tags = normalized_tags or list(resolved_manifest.get("tags") or [])
    resolved_manifest["tags"] = final_tags
    normalized_tags = final_tags
    existing = (
        await db.execute(select(Skill.id).where(Skill.slug == normalized_slug))
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError("conflict", "a skill with this slug already exists", status_code=409)
    now = datetime.now(UTC)
    skill = Skill(
        id=uuid.uuid4(),
        slug=normalized_slug,
        name=normalized_name,
        description=normalized_description,
        risk_level=normalized_risk,
        tags=normalized_tags,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(skill)
    await db.flush()
    skill_version = SkillVersion(
        id=uuid.uuid4(),
        skill_id=skill.id,
        version=resolved_version,
        manifest=resolved_manifest,
        content=normalized_content,
        checksum=skill_checksum(manifest=resolved_manifest, content=normalized_content),
        created_at=now,
    )
    db.add(skill_version)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "a skill with this slug already exists", status_code=409
        ) from exc
    return skill, skill_version


async def load_skill(db: AsyncSession, skill_id: uuid.UUID) -> Skill:
    skill = (await db.execute(select(Skill).where(Skill.id == skill_id))).scalar_one_or_none()
    if skill is None:
        raise AppError("not_found", "skill not found", status_code=404)
    return skill


async def load_skill_by_slug(db: AsyncSession, slug: str) -> Skill:
    normalized = validate_slug(slug)
    skill = (await db.execute(select(Skill).where(Skill.slug == normalized))).scalar_one_or_none()
    if skill is None:
        raise AppError("not_found", "skill not found", status_code=404)
    return skill


async def list_skills(
    db: AsyncSession,
    *,
    tag: str | None = None,
    risk_level: str | None = None,
) -> list[Skill]:
    query = select(Skill)
    if risk_level is not None:
        query = query.where(Skill.risk_level == _validate_risk(risk_level))
    rows = await db.execute(query.order_by(Skill.slug.asc()))
    skills = list(rows.scalars())
    if tag is not None:
        skills = [skill for skill in skills if tag in (skill.tags or [])]
    return skills


async def add_skill_version(
    db: AsyncSession,
    *,
    skill: Skill,
    version: str,
    manifest: dict[str, Any] | None = None,
    content: str = "",
) -> SkillVersion:
    """Append one immutable version to a skill; never modifies prior versions."""

    resolved_version = validate_version(version)
    existing = (
        await db.execute(
            select(SkillVersion.id).where(
                SkillVersion.skill_id == skill.id, SkillVersion.version == resolved_version
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError(
            "conflict", f"skill version {resolved_version!r} already exists", status_code=409
        )
    normalized_content = ensure_no_nul(content, "content")
    if len(normalized_content) > MAX_CONTENT_LENGTH:
        raise AppError(
            "validation_error",
            f"content must be at most {MAX_CONTENT_LENGTH} characters",
            status_code=422,
        )
    resolved_manifest = validate_skill_manifest(
        manifest or {"name": skill.name, "risk_level": skill.risk_level},
        slug=skill.slug,
        version=resolved_version,
    )
    resolved_manifest["name"] = skill.name
    resolved_manifest["risk_level"] = skill.risk_level
    resolved_manifest["tags"] = list(skill.tags or [])
    now = datetime.now(UTC)
    row = SkillVersion(
        id=uuid.uuid4(),
        skill_id=skill.id,
        version=resolved_version,
        manifest=resolved_manifest,
        content=normalized_content,
        checksum=skill_checksum(manifest=resolved_manifest, content=normalized_content),
        created_at=now,
    )
    db.add(row)
    skill.updated_at = now
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", f"skill version {resolved_version!r} already exists", status_code=409
        ) from exc
    return row


async def list_skill_versions(db: AsyncSession, skill_id: uuid.UUID) -> list[SkillVersion]:
    rows = await db.execute(
        select(SkillVersion)
        .where(SkillVersion.skill_id == skill_id)
        .order_by(SkillVersion.created_at.desc(), SkillVersion.id.desc())
    )
    return list(rows.scalars())


async def load_skill_version(
    db: AsyncSession, skill_id: uuid.UUID, version: str | None = None
) -> SkillVersion:
    """Load one version (newest by creation time when ``version`` is omitted)."""

    query = select(SkillVersion).where(SkillVersion.skill_id == skill_id)
    if version is not None:
        query = query.where(SkillVersion.version == validate_version(version))
    if version is not None:
        row = (await db.execute(query)).scalar_one_or_none()
    else:
        row = (
            await db.execute(query.order_by(SkillVersion.created_at.desc()).limit(1))
        ).scalar_one_or_none()
    if row is None:
        raise AppError("not_found", "skill version not found", status_code=404)
    return row


async def latest_versions_by_skill(
    db: AsyncSession, skill_ids: list[uuid.UUID]
) -> dict[uuid.UUID, SkillVersion]:
    """Return the newest version per skill in one query (avoids N+1 lookups)."""

    if not skill_ids:
        return {}
    rows = await db.execute(
        select(SkillVersion)
        .where(SkillVersion.skill_id.in_(skill_ids))
        .order_by(SkillVersion.skill_id.asc(), SkillVersion.created_at.desc())
    )
    latest: dict[uuid.UUID, SkillVersion] = {}
    for row in rows.scalars():
        latest.setdefault(row.skill_id, row)
    return latest


__all__ = [
    "add_skill_version",
    "create_skill",
    "latest_versions_by_skill",
    "list_skill_versions",
    "list_skills",
    "load_skill",
    "load_skill_by_slug",
    "load_skill_version",
    "skill_checksum",
    "validate_skill_manifest",
    "validate_slug",
    "validate_version",
]
