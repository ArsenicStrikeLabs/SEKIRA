"""HTN-lite strategic decomposition backed by versioned doctrine YAML.

The planner remains a one-shot LLM call; HTN-lite provides a deterministic,
auditable task skeleton constrained by the objective stage, doctrine
preconditions/effects, and the current Living Attack Graph state. Task rows
are persisted in ``objective_tasks`` per plan version so replans stay bounded
and inspectable.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sekira_core.domain import ObjectiveTaskStatus
from sekira_core.killchain import STAGE_DEFINITIONS, KillChainStage, definition_for_stage
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.graph import build_lag_context
from sekira.models import Objective, ObjectiveTask
from sekira.taxonomy import validate_stage_and_tactic

_DOCTRINE_PATH = Path(__file__).with_name("doctrines") / "default.yaml"


@dataclass(frozen=True, slots=True)
class HTNTaskTemplate:
    key: str
    title: str
    stage: KillChainStage
    tactic: str
    technique: str | None
    preconditions: tuple[str, ...]
    effects: tuple[str, ...]
    method_id: str | None = None


@dataclass(frozen=True, slots=True)
class HTNDoctrine:
    version: int
    id: str
    name: str
    tasks: tuple[HTNTaskTemplate, ...]


@lru_cache(maxsize=1)
def load_default_doctrine() -> HTNDoctrine:
    """Load and validate the bundled versioned doctrine YAML."""

    import yaml

    raw = yaml.safe_load(_DOCTRINE_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("doctrine YAML must be an object")
    raw_tasks = raw.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ValueError("doctrine YAML must define a non-empty tasks list")
    tasks: list[HTNTaskTemplate] = []
    for item in raw_tasks:
        if not isinstance(item, dict):
            raise ValueError("doctrine task must be an object")
        stage, tactic, technique = validate_stage_and_tactic(
            str(item["stage"]),
            str(item.get("tactic")) if item.get("tactic") is not None else None,
            str(item.get("technique")) if item.get("technique") is not None else None,
        )
        preconditions = tuple(str(value) for value in (item.get("preconditions") or []))
        effects = tuple(str(value) for value in (item.get("effects") or []))
        tasks.append(
            HTNTaskTemplate(
                key=str(item["key"]),
                title=str(item["title"]),
                stage=stage,
                tactic=tactic,
                technique=technique,
                preconditions=preconditions,
                effects=effects,
                method_id=str(item["method_id"]) if item.get("method_id") else None,
            )
        )
    return HTNDoctrine(
        version=int(raw.get("version", 1)),
        id=str(raw.get("id", "default-adversary-doctrine")),
        name=str(raw.get("name", "Default Adversary Doctrine")),
        tasks=tuple(tasks),
    )


def _condition_satisfied(condition: str, effects: dict[str, bool]) -> bool:
    if condition.startswith("not:"):
        return not bool(effects.get(condition[4:], False))
    return bool(effects.get(condition, False))


def evaluate_task_status(template: HTNTaskTemplate, effects: dict[str, bool]) -> str:
    """Derive deterministic task status from LAG effects."""

    completed = bool(template.effects) and all(
        _condition_satisfied(effect, effects) for effect in template.effects
    )
    if completed:
        return ObjectiveTaskStatus.COMPLETED.value
    ready = all(_condition_satisfied(cond, effects) for cond in template.preconditions)
    return ObjectiveTaskStatus.READY.value if ready else ObjectiveTaskStatus.PENDING.value


def _templates_for_target(target_stage: KillChainStage) -> list[HTNTaskTemplate]:
    """Return ordered doctrine tasks up to the objective stage.

    Only doctrine-defined tasks are included; a generic task is appended only
    when the objective's own target stage has no doctrine entry. This avoids
    injecting unsatisfiable fallback milestones that would mask the next real
    actionable task.
    """

    doctrine = load_default_doctrine()
    target_order = definition_for_stage(target_stage).order
    by_stage: dict[str, list[HTNTaskTemplate]] = {}
    for template in doctrine.tasks:
        order = definition_for_stage(template.stage).order
        if order <= target_order:
            by_stage.setdefault(template.stage.value, []).append(template)
    templates: list[HTNTaskTemplate] = []
    for definition in STAGE_DEFINITIONS:
        if definition.order > target_order:
            break
        templates.extend(by_stage.get(definition.stage.value, []))
    if not any(template.stage == target_stage for template in templates):
        definition = definition_for_stage(target_stage)
        templates.append(
            HTNTaskTemplate(
                key=f"stage_{target_stage.value}",
                title=definition.simulation_focus,
                stage=target_stage,
                tactic=definition.tactic,
                technique=None,
                preconditions=(),
                effects=(f"stage_{target_stage.value}_reached",),
                method_id=f"generic_{target_stage.value}",
            )
        )
    return templates


def _task_to_dict(task: ObjectiveTask) -> dict[str, Any]:
    return {
        "id": str(task.id),
        "task_key": task.task_key,
        "title": task.title,
        "method_id": task.method_id,
        "stage": task.stage.value if task.stage is not None else None,
        "tactic": task.tactic,
        "technique": task.technique,
        "status": task.status,
        "preconditions": list(task.preconditions or []),
        "effects": list(task.effects or []),
        "order_index": task.order_index,
        "parent_task_id": str(task.parent_task_id) if task.parent_task_id else None,
        "plan_version": task.plan_version,
    }


async def decompose_objective_htn(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    objective: Objective,
    run_id: uuid.UUID | None = None,
    lag_context: dict[str, Any] | None = None,
    plan_version: int | None = None,
) -> tuple[int, list[ObjectiveTask]]:
    """Persist a deterministic HTN-lite task decomposition for one objective."""

    context = lag_context or await build_lag_context(db, engagement_id)
    effects = {str(key): bool(value) for key, value in (context.get("effects") or {}).items()}
    templates = _templates_for_target(objective.target_stage)
    if plan_version is None:
        latest = (
            await db.execute(
                select(func.coalesce(func.max(ObjectiveTask.plan_version), 0)).where(
                    ObjectiveTask.objective_id == objective.id
                )
            )
        ).scalar_one()
        plan_version = int(latest) + 1
    child_statuses = [evaluate_task_status(template, effects) for template in templates]
    all_completed = bool(child_statuses) and all(
        status == ObjectiveTaskStatus.COMPLETED.value for status in child_statuses
    )
    root = ObjectiveTask(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        objective_id=objective.id,
        run_id=run_id,
        parent_task_id=None,
        plan_version=plan_version,
        task_key="objective_root",
        title=objective.title,
        method_id=f"htn_doctrine_v{load_default_doctrine().version}",
        stage=objective.target_stage,
        tactic=objective.attack_tactic,
        technique=objective.attack_technique,
        status=(
            ObjectiveTaskStatus.COMPLETED.value
            if all_completed
            else ObjectiveTaskStatus.IN_PROGRESS.value
        ),
        preconditions=[],
        effects=[],
        order_index=0,
    )
    db.add(root)
    await db.flush()
    tasks: list[ObjectiveTask] = [root]
    for index, (template, status) in enumerate(zip(templates, child_statuses, strict=True), 1):
        task = ObjectiveTask(
            id=uuid.uuid4(),
            engagement_id=engagement_id,
            objective_id=objective.id,
            run_id=run_id,
            parent_task_id=root.id,
            plan_version=plan_version,
            task_key=template.key,
            title=template.title,
            method_id=template.method_id,
            stage=template.stage,
            tactic=template.tactic,
            technique=template.technique,
            status=status,
            preconditions=list(template.preconditions),
            effects=list(template.effects),
            order_index=index,
        )
        db.add(task)
        tasks.append(task)
    await db.flush()
    return plan_version, tasks


async def list_latest_objective_tasks(
    db: AsyncSession, objective_id: uuid.UUID
) -> list[ObjectiveTask]:
    latest = (
        await db.execute(
            select(func.coalesce(func.max(ObjectiveTask.plan_version), 0)).where(
                ObjectiveTask.objective_id == objective_id
            )
        )
    ).scalar_one()
    if int(latest) == 0:
        return []
    return list(
        (
            await db.execute(
                select(ObjectiveTask)
                .where(
                    ObjectiveTask.objective_id == objective_id,
                    ObjectiveTask.plan_version == int(latest),
                )
                .order_by(ObjectiveTask.order_index.asc(), ObjectiveTask.created_at.asc())
            )
        ).scalars()
    )


def pick_active_task(
    tasks: list[ObjectiveTask], lag_context: dict[str, Any]
) -> ObjectiveTask | None:
    """Pick the next actionable child task using current LAG effects."""

    effects = {str(key): bool(value) for key, value in (lag_context.get("effects") or {}).items()}
    children = [task for task in tasks if task.parent_task_id is not None]
    if not children:
        return None
    ready: list[ObjectiveTask] = []
    pending: list[ObjectiveTask] = []
    for task in sorted(children, key=lambda item: item.order_index):
        template = HTNTaskTemplate(
            key=task.task_key,
            title=task.title,
            stage=task.stage or KillChainStage.RECONNAISSANCE,
            tactic=task.tactic or "",
            technique=task.technique,
            preconditions=tuple(str(value) for value in (task.preconditions or [])),
            effects=tuple(str(value) for value in (task.effects or [])),
            method_id=task.method_id,
        )
        status = evaluate_task_status(template, effects)
        if status == ObjectiveTaskStatus.COMPLETED.value:
            continue
        if status == ObjectiveTaskStatus.READY.value:
            ready.append(task)
        else:
            pending.append(task)
    if ready:
        return ready[0]
    if pending:
        return pending[0]
    return None


def htn_prompt_context(tasks: list[ObjectiveTask], active: ObjectiveTask | None) -> str:
    """Render a bounded, trusted HTN task skeleton for LLM prompts."""

    payload = {
        "plan_version": tasks[0].plan_version if tasks else 0,
        "doctrine": {
            "id": load_default_doctrine().id,
            "version": load_default_doctrine().version,
            "name": load_default_doctrine().name,
        },
        "active_task": _task_to_dict(active) if active is not None else None,
        "tasks": [
            {
                "task_key": task.task_key,
                "title": task.title,
                "stage": task.stage.value if task.stage is not None else None,
                "tactic": task.tactic,
                "technique": task.technique,
                "status": task.status,
                "preconditions": list(task.preconditions or []),
                "effects": list(task.effects or []),
            }
            for task in sorted(tasks, key=lambda item: item.order_index)
        ],
    }
    import json

    return json.dumps(payload, sort_keys=True, allow_nan=False)


__all__ = [
    "HTNDoctrine",
    "HTNTaskTemplate",
    "decompose_objective_htn",
    "evaluate_task_status",
    "htn_prompt_context",
    "list_latest_objective_tasks",
    "load_default_doctrine",
    "pick_active_task",
]
