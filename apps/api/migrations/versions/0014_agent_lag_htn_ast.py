"""Living Attack Graph lifecycle, HTN tasks, and AST-lite decision trace.

Revision ID: 0014_agent_lag_htn_ast
Revises: 0013_resource_changed_events
Create Date: 2026-12-24
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import (
    AGENT_DECISION_OUTCOME_VALUES,
    GRAPH_EDGE_STATUS_VALUES,
    GRAPH_LIFECYCLE_STATUS_VALUES,
    OBJECTIVE_TASK_STATUS_VALUES,
)
from sqlalchemy.dialects import postgresql

revision: str = "0014_agent_lag_htn_ast"
down_revision: str | None = "0013_resource_changed_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.add_column(
        "graph_nodes",
        sa.Column(
            "lifecycle_status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'discovered'"),
        ),
    )
    op.add_column(
        "graph_nodes",
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "graph_nodes",
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_graph_nodes_lifecycle_status",
        "graph_nodes",
        f"lifecycle_status IN ({_quoted(GRAPH_LIFECYCLE_STATUS_VALUES)})",
    )
    op.create_index(
        "ix_graph_nodes_engagement_lifecycle",
        "graph_nodes",
        ["engagement_id", "lifecycle_status"],
    )

    op.add_column(
        "graph_edges",
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'verified'"),
        ),
    )
    op.add_column(
        "graph_edges",
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "ck_graph_edges_status",
        "graph_edges",
        f"status IN ({_quoted(GRAPH_EDGE_STATUS_VALUES)})",
    )
    op.create_index(
        "ix_graph_edges_engagement_status",
        "graph_edges",
        ["engagement_id", "status"],
    )

    op.create_table(
        "objective_tasks",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "objective_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objectives.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "parent_task_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objective_tasks.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("plan_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("task_key", sa.String(length=128), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("method_id", sa.String(length=128), nullable=True),
        sa.Column(
            "stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column("tactic", sa.String(length=16), nullable=True),
        sa.Column("technique", sa.String(length=32), nullable=True),
        sa.Column(
            "status",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column(
            "preconditions",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "effects",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("order_index", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(OBJECTIVE_TASK_STATUS_VALUES)})",
            name="ck_objective_tasks_status",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(preconditions) = 'array'",
            name="ck_objective_tasks_preconditions",
        ),
        sa.CheckConstraint("jsonb_typeof(effects) = 'array'", name="ck_objective_tasks_effects"),
        sa.CheckConstraint("plan_version >= 1", name="ck_objective_tasks_plan_version"),
        sa.CheckConstraint("length(btrim(task_key)) > 0", name="ck_objective_tasks_task_key"),
        sa.UniqueConstraint(
            "objective_id", "plan_version", "task_key", name="uq_objective_tasks_plan_key"
        ),
    )
    op.create_index(
        "ix_objective_tasks_objective_version",
        "objective_tasks",
        ["objective_id", "plan_version"],
    )
    op.create_index("ix_objective_tasks_run_id", "objective_tasks", ["run_id"])
    op.create_index("ix_objective_tasks_engagement_id", "objective_tasks", ["engagement_id"])

    op.create_table(
        "agent_decisions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "objective_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objectives.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "task_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objective_tasks.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "parent_decision_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_decisions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("iteration", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("chosen_index", sa.Integer(), nullable=True),
        sa.Column("thought", sa.Text(), nullable=True),
        sa.Column("chosen_tool", sa.Text(), nullable=True),
        sa.Column(
            "chosen_arguments",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("chosen_final", sa.Text(), nullable=True),
        sa.Column(
            "candidates",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "scores",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column("tactic", sa.String(length=16), nullable=True),
        sa.Column("technique", sa.String(length=32), nullable=True),
        sa.Column("outcome", sa.String(length=24), nullable=True),
        sa.Column("reward", sa.Float(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "reward_breakdown",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("observation_summary", sa.Text(), nullable=True),
        sa.Column(
            "tool_call_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tool_calls.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint(
            f"outcome IS NULL OR outcome IN ({_quoted(AGENT_DECISION_OUTCOME_VALUES)})",
            name="ck_agent_decisions_outcome",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(chosen_arguments) = 'object'",
            name="ck_agent_decisions_arguments",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(candidates) = 'array'", name="ck_agent_decisions_candidates"
        ),
        sa.CheckConstraint("jsonb_typeof(scores) = 'object'", name="ck_agent_decisions_scores"),
        sa.CheckConstraint(
            "jsonb_typeof(reward_breakdown) = 'object'",
            name="ck_agent_decisions_reward_breakdown",
        ),
        sa.CheckConstraint("iteration >= 0", name="ck_agent_decisions_iteration"),
    )
    op.create_index("ix_agent_decisions_run_id", "agent_decisions", ["run_id"])
    op.create_index(
        "ix_agent_decisions_engagement_created",
        "agent_decisions",
        ["engagement_id", "created_at"],
    )
    op.create_index("ix_agent_decisions_objective_id", "agent_decisions", ["objective_id"])
    op.create_index("ix_agent_decisions_task_id", "agent_decisions", ["task_id"])

    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON objective_tasks TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON agent_decisions TO sekira_app")


def downgrade() -> None:
    op.execute("REVOKE SELECT, INSERT ON agent_decisions FROM sekira_app")
    op.execute("REVOKE SELECT, INSERT, UPDATE, DELETE ON objective_tasks FROM sekira_app")
    op.drop_table("agent_decisions")
    op.drop_table("objective_tasks")

    op.drop_index("ix_graph_edges_engagement_status", table_name="graph_edges")
    op.drop_constraint("ck_graph_edges_status", "graph_edges", type_="check")
    op.drop_column("graph_edges", "last_verified_at")
    op.drop_column("graph_edges", "status")

    op.drop_index("ix_graph_nodes_engagement_lifecycle", table_name="graph_nodes")
    op.drop_constraint("ck_graph_nodes_lifecycle_status", "graph_nodes", type_="check")
    op.drop_column("graph_nodes", "valid_until")
    op.drop_column("graph_nodes", "last_verified_at")
    op.drop_column("graph_nodes", "lifecycle_status")
