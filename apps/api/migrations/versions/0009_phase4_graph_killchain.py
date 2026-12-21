"""Phase 4: attack graph, snapshots, and kill-chain events.

Revision ID: 0009_phase4_graph_killchain
Revises: 0008_phase3_audit_fixes
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import (
    GRAPH_EDGE_KIND_VALUES,
    GRAPH_NODE_KIND_VALUES,
    GRAPH_SOURCE_VALUES,
    KILLCHAIN_EVENT_STATUS_VALUES,
)
from sqlalchemy.dialects import postgresql

revision: str = "0009_phase4_graph_killchain"
down_revision: str | None = "0008_phase3_audit_fixes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
        server_default=sa.text("gen_random_uuid()"),
    )


def _engagement_fk() -> sa.Column[object]:
    return sa.Column(
        "engagement_id",
        postgresql.UUID(as_uuid=True),
        sa.ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )


def upgrade() -> None:
    op.create_table(
        "graph_nodes",
        _uuid_pk(),
        _engagement_fk(),
        sa.Column(
            "company_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("companies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column(
            "properties",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("1.0")),
        sa.Column("source", sa.String(16), nullable=False, server_default=sa.text("'manual'")),
        sa.Column(
            "evidence_artifact_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("artifacts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            f"kind IN ({_quoted(GRAPH_NODE_KIND_VALUES)})", name="ck_graph_nodes_kind"
        ),
        sa.CheckConstraint(
            f"source IN ({_quoted(GRAPH_SOURCE_VALUES)})", name="ck_graph_nodes_source"
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_graph_nodes_confidence"),
        sa.CheckConstraint("jsonb_typeof(properties) = 'object'", name="ck_graph_nodes_properties"),
        sa.CheckConstraint("length(btrim(label)) > 0", name="ck_graph_nodes_label"),
    )
    op.create_index("ix_graph_nodes_engagement_kind", "graph_nodes", ["engagement_id", "kind"])
    op.create_index("ix_graph_nodes_company_id", "graph_nodes", ["company_id"])
    # Idempotent natural identity for tool/playbook upserts.
    op.execute(
        """
        CREATE UNIQUE INDEX uq_graph_nodes_natural_key
        ON graph_nodes (engagement_id, kind, (properties->>'key'))
        WHERE properties ? 'key'
        """
    )

    op.create_table(
        "graph_edges",
        _uuid_pk(),
        _engagement_fk(),
        sa.Column(
            "src_node_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("graph_nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "dst_node_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("graph_nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column(
            "properties",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("1.0")),
        sa.Column("source", sa.String(16), nullable=False, server_default=sa.text("'manual'")),
        sa.Column(
            "evidence_artifact_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("artifacts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            f"kind IN ({_quoted(GRAPH_EDGE_KIND_VALUES)})", name="ck_graph_edges_kind"
        ),
        sa.CheckConstraint(
            f"source IN ({_quoted(GRAPH_SOURCE_VALUES)})", name="ck_graph_edges_source"
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_graph_edges_confidence"),
        sa.CheckConstraint("jsonb_typeof(properties) = 'object'", name="ck_graph_edges_properties"),
        sa.CheckConstraint("src_node_id <> dst_node_id", name="ck_graph_edges_distinct"),
        sa.UniqueConstraint(
            "engagement_id",
            "src_node_id",
            "dst_node_id",
            "kind",
            name="uq_graph_edges_identity",
        ),
    )
    op.create_index("ix_graph_edges_src", "graph_edges", ["engagement_id", "src_node_id"])
    op.create_index("ix_graph_edges_dst", "graph_edges", ["engagement_id", "dst_node_id"])

    op.create_table(
        "graph_snapshots",
        _uuid_pk(),
        _engagement_fk(),
        sa.Column("reason", sa.String(200), nullable=False),
        sa.Column(
            "stats",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "data",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("jsonb_typeof(stats) = 'object'", name="ck_graph_snapshots_stats"),
        sa.CheckConstraint("jsonb_typeof(data) = 'object'", name="ck_graph_snapshots_data"),
        sa.CheckConstraint("length(btrim(reason)) > 0", name="ck_graph_snapshots_reason"),
    )
    op.create_index(
        "ix_graph_snapshots_engagement_created",
        "graph_snapshots",
        ["engagement_id", "created_at"],
    )

    op.create_table(
        "killchain_events",
        _uuid_pk(),
        _engagement_fk(),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "objective_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objectives.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "from_stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "to_stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=False,
        ),
        sa.Column("tactic", sa.String(16), nullable=False),
        sa.Column("technique", sa.String(32), nullable=True),
        sa.Column(
            "status",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'succeeded'"),
        ),
        sa.Column(
            "evidence",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(KILLCHAIN_EVENT_STATUS_VALUES)})",
            name="ck_killchain_events_status",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence) = 'object'", name="ck_killchain_events_evidence"
        ),
    )
    op.create_index(
        "ix_killchain_events_engagement_created",
        "killchain_events",
        ["engagement_id", "created_at"],
    )
    op.create_index(
        "ix_killchain_events_engagement_stage",
        "killchain_events",
        ["engagement_id", "stage"],
    )
    op.create_index("ix_killchain_events_objective_id", "killchain_events", ["objective_id"])
    op.create_index(
        "ix_killchain_events_technique",
        "killchain_events",
        ["engagement_id", "technique"],
    )

    # Graph nodes/edges are mutable state; snapshots and kill-chain events are
    # append-only through the least-privilege runtime role.
    op.execute("GRANT SELECT, INSERT, UPDATE ON graph_nodes, graph_edges TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON graph_snapshots, killchain_events TO sekira_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sekira_app")


def downgrade() -> None:
    op.drop_table("killchain_events")
    op.drop_table("graph_snapshots")
    op.drop_table("graph_edges")
    op.drop_table("graph_nodes")
