"""Tag graph nodes/edges with in-scope/out-of-scope classification instead of rejecting.

Revision ID: 0015_graph_scope_tagging
Revises: 0014_agent_lag_htn_ast
Create Date: 2026-12-24
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015_graph_scope_tagging"
down_revision: str | None = "0014_agent_lag_htn_ast"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    for table in ("graph_nodes", "graph_edges"):
        op.add_column(
            table,
            sa.Column(
                "scope_status",
                sa.String(length=24),
                nullable=False,
                server_default=sa.text("'not_applicable'"),
            ),
        )
        op.add_column(table, sa.Column("scope_reason", sa.String(length=64), nullable=True))
        op.create_check_constraint(
            f"ck_{table}_scope_status",
            table,
            "scope_status IN ('in_scope', 'out_of_scope', 'not_applicable')",
        )
        op.create_index(
            f"ix_{table}_engagement_scope",
            table,
            ["engagement_id", "scope_status"],
        )


def downgrade() -> None:
    for table in ("graph_edges", "graph_nodes"):
        op.drop_index(f"ix_{table}_engagement_scope", table_name=table)
        op.drop_constraint(f"ck_{table}_scope_status", table, type_="check")
        op.drop_column(table, "scope_reason")
        op.drop_column(table, "scope_status")
