"""Phase 1 audit hardening: unique scope rules and active run index.

Revision ID: 0004_phase1_audit_hardening
Revises: 0003_phase1_engagement_llm
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase1_audit_hardening"
down_revision: str | None = "0003_phase1_engagement_llm"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Deduplicate any pre-existing identical scope rules before enforcing the
    # invariant; keeping the earliest row preserves audit references.
    op.execute(
        """
        DELETE FROM scope_rules older
        USING scope_rules newer
        WHERE older.engagement_id = newer.engagement_id
          AND older.action = newer.action
          AND older.target_pattern = newer.target_pattern
          AND older.ports = newer.ports
          AND older.protocols = newer.protocols
          AND older.id > newer.id
        """
    )
    op.create_unique_constraint(
        "uq_scope_rules_identity",
        "scope_rules",
        ["engagement_id", "action", "target_pattern", "ports", "protocols"],
    )
    # Close the check-then-insert race for active runs per objective.
    op.create_index(
        "uq_agent_runs_active_objective",
        "agent_runs",
        ["objective_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('queued', 'running') AND objective_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_agent_runs_active_objective", table_name="agent_runs")
    op.drop_constraint("uq_scope_rules_identity", "scope_rules", type_="unique")
