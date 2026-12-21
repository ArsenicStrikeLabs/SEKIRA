"""Phase 2 audit hardening: external hash-chain head anchor.

Revision ID: 0006_phase2_audit_chain_anchor
Revises: 0005_phase2_sandbox_shell_mcp_c2
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_phase2_audit_chain_anchor"
down_revision: str | None = "0005_phase2_sandbox_shell_mcp_c2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Singleton anchor updated in the same transaction as each audit append.
    # Verification compares the replayed tail against this row so deleting the
    # last audit row (or truncating audit_logs) is detected.
    op.create_table(
        "audit_chain_state",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("last_id", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("row_count", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("head_hash", sa.String(length=64), nullable=False, server_default=sa.text("''")),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_state_singleton"),
    )
    op.execute(
        """
        INSERT INTO audit_chain_state (id, last_id, row_count, head_hash)
        SELECT
            1,
            COALESCE(MAX(id), 0),
            COUNT(*),
            COALESCE((SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1), '')
        FROM audit_logs
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON audit_chain_state TO sekira_app")


def downgrade() -> None:
    op.drop_table("audit_chain_state")
