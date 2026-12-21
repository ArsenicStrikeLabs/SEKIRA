"""Phase 5: generated report metadata.

Revision ID: 0011_phase5_reports
Revises: 0010_phase4_audit_fixes
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import REPORT_FORMAT_VALUES, REPORT_STATUS_VALUES
from sqlalchemy.dialects import postgresql

revision: str = "0011_phase5_reports"
down_revision: str | None = "0010_phase4_audit_fixes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.create_table(
        "reports",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            nullable=False,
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
            sa.ForeignKey("objectives.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'ready'")
        ),
        sa.Column(
            "artifact_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("artifacts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("template_version", sa.String(length=32), nullable=False),
        sa.Column(
            "generated_by",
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
        sa.CheckConstraint(
            f"format IN ({_quoted(REPORT_FORMAT_VALUES)})", name="ck_reports_format"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(REPORT_STATUS_VALUES)})", name="ck_reports_status"
        ),
        sa.CheckConstraint("length(btrim(title)) > 0", name="ck_reports_title"),
    )
    op.create_index("ix_reports_engagement_created", "reports", ["engagement_id", "created_at"])
    op.create_index("ix_reports_artifact_id", "reports", ["artifact_id"])

    # Report metadata is immutable after creation; bytes live in the artifact
    # store and are verified by the existing artifact SHA-256 download path.
    op.execute("GRANT SELECT, INSERT ON reports TO sekira_app")


def downgrade() -> None:
    op.execute("REVOKE ALL ON reports FROM sekira_app")
    op.drop_index("ix_reports_artifact_id", table_name="reports")
    op.drop_index("ix_reports_engagement_created", table_name="reports")
    op.drop_table("reports")
