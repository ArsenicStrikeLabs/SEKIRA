"""Enforce case-insensitive unique engagement names.

Revision ID: 0019_unique_engagement_name
Revises: 0018_single_user_role
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0019_unique_engagement_name"
down_revision: str | None = "0018_single_user_role"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Rename pre-existing duplicates deterministically before adding the
    # case-insensitive unique index; keep the earliest row unchanged.
    op.execute(
        """
        WITH ranked AS (
            SELECT
                id,
                row_number() OVER (
                    PARTITION BY lower(name)
                    ORDER BY created_at, id
                ) AS duplicate_rank
            FROM engagements
        )
        UPDATE engagements e
        SET name = left(
                e.name,
                256 - length(' (' || ranked.duplicate_rank::text || ')')
            ) || ' (' || ranked.duplicate_rank::text || ')'
        FROM ranked
        WHERE e.id = ranked.id
          AND ranked.duplicate_rank > 1
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_engagements_name_lower ON engagements (lower(name))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_engagements_name_lower")
