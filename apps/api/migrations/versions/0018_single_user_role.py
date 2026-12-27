"""Enforce one global role per user account.

Revision ID: 0018_single_user_role
Revises: 0017_user_nickname
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0018_single_user_role"
down_revision: str | None = "0017_user_nickname"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Preserve the highest-privilege role for any legacy multi-role account
    # before enforcing the single-role invariant.
    op.execute(
        """
        DELETE FROM user_roles ur
        USING (
            SELECT
                ur2.user_id,
                ur2.role_id,
                row_number() OVER (
                    PARTITION BY ur2.user_id
                    ORDER BY
                        CASE r.name
                            WHEN 'admin' THEN 1
                            WHEN 'operator' THEN 2
                            WHEN 'auditor' THEN 3
                            WHEN 'viewer' THEN 4
                            ELSE 5
                        END,
                        r.name
                ) AS role_rank
            FROM user_roles ur2
            JOIN roles r ON r.id = ur2.role_id
        ) ranked
        WHERE ur.user_id = ranked.user_id
          AND ur.role_id = ranked.role_id
          AND ranked.role_rank > 1
        """
    )
    op.create_index(
        "uq_user_roles_one_role_per_user",
        "user_roles",
        ["user_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_user_roles_one_role_per_user", table_name="user_roles")
