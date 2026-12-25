"""Add a display name to user accounts.

Revision ID: 0016_user_display_name
Revises: 0015_graph_scope_tagging
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016_user_display_name"
down_revision: str | None = "0015_graph_scope_tagging"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The users_require_role constraint trigger defers role checks to commit;
    # suspend user triggers while adding and backfilling the column so the
    # subsequent ALTER TABLE is not blocked by pending trigger events.
    op.execute("ALTER TABLE users DISABLE TRIGGER USER")
    op.add_column("users", sa.Column("name", sa.String(length=256), nullable=True))
    op.execute(
        """
        UPDATE users
        SET name = initcap(replace(split_part(email, '@', 1), '.', ' '))
        WHERE name IS NULL OR btrim(name) = ''
        """
    )
    op.alter_column("users", "name", nullable=False)
    op.execute("ALTER TABLE users ENABLE TRIGGER USER")


def downgrade() -> None:
    op.drop_column("users", "name")
