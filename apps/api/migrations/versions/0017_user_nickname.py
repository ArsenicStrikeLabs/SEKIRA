"""Rename user display name to nickname with no-space unique constraints.

Revision ID: 0017_user_nickname
Revises: 0016_user_display_name
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0017_user_nickname"
down_revision: str | None = "0016_user_display_name"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Suspend the deferred users_require_role trigger while altering and
    # backfilling the users table (same reason as migration 0016).
    op.execute("ALTER TABLE users DISABLE TRIGGER USER")
    op.alter_column("users", "name", new_column_name="nickname")
    op.execute(
        """
        UPDATE users
        SET nickname = regexp_replace(btrim(nickname), '[[:space:]]+', '_', 'g')
        WHERE nickname ~ '[[:space:]]'
        """
    )
    op.execute("CREATE UNIQUE INDEX uq_users_nickname_lower ON users (lower(nickname))")
    op.create_check_constraint(
        "ck_users_nickname_no_spaces",
        "users",
        "nickname = btrim(nickname) AND nickname !~ '[[:space:]]' AND length(nickname) > 0",
    )
    op.execute("ALTER TABLE users ENABLE TRIGGER USER")


def downgrade() -> None:
    op.execute("ALTER TABLE users DISABLE TRIGGER USER")
    op.drop_constraint("ck_users_nickname_no_spaces", "users", type_="check")
    op.drop_index("uq_users_nickname_lower", table_name="users")
    op.alter_column("users", "nickname", new_column_name="name")
    op.execute("ALTER TABLE users ENABLE TRIGGER USER")
