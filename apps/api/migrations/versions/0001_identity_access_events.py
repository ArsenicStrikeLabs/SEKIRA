"""Identity/access, ATT&CK catalog, and events log foundations.

Revision ID: 0001_identity_access_events
Revises:
Create Date: 2026-12-18
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.catalog import load_attack_catalog
from sekira_core.killchain import KILL_CHAIN_STAGE_VALUES
from sekira_core.roles import ROLE_VALUES
from sqlalchemy.dialects import postgresql

revision: str = "0001_identity_access_events"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _seed_attack_catalog() -> None:
    catalog = load_attack_catalog()
    connection = op.get_bind()
    rows = [
        {
            "id": uuid.uuid4(),
            "tactic": item.tactic,
            "technique": item.technique,
            "name": item.name,
            "parent_id": None,
            "url": item.url,
        }
        for item in catalog.techniques
    ]
    by_key = {(row["tactic"], row["technique"]): row for row in rows}
    by_technique: dict[str, uuid.UUID] = {}
    for row in rows:
        by_technique.setdefault(str(row["technique"]), row["id"])

    for item, row in zip(catalog.techniques, rows, strict=True):
        if item.parent is None:
            continue
        parent_row = by_key.get((item.tactic, item.parent))
        row["parent_id"] = (
            parent_row["id"] if parent_row is not None else by_technique.get(item.parent)
        )

    statement = sa.text(
        """
        INSERT INTO attack_techniques (id, tactic, technique, name, parent_id, url)
        VALUES (:id, :tactic, :technique, :name, :parent_id, :url)
        """
    )
    connection.execute(statement, rows)


def upgrade() -> None:
    bind = op.get_bind()

    postgresql.ENUM(*KILL_CHAIN_STAGE_VALUES, name="killchain_stage").create(bind, checkfirst=True)

    op.create_table(
        "roles",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(length=32), nullable=False, unique=True),
    )
    roles_table = sa.table(
        "roles", sa.column("id", sa.BigInteger()), sa.column("name", sa.String())
    )
    op.bulk_insert(
        roles_table,
        [{"id": index, "name": name} for index, name in enumerate(ROLE_VALUES, start=1)],
    )
    op.execute("SELECT setval(pg_get_serial_sequence('roles', 'id'), (SELECT max(id) FROM roles))")

    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("email", sa.String(length=320), nullable=False, unique=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("totp_secret_enc", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    op.create_table(
        "user_roles",
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "role_id",
            sa.BigInteger(),
            sa.ForeignKey("roles.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )

    op.create_table(
        "sessions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])

    op.create_table(
        "secret_refs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.String(length=128), nullable=False, unique=True),
        sa.Column("openbao_path", sa.String(length=512), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    op.create_table(
        "attack_techniques",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("tactic", sa.String(length=16), nullable=False),
        sa.Column("technique", sa.String(length=32), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "parent_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("attack_techniques.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("url", sa.Text(), nullable=True),
        sa.UniqueConstraint("technique", "tactic", name="uq_attack_techniques_technique_tactic"),
    )
    op.create_index("ix_attack_techniques_technique", "attack_techniques", ["technique"])
    op.create_index("ix_attack_techniques_tactic", "attack_techniques", ["tactic"])
    _seed_attack_catalog()

    op.execute(
        """
        CREATE TABLE events (
            id BIGSERIAL NOT NULL,
            engagement_id UUID,
            run_id UUID,
            type VARCHAR(64) NOT NULL,
            payload JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        ) PARTITION BY RANGE (created_at)
        """
    )
    op.execute("CREATE INDEX ix_events_engagement_id_id ON events (engagement_id, id)")
    op.execute("CREATE INDEX ix_events_created_at ON events (created_at)")
    op.execute(
        """
        DO $$
        DECLARE
            month_start DATE := date_trunc('month', now())::date;
            next_month DATE := (month_start + INTERVAL '1 month')::date;
            after_next DATE := (month_start + INTERVAL '2 months')::date;
        BEGIN
            EXECUTE format(
                'CREATE TABLE events_%s PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                to_char(month_start, 'YYYYMM'), month_start::timestamptz, next_month::timestamptz
            );
            EXECUTE format(
                'CREATE TABLE events_%s PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                to_char(next_month, 'YYYYMM'), next_month::timestamptz, after_next::timestamptz
            );
        END $$;
        """
    )
    op.execute("CREATE TABLE events_default PARTITION OF events DEFAULT")
    op.execute(
        """
        CREATE FUNCTION sekira_reject_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'append-only table % cannot be modified', TG_TABLE_NAME
                USING ERRCODE = '55000';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER events_append_only
        BEFORE UPDATE OR DELETE ON events
        FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS events CASCADE")
    op.execute("DROP FUNCTION IF EXISTS sekira_reject_mutation()")
    op.drop_table("attack_techniques")
    op.drop_table("secret_refs")
    op.drop_table("sessions")
    op.drop_table("user_roles")
    op.drop_table("users")
    op.drop_table("roles")
    postgresql.ENUM(name="killchain_stage").drop(op.get_bind(), checkfirst=True)
