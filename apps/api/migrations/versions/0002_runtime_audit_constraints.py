"""Security hardening: least-privilege runtime, audit, and events constraints.

Revision ID: 0002_runtime_audit_constraints
Revises: 0001_identity_access_events
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.events import PERSISTABLE_EVENT_TYPES
from sqlalchemy.dialects import postgresql

revision: str = "0002_runtime_audit_constraints"
down_revision: str | None = "0001_identity_access_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("last_totp_step", sa.BigInteger(), nullable=True))

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "attempted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
    )
    op.create_index(
        "ix_login_attempts_scope_key_time",
        "login_attempts",
        ["scope", "key_hash", "attempted_at"],
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("engagement_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=64), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("subject_type", sa.String(length=64), nullable=True),
        sa.Column("subject_id", sa.String(length=128), nullable=True),
        sa.Column(
            "attrs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.Column("prev_hash", sa.String(length=64), nullable=False, server_default=sa.text("''")),
        sa.Column("hash", sa.String(length=64), nullable=False),
    )
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])
    op.create_index("ix_audit_logs_engagement_id", "audit_logs", ["engagement_id"])

    op.create_table(
        "engagements",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'active', 'closed', 'archived')",
            name="ck_engagements_status",
        ),
    )
    op.create_table(
        "engagement_members",
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("role", sa.String(length=16), nullable=False, server_default=sa.text("'member'")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "role IN ('owner', 'member', 'viewer')", name="ck_engagement_members_role"
        ),
    )

    # Event log: clock timestamp at insert, composite PK matching partition key,
    # per-type/payload constraints, and TRUNCATE protection.
    op.execute("ALTER TABLE events ALTER COLUMN created_at SET DEFAULT clock_timestamp()")
    op.execute("ALTER TABLE events ADD CONSTRAINT events_pkey PRIMARY KEY (id, created_at)")
    allowed_types = ", ".join(
        f"'{item.value}'"
        for item in sorted(PERSISTABLE_EVENT_TYPES, key=lambda event_type: event_type.value)
    )
    op.execute(
        f"ALTER TABLE events ADD CONSTRAINT ck_events_type CHECK (type IN ({allowed_types}))"
    )
    op.execute(
        "ALTER TABLE events ADD CONSTRAINT ck_events_payload_object "
        "CHECK (jsonb_typeof(payload) = 'object')"
    )
    op.execute(
        """
        CREATE TRIGGER events_no_truncate
        BEFORE TRUNCATE ON events
        FOR EACH STATEMENT EXECUTE FUNCTION sekira_reject_mutation()
        """
    )

    # Append-only audit log.
    op.execute(
        """
        CREATE TRIGGER audit_logs_append_only
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_logs_no_truncate
        BEFORE TRUNCATE ON audit_logs
        FOR EACH STATEMENT EXECUTE FUNCTION sekira_reject_mutation()
        """
    )

    # Every user must keep at least one role (enforced at commit time).
    op.execute(
        """
        CREATE FUNCTION sekira_require_user_role() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            uid UUID;
        BEGIN
            IF TG_TABLE_NAME = 'users' THEN
                uid := NEW.id;
            ELSIF TG_OP = 'DELETE' THEN
                uid := OLD.user_id;
            ELSE
                uid := NEW.user_id;
            END IF;
            IF EXISTS (SELECT 1 FROM users WHERE id = uid)
               AND NOT EXISTS (SELECT 1 FROM user_roles WHERE user_id = uid) THEN
                RAISE EXCEPTION 'user % must have at least one role', uid
                    USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER users_require_role
        AFTER INSERT OR UPDATE ON users
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION sekira_require_user_role()
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER user_roles_require_role
        AFTER INSERT OR UPDATE OR DELETE ON user_roles
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION sekira_require_user_role()
        """
    )

    # Partition lifecycle helpers, callable by the least-privilege runtime role.
    op.execute(
        """
        CREATE FUNCTION sekira_ensure_event_partitions(months_ahead INTEGER DEFAULT 12)
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            i INTEGER;
            month_start DATE := date_trunc('month', now())::date;
            m_start DATE;
            m_end DATE;
            part_name TEXT;
        BEGIN
            IF months_ahead < 0 THEN
                RAISE EXCEPTION 'months_ahead must be non-negative';
            END IF;
            FOR i IN 0..months_ahead LOOP
                m_start := (month_start + make_interval(months => i))::date;
                m_end := (m_start + INTERVAL '1 month')::date;
                part_name := 'events_' || to_char(m_start, 'YYYYMM');
                IF to_regclass(format('public.%I', part_name)) IS NULL THEN
                    EXECUTE format(
                        'CREATE TABLE public.%I PARTITION OF public.events FOR VALUES FROM (%L) TO (%L)',
                        part_name, m_start::timestamptz, m_end::timestamptz
                    );
                END IF;
            END LOOP;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION sekira_drop_expired_event_partitions(retention_days INTEGER DEFAULT 30)
        RETURNS INTEGER
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            rec RECORD;
            dropped INTEGER := 0;
            cutoff TIMESTAMPTZ := now() - make_interval(days => retention_days);
            part_end TIMESTAMPTZ;
        BEGIN
            IF retention_days < 1 THEN
                RAISE EXCEPTION 'retention_days must be positive';
            END IF;
            FOR rec IN
                SELECT c.relname
                FROM pg_inherits i
                JOIN pg_class c ON c.oid = i.inhrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE i.inhparent = 'public.events'::regclass
                  AND n.nspname = 'public'
                  AND c.relname ~ '^events_[0-9]{6}$'
            LOOP
                part_end := (
                    make_date(
                        substr(rec.relname, 8, 4)::int,
                        substr(rec.relname, 12, 2)::int,
                        1
                    ) + INTERVAL '1 month'
                )::timestamptz;
                IF part_end <= cutoff THEN
                    EXECUTE format('DROP TABLE public.%I', rec.relname);
                    dropped := dropped + 1;
                END IF;
            END LOOP;
            RETURN dropped;
        END;
        $$
        """
    )
    op.execute("SELECT sekira_ensure_event_partitions(12)")

    # Least-privilege runtime role: not table owner, no mutation of events/audit.
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sekira_app') THEN
                CREATE ROLE sekira_app NOLOGIN;
            END IF;
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC")
    op.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC")
    op.execute("GRANT USAGE ON SCHEMA public TO sekira_app")
    op.execute("GRANT SELECT ON roles, attack_techniques TO sekira_app")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON engagements, engagement_members TO sekira_app"
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON users TO sekira_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON user_roles TO sekira_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON sessions TO sekira_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON secret_refs TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON events TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON audit_logs TO sekira_app")
    op.execute("GRANT SELECT, INSERT, DELETE ON login_attempts TO sekira_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sekira_app")
    op.execute("GRANT EXECUTE ON FUNCTION sekira_ensure_event_partitions(integer) TO sekira_app")
    op.execute(
        "GRANT EXECUTE ON FUNCTION sekira_drop_expired_event_partitions(integer) TO sekira_app"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE EXECUTE ON FUNCTION sekira_drop_expired_event_partitions(integer) FROM sekira_app"
    )
    op.execute("REVOKE EXECUTE ON FUNCTION sekira_ensure_event_partitions(integer) FROM sekira_app")
    op.execute("DROP FUNCTION IF EXISTS sekira_drop_expired_event_partitions(integer)")
    op.execute("DROP FUNCTION IF EXISTS sekira_ensure_event_partitions(integer)")
    op.execute("DROP TRIGGER IF EXISTS user_roles_require_role ON user_roles")
    op.execute("DROP TRIGGER IF EXISTS users_require_role ON users")
    op.execute("DROP FUNCTION IF EXISTS sekira_require_user_role()")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_no_truncate ON audit_logs")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs")
    op.execute("DROP TRIGGER IF EXISTS events_no_truncate ON events")
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_payload_object")
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_type")
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS events_pkey")
    op.execute("ALTER TABLE events ALTER COLUMN created_at SET DEFAULT now()")
    op.drop_table("engagement_members")
    op.drop_table("engagements")
    op.drop_index("ix_audit_logs_engagement_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_index("ix_login_attempts_scope_key_time", table_name="login_attempts")
    op.drop_table("login_attempts")
    op.drop_column("users", "last_totp_step")
