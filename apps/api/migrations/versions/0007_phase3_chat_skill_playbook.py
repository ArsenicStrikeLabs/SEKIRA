"""Phase 3: agent chat, approvals, skills, playbooks, findings, artifacts, traffic.

Revision ID: 0007_phase3_chat_skill_playbook
Revises: 0006_phase2_audit_chain_anchor
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import (
    APPROVAL_STATUS_VALUES,
    CHAT_MESSAGE_ROLE_VALUES,
    FINDING_SEVERITY_VALUES,
    FINDING_STATUS_VALUES,
    PLAYBOOK_RUN_STATUS_VALUES,
    PLAYBOOK_STEP_STATUS_VALUES,
    RISK_LEVEL_VALUES,
    TRAFFIC_KIND_VALUES,
)
from sekira_core.events import PERSISTABLE_EVENT_TYPES
from sqlalchemy.dialects import postgresql

revision: str = "0007_phase3_chat_skill_playbook"
down_revision: str | None = "0006_phase2_audit_chain_anchor"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
        server_default=sa.text("gen_random_uuid()"),
    )


def _timestamps() -> tuple[sa.Column[object], sa.Column[object]]:
    return (
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )


def upgrade() -> None:
    op.create_table(
        "agent_threads",
        _uuid_pk(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint("length(btrim(title)) > 0", name="ck_agent_threads_title"),
    )
    op.create_index("ix_agent_threads_engagement_id", "agent_threads", ["engagement_id"])

    op.create_table(
        "agent_chat_messages",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column(
            "thread_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_threads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("tool_call_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("token_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint(
            f"role IN ({_quoted(CHAT_MESSAGE_ROLE_VALUES)})",
            name="ck_agent_chat_messages_role",
        ),
    )
    op.create_index("ix_agent_chat_messages_thread_id", "agent_chat_messages", ["thread_id", "id"])

    op.create_table(
        "approvals",
        _uuid_pk(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("subject_type", sa.String(length=64), nullable=False),
        sa.Column("subject_id", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("target", sa.Text(), nullable=True),
        sa.Column(
            "arguments",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("impact", sa.Text(), nullable=True),
        sa.Column(
            "risk_level", sa.String(length=16), nullable=False, server_default=sa.text("'high'")
        ),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'pending'")
        ),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("requested_by_actor", sa.String(length=128), nullable=True),
        sa.Column(
            "decided_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            f"status IN ({_quoted(APPROVAL_STATUS_VALUES)})", name="ck_approvals_status"
        ),
        sa.CheckConstraint(
            f"risk_level IN ({_quoted(RISK_LEVEL_VALUES)})", name="ck_approvals_risk_level"
        ),
        sa.CheckConstraint("jsonb_typeof(arguments) = 'object'", name="ck_approvals_arguments"),
        sa.CheckConstraint("length(btrim(subject_type)) > 0", name="ck_approvals_subject_type"),
        sa.CheckConstraint("length(btrim(action)) > 0", name="ck_approvals_action"),
    )
    op.create_index("ix_approvals_engagement_status", "approvals", ["engagement_id", "status"])
    op.create_index(
        "ix_approvals_fingerprint", "approvals", ["engagement_id", "fingerprint", "status"]
    )
    op.create_index("ix_approvals_subject", "approvals", ["subject_type", "subject_id"])

    op.create_table(
        "skills",
        _uuid_pk(),
        sa.Column("slug", sa.String(length=128), nullable=False, unique=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "risk_level", sa.String(length=16), nullable=False, server_default=sa.text("'low'")
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint("length(btrim(slug)) > 0", name="ck_skills_slug"),
        sa.CheckConstraint(
            f"risk_level IN ({_quoted(RISK_LEVEL_VALUES)})", name="ck_skills_risk_level"
        ),
        sa.CheckConstraint("jsonb_typeof(tags) = 'array'", name="ck_skills_tags"),
    )

    op.create_table(
        "skill_versions",
        _uuid_pk(),
        sa.Column(
            "skill_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("skills.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column(
            "manifest",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("content", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("checksum", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("jsonb_typeof(manifest) = 'object'", name="ck_skill_versions_manifest"),
        sa.UniqueConstraint("skill_id", "version", name="uq_skill_versions_skill_version"),
    )
    op.create_index("ix_skill_versions_skill_id", "skill_versions", ["skill_id"])

    op.create_table(
        "playbooks",
        _uuid_pk(),
        sa.Column("slug", sa.String(length=128), nullable=False, unique=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "definition",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint("length(btrim(slug)) > 0", name="ck_playbooks_slug"),
        sa.CheckConstraint("version >= 1", name="ck_playbooks_version"),
        sa.CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_playbooks_definition"),
    )

    op.create_table(
        "playbook_runs",
        _uuid_pk(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "playbook_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("playbooks.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "objective_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("objectives.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'pending'")
        ),
        sa.Column(
            "inputs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "outputs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            f"status IN ({_quoted(PLAYBOOK_RUN_STATUS_VALUES)})",
            name="ck_playbook_runs_status",
        ),
        sa.CheckConstraint("jsonb_typeof(inputs) = 'object'", name="ck_playbook_runs_inputs"),
        sa.CheckConstraint("jsonb_typeof(outputs) = 'object'", name="ck_playbook_runs_outputs"),
    )
    op.create_index(
        "ix_playbook_runs_engagement_status", "playbook_runs", ["engagement_id", "status"]
    )
    op.create_index("ix_playbook_runs_playbook_id", "playbook_runs", ["playbook_id"])

    op.create_table(
        "playbook_steps",
        _uuid_pk(),
        sa.Column(
            "playbook_run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("playbook_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("step_key", sa.String(length=128), nullable=False),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'pending'")
        ),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column("attack_technique", sa.String(length=32), nullable=True),
        sa.Column(
            "output",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "approval_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("approvals.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            f"status IN ({_quoted(PLAYBOOK_STEP_STATUS_VALUES)})",
            name="ck_playbook_steps_status",
        ),
        sa.CheckConstraint("jsonb_typeof(output) = 'object'", name="ck_playbook_steps_output"),
        sa.CheckConstraint("attempt >= 0", name="ck_playbook_steps_attempt"),
        sa.UniqueConstraint("playbook_run_id", "step_key", name="uq_playbook_steps_run_step"),
    )
    op.create_index("ix_playbook_steps_run_id", "playbook_steps", ["playbook_run_id"])

    op.create_table(
        "findings",
        _uuid_pk(),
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
        sa.Column(
            "company_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("companies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column(
            "severity", sa.String(length=16), nullable=False, server_default=sa.text("'medium'")
        ),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default=sa.text("'open'")),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("cwe", sa.String(length=32), nullable=True),
        sa.Column("owasp", sa.String(length=64), nullable=True),
        sa.Column(
            "killchain_stage",
            postgresql.ENUM(name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column("attack_tactic", sa.String(length=16), nullable=True),
        sa.Column("attack_technique", sa.String(length=32), nullable=True),
        sa.Column(
            "target_asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("target_assets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("impact", sa.Text(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("reproduction_steps", sa.Text(), nullable=True),
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("node_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "owner_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "verified_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("false_positive_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint(
            f"severity IN ({_quoted(FINDING_SEVERITY_VALUES)})", name="ck_findings_severity"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(FINDING_STATUS_VALUES)})", name="ck_findings_status"
        ),
        sa.CheckConstraint("cvss IS NULL OR (cvss >= 0 AND cvss <= 10)", name="ck_findings_cvss"),
        sa.CheckConstraint("length(btrim(title)) > 0", name="ck_findings_title"),
    )
    op.create_index("ix_findings_engagement_id", "findings", ["engagement_id"])
    op.create_index("ix_findings_engagement_status", "findings", ["engagement_id", "status"])
    op.create_index("ix_findings_engagement_severity", "findings", ["engagement_id", "severity"])

    op.create_table(
        "artifacts",
        _uuid_pk(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("filename", sa.Text(), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("storage_key", sa.Text(), nullable=False, unique=True),
        sa.Column(
            "created_by",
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
        sa.CheckConstraint("size_bytes >= 0", name="ck_artifacts_size"),
        sa.CheckConstraint("length(btrim(filename)) > 0", name="ck_artifacts_filename"),
    )
    op.create_index("ix_artifacts_engagement_id", "artifacts", ["engagement_id"])

    # --- Append-only partitioned traffic records -----------------------------
    op.execute(
        f"""
        CREATE TABLE traffic_records (
            id BIGSERIAL NOT NULL,
            engagement_id UUID NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
            run_id UUID REFERENCES agent_runs(id) ON DELETE SET NULL,
            tool_call_id UUID REFERENCES tool_calls(id) ON DELETE SET NULL,
            c2_session_id UUID REFERENCES c2_sessions(id) ON DELETE SET NULL,
            finding_id UUID REFERENCES findings(id) ON DELETE SET NULL,
            kind VARCHAR(16) NOT NULL,
            method VARCHAR(16),
            host TEXT,
            path TEXT,
            status_code INTEGER,
            request_size INTEGER NOT NULL DEFAULT 0,
            response_size INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            request_headers JSONB NOT NULL DEFAULT '{{}}'::jsonb,
            response_headers JSONB NOT NULL DEFAULT '{{}}'::jsonb,
            req_artifact_id UUID,
            resp_artifact_id UUID,
            pcap_artifact_id UUID,
            metadata JSONB NOT NULL DEFAULT '{{}}'::jsonb,
            CONSTRAINT ck_traffic_records_kind CHECK (kind IN ({_quoted(TRAFFIC_KIND_VALUES)})),
            CONSTRAINT ck_traffic_records_status_code
                CHECK (status_code IS NULL OR (status_code >= 100 AND status_code <= 599)),
            CONSTRAINT ck_traffic_records_sizes
                CHECK (request_size >= 0 AND response_size >= 0 AND duration_ms >= 0),
            CONSTRAINT ck_traffic_records_req_headers
                CHECK (jsonb_typeof(request_headers) = 'object'),
            CONSTRAINT ck_traffic_records_resp_headers
                CHECK (jsonb_typeof(response_headers) = 'object'),
            CONSTRAINT ck_traffic_records_metadata
                CHECK (jsonb_typeof(metadata) = 'object'),
            PRIMARY KEY (id, started_at)
        ) PARTITION BY RANGE (started_at)
        """
    )
    op.execute(
        "CREATE INDEX ix_traffic_records_engagement_started "
        "ON traffic_records (engagement_id, started_at)"
    )
    op.execute(
        "CREATE INDEX ix_traffic_records_engagement_id ON traffic_records (engagement_id, id)"
    )
    op.execute("CREATE INDEX ix_traffic_records_run_id ON traffic_records (run_id)")
    op.execute("CREATE INDEX ix_traffic_records_c2_session_id ON traffic_records (c2_session_id)")
    op.execute("CREATE INDEX ix_traffic_records_host ON traffic_records (engagement_id, host)")
    op.execute(
        """
        DO $$
        DECLARE
            month_start DATE := date_trunc('month', now())::date;
            next_month DATE := (month_start + INTERVAL '1 month')::date;
            after_next DATE := (month_start + INTERVAL '2 months')::date;
        BEGIN
            EXECUTE format(
                'CREATE TABLE traffic_records_%s PARTITION OF traffic_records '
                'FOR VALUES FROM (%L) TO (%L)',
                to_char(month_start, 'YYYYMM'), month_start::timestamptz, next_month::timestamptz
            );
            EXECUTE format(
                'CREATE TABLE traffic_records_%s PARTITION OF traffic_records '
                'FOR VALUES FROM (%L) TO (%L)',
                to_char(next_month, 'YYYYMM'), next_month::timestamptz, after_next::timestamptz
            );
        END $$;
        """
    )
    op.execute("CREATE TABLE traffic_records_default PARTITION OF traffic_records DEFAULT")
    op.execute(
        """
        CREATE TRIGGER traffic_records_append_only
        BEFORE UPDATE OR DELETE ON traffic_records
        FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
        """
    )
    op.execute(
        """
        CREATE TRIGGER traffic_records_no_truncate
        BEFORE TRUNCATE ON traffic_records
        FOR EACH STATEMENT EXECUTE FUNCTION sekira_reject_mutation()
        """
    )
    op.execute(
        """
        CREATE FUNCTION sekira_ensure_traffic_partitions(months_ahead INTEGER DEFAULT 12)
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
                part_name := 'traffic_records_' || to_char(m_start, 'YYYYMM');
                IF to_regclass(format('public.%I', part_name)) IS NULL THEN
                    EXECUTE format(
                        'CREATE TABLE public.%I PARTITION OF public.traffic_records '
                        'FOR VALUES FROM (%L) TO (%L)',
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
        CREATE FUNCTION sekira_drop_expired_traffic_partitions(retention_days INTEGER DEFAULT 90)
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
                WHERE i.inhparent = 'public.traffic_records'::regclass
                  AND n.nspname = 'public'
                  AND c.relname ~ '^traffic_records_[0-9]{6}$'
            LOOP
                part_end := (
                    make_date(
                        substr(rec.relname, 17, 4)::int,
                        substr(rec.relname, 21, 2)::int,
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
    op.execute("SELECT sekira_ensure_traffic_partitions(12)")

    # --- Phase 3 forward-reference foreign keys -----------------------------
    op.create_foreign_key(
        "fk_objectives_finding_id",
        "objectives",
        "findings",
        ["finding_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_agent_runs_thread_id",
        "agent_runs",
        "agent_threads",
        ["thread_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_agent_runs_playbook_run_id",
        "agent_runs",
        "playbook_runs",
        ["playbook_run_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_command_logs_stdout_artifact_id",
        "command_logs",
        "artifacts",
        ["stdout_artifact_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_command_logs_stderr_artifact_id",
        "command_logs",
        "artifacts",
        ["stderr_artifact_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # --- Event type check constraint includes Phase 3 playbook events --------
    allowed_types = ", ".join(
        f"'{item.value}'"
        for item in sorted(PERSISTABLE_EVENT_TYPES, key=lambda event_type: event_type.value)
    )
    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_type")
    op.execute(
        f"ALTER TABLE events ADD CONSTRAINT ck_events_type CHECK (type IN ({allowed_types}))"
    )

    # --- Runtime role grants --------------------------------------------------
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON agent_threads, approvals TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON agent_chat_messages TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON skills, skill_versions, playbooks TO sekira_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON playbook_runs, playbook_steps TO sekira_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON findings TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON artifacts TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON traffic_records TO sekira_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sekira_app")
    op.execute("GRANT EXECUTE ON FUNCTION sekira_ensure_traffic_partitions(integer) TO sekira_app")
    op.execute(
        "GRANT EXECUTE ON FUNCTION sekira_drop_expired_traffic_partitions(integer) TO sekira_app"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE EXECUTE ON FUNCTION sekira_drop_expired_traffic_partitions(integer) FROM sekira_app"
    )
    op.execute(
        "REVOKE EXECUTE ON FUNCTION sekira_ensure_traffic_partitions(integer) FROM sekira_app"
    )
    op.execute("REVOKE ALL ON traffic_records FROM sekira_app")
    op.execute("REVOKE ALL ON artifacts FROM sekira_app")
    op.execute("REVOKE ALL ON findings FROM sekira_app")
    op.execute("REVOKE ALL ON playbook_steps, playbook_runs FROM sekira_app")
    op.execute("REVOKE ALL ON playbooks, skill_versions, skills FROM sekira_app")
    op.execute("REVOKE ALL ON agent_chat_messages FROM sekira_app")
    op.execute("REVOKE ALL ON approvals, agent_threads FROM sekira_app")

    op.execute("ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_type")
    from sekira_core.events import EventType

    baseline = sorted(
        event_type.value
        for event_type in PERSISTABLE_EVENT_TYPES
        if event_type not in {EventType.PLAYBOOK_RUN_UPDATED, EventType.PLAYBOOK_STEP_UPDATED}
    )
    allowed = ", ".join(f"'{value}'" for value in baseline)
    op.execute(f"ALTER TABLE events ADD CONSTRAINT ck_events_type CHECK (type IN ({allowed}))")

    op.drop_constraint("fk_command_logs_stderr_artifact_id", "command_logs", type_="foreignkey")
    op.drop_constraint("fk_command_logs_stdout_artifact_id", "command_logs", type_="foreignkey")
    op.drop_constraint("fk_agent_runs_playbook_run_id", "agent_runs", type_="foreignkey")
    op.drop_constraint("fk_agent_runs_thread_id", "agent_runs", type_="foreignkey")
    op.drop_constraint("fk_objectives_finding_id", "objectives", type_="foreignkey")

    op.execute("DROP FUNCTION IF EXISTS sekira_drop_expired_traffic_partitions(integer)")
    op.execute("DROP FUNCTION IF EXISTS sekira_ensure_traffic_partitions(integer)")
    op.execute("DROP TRIGGER IF EXISTS traffic_records_no_truncate ON traffic_records")
    op.execute("DROP TRIGGER IF EXISTS traffic_records_append_only ON traffic_records")
    op.drop_table("traffic_records")
    op.drop_index("ix_artifacts_engagement_id", table_name="artifacts")
    op.drop_table("artifacts")
    op.drop_index("ix_findings_engagement_severity", table_name="findings")
    op.drop_index("ix_findings_engagement_status", table_name="findings")
    op.drop_index("ix_findings_engagement_id", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_playbook_steps_run_id", table_name="playbook_steps")
    op.drop_table("playbook_steps")
    op.drop_index("ix_playbook_runs_playbook_id", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_engagement_status", table_name="playbook_runs")
    op.drop_table("playbook_runs")
    op.drop_table("playbooks")
    op.drop_index("ix_skill_versions_skill_id", table_name="skill_versions")
    op.drop_table("skill_versions")
    op.drop_table("skills")
    op.drop_index("ix_approvals_subject", table_name="approvals")
    op.drop_index("ix_approvals_fingerprint", table_name="approvals")
    op.drop_index("ix_approvals_engagement_status", table_name="approvals")
    op.drop_table("approvals")
    op.drop_index("ix_agent_chat_messages_thread_id", table_name="agent_chat_messages")
    op.drop_table("agent_chat_messages")
    op.drop_index("ix_agent_threads_engagement_id", table_name="agent_threads")
    op.drop_table("agent_threads")
