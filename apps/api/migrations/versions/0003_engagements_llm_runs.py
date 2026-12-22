"""Engagement scope, objectives, LLM profiles, runs, logs, and metrics.

Revision ID: 0003_engagements_llm_runs
Revises: 0002_runtime_audit_constraints
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import (
    OBJECTIVE_STATUS_VALUES,
    RISK_LEVEL_VALUES,
    RUN_STATUS_VALUES,
    SCOPE_ACTION_VALUES,
    TARGET_ASSET_KIND_VALUES,
    TARGET_ASSET_STATUS_VALUES,
)
from sekira_core.killchain import KILL_CHAIN_STAGE_VALUES
from sqlalchemy.dialects import postgresql

revision: str = "0003_engagements_llm_runs"
down_revision: str | None = "0002_runtime_audit_constraints"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _uuid_column(*, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        nullable=nullable,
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
    # --- Engagement enrichment -------------------------------------------------
    op.add_column("engagements", sa.Column("client_name", sa.Text(), nullable=True))
    op.add_column("engagements", sa.Column("starts_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("engagements", sa.Column("ends_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "engagements", sa.Column("roe_artifact_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.add_column(
        "engagements", sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.add_column(
        "engagements",
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "engagements",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_foreign_key(
        "fk_engagements_created_by",
        "engagements",
        "users",
        ["created_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_check_constraint(
        "ck_engagements_period",
        "engagements",
        "ends_at IS NULL OR starts_at IS NULL OR ends_at >= starts_at",
    )
    op.create_index("ix_engagements_status", "engagements", ["status"])

    # --- Engagement scope ------------------------------------------------------
    op.create_table(
        "companies",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("engagement_id", "name", name="uq_companies_engagement_name"),
    )
    op.create_index("ix_companies_engagement_id", "companies", ["engagement_id"])

    op.create_table(
        "target_assets",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "company_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("companies.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("discovered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default=sa.text("'new'")),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        *_timestamps(),
        sa.CheckConstraint(
            f"kind IN ({_quoted(TARGET_ASSET_KIND_VALUES)})", name="ck_target_assets_kind"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(TARGET_ASSET_STATUS_VALUES)})", name="ck_target_assets_status"
        ),
        sa.CheckConstraint("length(btrim(value)) > 0", name="ck_target_assets_value"),
        sa.UniqueConstraint(
            "engagement_id",
            "company_id",
            "kind",
            "value",
            name="uq_target_assets_identity",
        ),
    )
    op.create_index("ix_target_assets_engagement_id", "target_assets", ["engagement_id"])
    op.create_index("ix_target_assets_company_id", "target_assets", ["company_id"])

    op.create_table(
        "scope_rules",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("action", sa.String(length=8), nullable=False),
        sa.Column("target_pattern", sa.Text(), nullable=False),
        sa.Column(
            "ports",
            postgresql.ARRAY(sa.Integer()),
            nullable=False,
            server_default=sa.text("'{}'::integer[]"),
        ),
        sa.Column(
            "protocols",
            postgresql.ARRAY(sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column("note", sa.Text(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            f"action IN ({_quoted(SCOPE_ACTION_VALUES)})", name="ck_scope_rules_action"
        ),
        sa.CheckConstraint("length(btrim(target_pattern)) > 0", name="ck_scope_rules_target"),
    )
    op.create_index("ix_scope_rules_engagement_id", "scope_rules", ["engagement_id"])
    op.create_index("ix_scope_rules_engagement_action", "scope_rules", ["engagement_id", "action"])

    # --- Objectives ------------------------------------------------------------
    op.create_table(
        "objectives",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "company_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("companies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("c2_session_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "target_stage",
            postgresql.ENUM(*KILL_CHAIN_STAGE_VALUES, name="killchain_stage", create_type=False),
            nullable=False,
        ),
        sa.Column("attack_tactic", sa.String(length=16), nullable=False),
        sa.Column("attack_technique", sa.String(length=32), nullable=True),
        sa.Column(
            "success_criteria",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "constraints",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "risk_level", sa.String(length=16), nullable=False, server_default=sa.text("'medium'")
        ),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'draft'")
        ),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_objectives_created_by", ondelete="SET NULL"
        ),
        sa.CheckConstraint(
            f"risk_level IN ({_quoted(RISK_LEVEL_VALUES)})", name="ck_objectives_risk_level"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(OBJECTIVE_STATUS_VALUES)})", name="ck_objectives_status"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(success_criteria) = 'array'", name="ck_objectives_success_criteria"
        ),
        sa.CheckConstraint("jsonb_typeof(constraints) = 'array'", name="ck_objectives_constraints"),
        sa.CheckConstraint("length(btrim(title)) > 0", name="ck_objectives_title"),
    )
    op.create_index("ix_objectives_engagement_id", "objectives", ["engagement_id"])
    op.create_index("ix_objectives_engagement_status", "objectives", ["engagement_id", "status"])
    op.create_index(
        "ix_objectives_engagement_stage", "objectives", ["engagement_id", "target_stage"]
    )

    # --- LLM profiles, calls, runs, tools, metrics ----------------------------
    op.create_table(
        "llm_profiles",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("base_url", sa.Text(), nullable=True),
        sa.Column("api_key_ref", sa.Text(), nullable=True),
        sa.Column(
            "params",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "fallback",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "roles",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_llm_profiles_created_by", ondelete="SET NULL"
        ),
        sa.CheckConstraint("position('/' in model) > 0", name="ck_llm_profiles_model"),
        sa.UniqueConstraint(
            "engagement_id",
            "name",
            name="uq_llm_profiles_scope_name",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index("ix_llm_profiles_engagement_id", "llm_profiles", ["engagement_id"])
    op.create_index("ix_llm_profiles_is_default", "llm_profiles", ["is_default"])

    op.create_table(
        "llm_calls",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("engagement_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "profile_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("llm_profiles.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("request_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("response_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("cache_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default=sa.text("0")),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("first_token_ms", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("is_fallback", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint(
            "status IN ('success', 'error', 'timeout', 'budget_exhausted')",
            name="ck_llm_calls_status",
        ),
        sa.CheckConstraint(
            "request_tokens >= 0 AND response_tokens >= 0 AND cache_tokens >= 0 "
            "AND cost_usd >= 0 AND latency_ms >= 0",
            name="ck_llm_calls_usage",
        ),
    )
    op.create_index("ix_llm_calls_engagement_created", "llm_calls", ["engagement_id", "created_at"])
    op.create_index("ix_llm_calls_engagement_model", "llm_calls", ["engagement_id", "model"])
    op.create_index("ix_llm_calls_run_id", "llm_calls", ["run_id"])
    op.create_index("ix_llm_calls_profile_id", "llm_calls", ["profile_id"])

    op.create_table(
        "agent_runs",
        _uuid_column(),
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
        sa.Column("thread_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("playbook_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "status", sa.String(length=24), nullable=False, server_default=sa.text("'queued'")
        ),
        sa.Column(
            "stage",
            postgresql.ENUM(*KILL_CHAIN_STAGE_VALUES, name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column(
            "budget",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "usage",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            f"status IN ({_quoted(RUN_STATUS_VALUES)})", name="ck_agent_runs_status"
        ),
    )
    op.create_index("ix_agent_runs_engagement_id", "agent_runs", ["engagement_id"])
    op.create_index("ix_agent_runs_engagement_status", "agent_runs", ["engagement_id", "status"])
    op.create_index("ix_agent_runs_objective_id", "agent_runs", ["objective_id"])
    op.create_index("ix_agent_runs_created_at", "agent_runs", ["created_at"])

    op.create_table(
        "agent_messages",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="CASCADE"),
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
            "role IN ('system', 'user', 'assistant', 'tool')", name="ck_agent_messages_role"
        ),
    )
    op.create_index("ix_agent_messages_run_id", "agent_messages", ["run_id"])

    op.create_table(
        "tool_calls",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column(
            "source", sa.String(length=16), nullable=False, server_default=sa.text("'internal'")
        ),
        sa.Column(
            "arguments",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("result_summary", sa.Text(), nullable=True),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'running'")
        ),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "source IN ('internal', 'mcp', 'shell', 'c2')", name="ck_tool_calls_source"
        ),
        sa.CheckConstraint(
            "status IN ('running', 'success', 'error', 'denied')", name="ck_tool_calls_status"
        ),
    )
    op.create_index("ix_tool_calls_run_id", "tool_calls", ["run_id"])
    op.create_index("ix_tool_calls_engagement_id", "tool_calls", ["engagement_id"])

    op.create_table(
        "metrics_daily",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("engagement_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("profile_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("model", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column(
            "stage",
            postgresql.ENUM(*KILL_CHAIN_STAGE_VALUES, name="killchain_stage", create_type=False),
            nullable=True,
        ),
        sa.Column("tactic", sa.String(length=16), nullable=True),
        sa.Column("technique", sa.String(length=32), nullable=True),
        sa.Column("llm_calls", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("input_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("output_tokens", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default=sa.text("0")),
        sa.Column("findings_open", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("findings_new", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("findings_closed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("assets_in_scope", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("assets_tested", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.UniqueConstraint(
            "day",
            "engagement_id",
            "company_id",
            "profile_id",
            "model",
            "stage",
            "tactic",
            "technique",
            name="uq_metrics_daily_dimensions",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index("ix_metrics_daily_day", "metrics_daily", ["day"])
    op.create_index("ix_metrics_daily_engagement_day", "metrics_daily", ["engagement_id", "day"])

    # --- Operational logs ------------------------------------------------------
    op.execute(
        """
        CREATE TABLE logs (
            id BIGSERIAL NOT NULL,
            engagement_id UUID,
            run_id UUID,
            source VARCHAR(32) NOT NULL,
            level VARCHAR(16) NOT NULL,
            message TEXT NOT NULL,
            attrs JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (id, created_at)
        ) PARTITION BY RANGE (created_at)
        """
    )
    op.execute("CREATE INDEX ix_logs_engagement_id_id ON logs (engagement_id, id)")
    op.execute("CREATE INDEX ix_logs_created_at ON logs (created_at)")
    op.execute("CREATE INDEX ix_logs_engagement_level ON logs (engagement_id, level, source)")
    op.execute(
        """
        DO $$
        DECLARE
            month_start DATE := date_trunc('month', now())::date;
            next_month DATE := (month_start + INTERVAL '1 month')::date;
            after_next DATE := (month_start + INTERVAL '2 months')::date;
        BEGIN
            EXECUTE format(
                'CREATE TABLE logs_%s PARTITION OF logs FOR VALUES FROM (%L) TO (%L)',
                to_char(month_start, 'YYYYMM'), month_start::timestamptz, next_month::timestamptz
            );
            EXECUTE format(
                'CREATE TABLE logs_%s PARTITION OF logs FOR VALUES FROM (%L) TO (%L)',
                to_char(next_month, 'YYYYMM'), next_month::timestamptz, after_next::timestamptz
            );
        END $$;
        """
    )
    op.execute("CREATE TABLE logs_default PARTITION OF logs DEFAULT")
    op.execute(
        """
        CREATE TRIGGER logs_append_only
        BEFORE UPDATE OR DELETE ON logs
        FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
        """
    )
    op.execute(
        """
        CREATE TRIGGER logs_no_truncate
        BEFORE TRUNCATE ON logs
        FOR EACH STATEMENT EXECUTE FUNCTION sekira_reject_mutation()
        """
    )
    op.execute(
        """
        CREATE FUNCTION sekira_ensure_log_partitions(months_ahead INTEGER DEFAULT 12)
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
                part_name := 'logs_' || to_char(m_start, 'YYYYMM');
                IF to_regclass(format('public.%I', part_name)) IS NULL THEN
                    EXECUTE format(
                        'CREATE TABLE public.%I PARTITION OF public.logs FOR VALUES FROM (%L) TO (%L)',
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
        CREATE FUNCTION sekira_drop_expired_log_partitions(retention_days INTEGER DEFAULT 90)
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
                WHERE i.inhparent = 'public.logs'::regclass
                  AND n.nspname = 'public'
                  AND c.relname ~ '^logs_[0-9]{6}$'
            LOOP
                part_end := (
                    make_date(
                        substr(rec.relname, 6, 4)::int,
                        substr(rec.relname, 10, 2)::int,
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
    op.execute("SELECT sekira_ensure_log_partitions(12)")

    # --- Runtime role grants ---------------------------------------------------
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON companies, target_assets, scope_rules, "
        "objectives, llm_profiles, agent_runs, agent_messages, tool_calls, metrics_daily "
        "TO sekira_app"
    )
    op.execute("GRANT SELECT, INSERT ON llm_calls TO sekira_app")
    op.execute("GRANT SELECT, INSERT ON logs TO sekira_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sekira_app")
    op.execute("GRANT EXECUTE ON FUNCTION sekira_ensure_log_partitions(integer) TO sekira_app")
    op.execute(
        "GRANT EXECUTE ON FUNCTION sekira_drop_expired_log_partitions(integer) TO sekira_app"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE EXECUTE ON FUNCTION sekira_drop_expired_log_partitions(integer) FROM sekira_app"
    )
    op.execute("REVOKE EXECUTE ON FUNCTION sekira_ensure_log_partitions(integer) FROM sekira_app")
    op.execute("DROP FUNCTION IF EXISTS sekira_drop_expired_log_partitions(integer)")
    op.execute("DROP FUNCTION IF EXISTS sekira_ensure_log_partitions(integer)")
    op.execute("DROP TRIGGER IF EXISTS logs_no_truncate ON logs")
    op.execute("DROP TRIGGER IF EXISTS logs_append_only ON logs")
    op.execute("DROP TABLE IF EXISTS logs CASCADE")

    op.drop_index("ix_metrics_daily_engagement_day", table_name="metrics_daily")
    op.drop_index("ix_metrics_daily_day", table_name="metrics_daily")
    op.drop_table("metrics_daily")
    op.drop_index("ix_tool_calls_engagement_id", table_name="tool_calls")
    op.drop_index("ix_tool_calls_run_id", table_name="tool_calls")
    op.drop_table("tool_calls")
    op.drop_index("ix_agent_messages_run_id", table_name="agent_messages")
    op.drop_table("agent_messages")
    op.drop_index("ix_agent_runs_created_at", table_name="agent_runs")
    op.drop_index("ix_agent_runs_objective_id", table_name="agent_runs")
    op.drop_index("ix_agent_runs_engagement_status", table_name="agent_runs")
    op.drop_index("ix_agent_runs_engagement_id", table_name="agent_runs")
    op.drop_table("agent_runs")
    op.drop_index("ix_llm_calls_profile_id", table_name="llm_calls")
    op.drop_index("ix_llm_calls_run_id", table_name="llm_calls")
    op.drop_index("ix_llm_calls_engagement_model", table_name="llm_calls")
    op.drop_index("ix_llm_calls_engagement_created", table_name="llm_calls")
    op.drop_table("llm_calls")
    op.drop_index("ix_llm_profiles_is_default", table_name="llm_profiles")
    op.drop_index("ix_llm_profiles_engagement_id", table_name="llm_profiles")
    op.drop_table("llm_profiles")
    op.drop_index("ix_objectives_engagement_stage", table_name="objectives")
    op.drop_index("ix_objectives_engagement_status", table_name="objectives")
    op.drop_index("ix_objectives_engagement_id", table_name="objectives")
    op.drop_table("objectives")
    op.drop_index("ix_scope_rules_engagement_action", table_name="scope_rules")
    op.drop_index("ix_scope_rules_engagement_id", table_name="scope_rules")
    op.drop_table("scope_rules")
    op.drop_index("ix_target_assets_company_id", table_name="target_assets")
    op.drop_index("ix_target_assets_engagement_id", table_name="target_assets")
    op.drop_table("target_assets")
    op.drop_index("ix_companies_engagement_id", table_name="companies")
    op.drop_table("companies")

    op.drop_index("ix_engagements_status", table_name="engagements")
    op.drop_constraint("ck_engagements_period", "engagements", type_="check")
    op.drop_constraint("fk_engagements_created_by", "engagements", type_="foreignkey")
    op.drop_column("engagements", "updated_at")
    op.drop_column("engagements", "settings")
    op.drop_column("engagements", "created_by")
    op.drop_column("engagements", "roe_artifact_id")
    op.drop_column("engagements", "ends_at")
    op.drop_column("engagements", "starts_at")
    op.drop_column("engagements", "client_name")
