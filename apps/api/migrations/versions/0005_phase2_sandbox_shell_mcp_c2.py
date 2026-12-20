"""Phase 2: sandbox shells, MCP registry, C2 simulator, and kill switch.

Revision ID: 0005_phase2_sandbox_shell_mcp_c2
Revises: 0004_phase1_audit_hardening
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sekira_core.domain import (
    C2_PROTOCOL_VALUES,
    C2_SESSION_STATUS_VALUES,
    MCP_SERVER_STATUS_VALUES,
    MCP_TRANSPORT_VALUES,
    SHELL_SESSION_MODE_VALUES,
    SHELL_SESSION_STATUS_VALUES,
)
from sqlalchemy.dialects import postgresql

revision: str = "0005_phase2_sandbox_shell_mcp_c2"
down_revision: str | None = "0004_phase1_audit_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    """Render enum values for SQL ``IN`` checks."""

    return ", ".join(f"'{value}'" for value in values)


def _uuid_column() -> sa.Column[object]:
    """Primary-key UUID column matching the Phase 0-1 convention."""

    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
        server_default=sa.text("gen_random_uuid()"),
    )


def _timestamps() -> tuple[sa.Column[object], sa.Column[object]]:
    """Standard created_at/updated_at timestamp pair."""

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
    # --- Engagement kill switch state -----------------------------------------
    op.add_column(
        "engagements",
        sa.Column("kill_switched_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "engagements",
        sa.Column("kill_switched_by", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_engagements_kill_switched_by",
        "engagements",
        "users",
        ["kill_switched_by"],
        ["id"],
        ondelete="SET NULL",
    )

    # --- MCP registry ----------------------------------------------------------
    op.create_table(
        "mcp_servers",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("transport", sa.String(length=32), nullable=False),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("image", sa.Text(), nullable=True),
        sa.Column(
            "status", sa.String(length=32), nullable=False, server_default=sa.text("'registered'")
        ),
        sa.Column("last_health_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint(
            f"transport IN ({_quoted(MCP_TRANSPORT_VALUES)})", name="ck_mcp_servers_transport"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(MCP_SERVER_STATUS_VALUES)})", name="ck_mcp_servers_status"
        ),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_mcp_servers_name"),
        sa.UniqueConstraint(
            "engagement_id",
            "name",
            name="uq_mcp_servers_scope_name",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index("ix_mcp_servers_engagement_id", "mcp_servers", ["engagement_id"])
    op.create_index("ix_mcp_servers_status", "mcp_servers", ["status"])

    op.create_table(
        "mcp_tool_permissions",
        sa.Column(
            "mcp_server_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("tool_name", sa.Text(), primary_key=True, nullable=False),
        sa.Column(
            "permissions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "requires_approval",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "target_allowlist",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.CheckConstraint("length(btrim(tool_name)) > 0", name="ck_mcp_tool_permissions_name"),
        sa.CheckConstraint(
            "jsonb_typeof(permissions) = 'array'", name="ck_mcp_tool_permissions_permissions"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(target_allowlist) = 'array'",
            name="ck_mcp_tool_permissions_target_allowlist",
        ),
    )

    # --- C2 simulator ----------------------------------------------------------
    op.create_table(
        "c2_sessions",
        _uuid_column(),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("target_assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'listening'")
        ),
        sa.Column("last_checkin_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_timestamps(),
        sa.CheckConstraint(
            f"protocol IN ({_quoted(C2_PROTOCOL_VALUES)})", name="ck_c2_sessions_protocol"
        ),
        sa.CheckConstraint(
            f"status IN ({_quoted(C2_SESSION_STATUS_VALUES)})", name="ck_c2_sessions_status"
        ),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object'", name="ck_c2_sessions_metadata"),
    )
    op.create_index("ix_c2_sessions_engagement_id", "c2_sessions", ["engagement_id"])
    op.create_index("ix_c2_sessions_engagement_status", "c2_sessions", ["engagement_id", "status"])
    op.create_index("ix_c2_sessions_target_asset_id", "c2_sessions", ["target_asset_id"])

    op.create_table(
        "c2_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column(
            "c2_session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("c2_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint("jsonb_typeof(payload) = 'object'", name="ck_c2_events_payload"),
        sa.CheckConstraint("length(btrim(kind)) > 0", name="ck_c2_events_kind"),
    )
    op.create_index("ix_c2_events_session_id", "c2_events", ["c2_session_id", "id"])
    op.create_index("ix_c2_events_created_at", "c2_events", ["created_at"])

    # Objective intake can reference a Phase 2 C2 session.
    op.create_foreign_key(
        "fk_objectives_c2_session_id",
        "objectives",
        "c2_sessions",
        ["c2_session_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # --- Shell sessions and command logs --------------------------------------
    op.create_table(
        "shell_sessions",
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
            sa.ForeignKey("agent_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "c2_session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("c2_sessions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("container_id", sa.String(length=128), nullable=True),
        sa.Column(
            "mode", sa.String(length=16), nullable=False, server_default=sa.text("'interactive'")
        ),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default=sa.text("'starting'")
        ),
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
            f"status IN ({_quoted(SHELL_SESSION_STATUS_VALUES)})", name="ck_shell_sessions_status"
        ),
        sa.CheckConstraint(
            f"mode IN ({_quoted(SHELL_SESSION_MODE_VALUES)})", name="ck_shell_sessions_mode"
        ),
    )
    op.create_index("ix_shell_sessions_engagement_id", "shell_sessions", ["engagement_id"])
    op.create_index(
        "ix_shell_sessions_engagement_status", "shell_sessions", ["engagement_id", "status"]
    )
    op.create_index("ix_shell_sessions_run_id", "shell_sessions", ["run_id"])
    op.create_index("ix_shell_sessions_c2_session_id", "shell_sessions", ["c2_session_id"])

    op.create_table(
        "command_logs",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column(
            "engagement_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "shell_session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("shell_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agent_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("command", sa.Text(), nullable=False),
        sa.Column("cwd", sa.Text(), nullable=False, server_default=sa.text("'/workspace'")),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("stdout", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("stderr", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("stdout_artifact_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("stderr_artifact_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("redacted", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.CheckConstraint("length(btrim(command)) > 0", name="ck_command_logs_command"),
        sa.CheckConstraint("duration_ms >= 0", name="ck_command_logs_duration"),
    )
    op.create_index("ix_command_logs_session_id", "command_logs", ["shell_session_id", "id"])
    op.create_index(
        "ix_command_logs_engagement_id", "command_logs", ["engagement_id", "created_at"]
    )
    op.create_index("ix_command_logs_run_id", "command_logs", ["run_id"])

    # --- Runtime role grants ---------------------------------------------------
    op.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_servers, mcp_tool_permissions, "
        "shell_sessions, c2_sessions TO sekira_app"
    )
    op.execute("GRANT SELECT, INSERT ON command_logs TO sekira_app")
    op.execute("GRANT SELECT, INSERT, DELETE ON c2_events TO sekira_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sekira_app")


def downgrade() -> None:
    op.execute("REVOKE ALL ON command_logs, c2_events FROM sekira_app")
    op.execute(
        "REVOKE ALL ON mcp_servers, mcp_tool_permissions, shell_sessions, c2_sessions "
        "FROM sekira_app"
    )
    op.drop_index("ix_command_logs_run_id", table_name="command_logs")
    op.drop_index("ix_command_logs_engagement_id", table_name="command_logs")
    op.drop_index("ix_command_logs_session_id", table_name="command_logs")
    op.drop_table("command_logs")
    op.drop_index("ix_shell_sessions_c2_session_id", table_name="shell_sessions")
    op.drop_index("ix_shell_sessions_run_id", table_name="shell_sessions")
    op.drop_index("ix_shell_sessions_engagement_status", table_name="shell_sessions")
    op.drop_index("ix_shell_sessions_engagement_id", table_name="shell_sessions")
    op.drop_table("shell_sessions")
    op.drop_constraint("fk_objectives_c2_session_id", "objectives", type_="foreignkey")
    op.drop_index("ix_c2_events_created_at", table_name="c2_events")
    op.drop_index("ix_c2_events_session_id", table_name="c2_events")
    op.drop_table("c2_events")
    op.drop_index("ix_c2_sessions_target_asset_id", table_name="c2_sessions")
    op.drop_index("ix_c2_sessions_engagement_status", table_name="c2_sessions")
    op.drop_index("ix_c2_sessions_engagement_id", table_name="c2_sessions")
    op.drop_table("c2_sessions")
    op.drop_table("mcp_tool_permissions")
    op.drop_index("ix_mcp_servers_status", table_name="mcp_servers")
    op.drop_index("ix_mcp_servers_engagement_id", table_name="mcp_servers")
    op.drop_table("mcp_servers")
    op.drop_constraint("fk_engagements_kill_switched_by", "engagements", type_="foreignkey")
    op.drop_column("engagements", "kill_switched_by")
    op.drop_column("engagements", "kill_switched_at")
