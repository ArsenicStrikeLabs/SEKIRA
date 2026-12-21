"""Phase 3 audit fixes: grants, constraints, immutability, run snapshots, traffic partitions.

Revision ID: 0008_phase3_audit_fixes
Revises: 0007_phase3_chat_skill_playbook
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_phase3_audit_fixes"
down_revision: str | None = "0007_phase3_chat_skill_playbook"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Skill version updates and playbook replace both UPDATE the parent row.
    op.execute("GRANT UPDATE ON skills, playbooks TO sekira_app")

    # A pending approval fingerprint is unique per engagement, closing the
    # check-then-insert race in create_approval.
    op.create_index(
        "uq_approvals_pending_fingerprint",
        "approvals",
        ["engagement_id", "fingerprint"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )

    # Enforce artifact/tool-call referential integrity in the database too.
    op.execute(
        """
        ALTER TABLE traffic_records
            ADD CONSTRAINT fk_traffic_records_req_artifact
                FOREIGN KEY (req_artifact_id) REFERENCES artifacts(id) ON DELETE SET NULL,
            ADD CONSTRAINT fk_traffic_records_resp_artifact
                FOREIGN KEY (resp_artifact_id) REFERENCES artifacts(id) ON DELETE SET NULL,
            ADD CONSTRAINT fk_traffic_records_pcap_artifact
                FOREIGN KEY (pcap_artifact_id) REFERENCES artifacts(id) ON DELETE SET NULL
        """
    )
    op.execute(
        """
        UPDATE agent_chat_messages AS m SET tool_call_id = NULL
        WHERE m.tool_call_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM tool_calls AS t WHERE t.id = m.tool_call_id)
        """
    )
    op.execute(
        """
        ALTER TABLE agent_chat_messages
            ADD CONSTRAINT fk_agent_chat_messages_tool_call
                FOREIGN KEY (tool_call_id) REFERENCES tool_calls(id) ON DELETE SET NULL
        """
    )

    # Skill versions are immutable at the database layer, not only by grant.
    op.execute(
        """
        CREATE TRIGGER skill_versions_immutable
        BEFORE UPDATE OR DELETE ON skill_versions
        FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
        """
    )

    # Playbook runs snapshot the validated definition they started with so a
    # later playbook replace cannot corrupt in-flight approval gates.
    op.execute("ALTER TABLE playbook_runs ADD COLUMN definition JSONB NOT NULL DEFAULT '{}'::jsonb")
    op.execute(
        "ALTER TABLE playbook_runs "
        "ADD CONSTRAINT ck_playbook_runs_definition CHECK (jsonb_typeof(definition) = 'object')"
    )
    # Backfill existing runs with the definition they were started from.
    op.execute(
        "UPDATE playbook_runs AS pr SET definition = p.definition "
        "FROM playbooks AS p WHERE pr.playbook_id = p.id "
        "AND pr.definition = '{}'::jsonb"
    )

    # Remove the default traffic partition after relocating any rows it holds
    # into explicit monthly partitions. A default partition can block future
    # partition creation and is never covered by partition retention.
    op.execute(
        """
        DO $$
        DECLARE
            rec RECORD;
            part_name TEXT;
            m_start DATE;
            m_end DATE;
            has_default BOOLEAN := to_regclass('public.traffic_records_default') IS NOT NULL;
            row_count BIGINT := 0;
        BEGIN
            IF NOT has_default THEN
                RETURN;
            END IF;
            SELECT count(*) INTO row_count FROM public.traffic_records_default;
            IF row_count > 0 THEN
                EXECUTE 'ALTER TABLE public.traffic_records DETACH PARTITION public.traffic_records_default';
                FOR rec IN
                    SELECT DISTINCT date_trunc('month', started_at)::date AS month_start
                    FROM public.traffic_records_default
                LOOP
                    m_start := rec.month_start;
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
                EXECUTE 'INSERT INTO public.traffic_records SELECT * FROM public.traffic_records_default';
                EXECUTE 'DROP TABLE public.traffic_records_default';
            ELSE
                EXECUTE 'DROP TABLE public.traffic_records_default';
            END IF;
        END $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION sekira_ensure_traffic_partition_for(target TIMESTAMPTZ)
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            moment TIMESTAMPTZ := COALESCE(target, now());
            month_start DATE := date_trunc('month', moment)::date;
            month_end DATE := (month_start + INTERVAL '1 month')::date;
            part_name TEXT := 'traffic_records_' || to_char(month_start, 'YYYYMM');
        BEGIN
            IF to_regclass(format('public.%I', part_name)) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE public.%I PARTITION OF public.traffic_records '
                    'FOR VALUES FROM (%L) TO (%L)',
                    part_name, month_start::timestamptz, month_end::timestamptz
                );
            END IF;
        END;
        $$
        """
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION sekira_ensure_traffic_partition_for(timestamptz) TO sekira_app"
    )


def downgrade() -> None:
    op.execute(
        "REVOKE EXECUTE ON FUNCTION sekira_ensure_traffic_partition_for(timestamptz) "
        "FROM sekira_app"
    )
    op.execute("DROP FUNCTION IF EXISTS sekira_ensure_traffic_partition_for(timestamptz)")
    op.execute(
        "CREATE TABLE IF NOT EXISTS traffic_records_default PARTITION OF traffic_records DEFAULT"
    )
    op.execute("ALTER TABLE playbook_runs DROP CONSTRAINT IF EXISTS ck_playbook_runs_definition")
    op.execute("ALTER TABLE playbook_runs DROP COLUMN IF EXISTS definition")
    op.execute("DROP TRIGGER IF EXISTS skill_versions_immutable ON skill_versions")
    op.execute(
        "ALTER TABLE agent_chat_messages DROP CONSTRAINT IF EXISTS fk_agent_chat_messages_tool_call"
    )
    op.execute(
        "ALTER TABLE traffic_records DROP CONSTRAINT IF EXISTS fk_traffic_records_pcap_artifact"
    )
    op.execute(
        "ALTER TABLE traffic_records DROP CONSTRAINT IF EXISTS fk_traffic_records_resp_artifact"
    )
    op.execute(
        "ALTER TABLE traffic_records DROP CONSTRAINT IF EXISTS fk_traffic_records_req_artifact"
    )
    op.drop_index("uq_approvals_pending_fingerprint", table_name="approvals")
    op.execute("REVOKE UPDATE ON skills, playbooks FROM sekira_app")
