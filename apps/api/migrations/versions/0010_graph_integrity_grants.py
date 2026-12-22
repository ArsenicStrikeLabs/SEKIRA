"""Graph integrity: append-only triggers, integrity checks, and delete grants.

Revision ID: 0010_graph_integrity_grants
Revises: 0009_attack_graph_killchain
Create Date: 2026-12-21
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0010_graph_integrity_grants"
down_revision: str | None = "0009_attack_graph_killchain"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Defense-in-depth immutability for snapshots and kill-chain history, in
    # addition to the least-privilege grants.
    for table in ("graph_snapshots", "killchain_events"):
        op.execute(
            f"""
            CREATE TRIGGER {table}_append_only
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION sekira_reject_mutation()
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION sekira_reject_mutation()
            """
        )

    op.execute(
        """
        ALTER TABLE killchain_events
            ADD CONSTRAINT ck_killchain_events_stage_matches_to
                CHECK (stage = to_stage) NOT VALID,
            ADD CONSTRAINT ck_killchain_events_tactic_format
                CHECK (tactic ~ '^TA[0-9]{4}$') NOT VALID,
            ADD CONSTRAINT ck_killchain_events_technique_format
                CHECK (technique IS NULL OR technique ~ '^T[0-9]{4}(\\.[0-9]{3})?$') NOT VALID,
            ADD CONSTRAINT ck_killchain_events_evidence_size
                CHECK (octet_length(evidence::text) <= 16000) NOT VALID
        """
    )
    op.execute(
        """
        ALTER TABLE graph_nodes
            ADD CONSTRAINT ck_graph_nodes_required_properties CHECK (
                (kind <> 'target' OR properties ? 'value')
                AND (
                    kind <> 'host'
                    OR properties ? 'host'
                    OR properties ? 'hostname'
                    OR properties ? 'ip'
                )
                AND (kind <> 'service' OR properties ? 'port')
                AND (
                    kind <> 'vulnerability'
                    OR properties ? 'finding_id'
                    OR properties ? 'cve'
                    OR properties ? 'cwe'
                )
                AND (kind <> 'credential' OR properties ? 'type')
                AND (
                    kind <> 'access_session'
                    OR properties ? 'session_id'
                    OR properties ? 'c2_session_id'
                    OR properties ? 'shell_session_id'
                )
                AND (
                    kind <> 'action'
                    OR properties ? 'tool_call_id'
                    OR properties ? 'playbook_step'
                    OR properties ? 'action'
                )
                AND (kind <> 'objective' OR properties ? 'objective_id')
                AND (
                    kind <> 'entry_point'
                    OR properties ? 'asset_id'
                    OR properties ? 'target'
                )
            ) NOT VALID
        """
    )

    # Runtime cleanup of auto-synced graph nodes requires DELETE on nodes/edges;
    # snapshots and kill-chain events remain append-only.
    op.execute("GRANT DELETE ON graph_nodes, graph_edges TO sekira_app")


def downgrade() -> None:
    op.execute("REVOKE DELETE ON graph_nodes, graph_edges FROM sekira_app")
    op.execute(
        "ALTER TABLE graph_nodes DROP CONSTRAINT IF EXISTS ck_graph_nodes_required_properties"
    )
    op.execute(
        """
        ALTER TABLE killchain_events
            DROP CONSTRAINT IF EXISTS ck_killchain_events_evidence_size,
            DROP CONSTRAINT IF EXISTS ck_killchain_events_technique_format,
            DROP CONSTRAINT IF EXISTS ck_killchain_events_tactic_format,
            DROP CONSTRAINT IF EXISTS ck_killchain_events_stage_matches_to
        """
    )
    for table in ("killchain_events", "graph_snapshots"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
