"""Expand tool_calls source check constraint for all tool slices.

Revision ID: 0012_tool_call_sources
Revises: 0011_reports
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sekira_core.domain import TOOL_CALL_SOURCE_VALUES

revision: str = "0012_tool_call_sources"
down_revision: str | None = "0011_reports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.drop_constraint("ck_tool_calls_source", "tool_calls", type_="check")
    op.create_check_constraint(
        "ck_tool_calls_source",
        "tool_calls",
        f"source IN ({_quoted(TOOL_CALL_SOURCE_VALUES)})",
    )


def downgrade() -> None:
    op.drop_constraint("ck_tool_calls_source", "tool_calls", type_="check")
    op.create_check_constraint(
        "ck_tool_calls_source",
        "tool_calls",
        "source IN ('internal', 'mcp', 'shell', 'c2')",
    )
