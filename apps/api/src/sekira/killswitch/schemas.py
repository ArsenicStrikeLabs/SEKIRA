"""Request/response schemas for the killswitch module."""

from __future__ import annotations

import uuid

from pydantic import (
    BaseModel,
)


class KillSwitchOut(BaseModel):
    scope: str
    target_id: uuid.UUID
    cancelled_runs: int = 0
    cancelled_objectives: int = 0
    killed_shell_sessions: int = 0
    killed_c2_sessions: int = 0
