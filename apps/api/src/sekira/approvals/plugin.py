"""HTTP plugin declaration for the approvals module."""

from __future__ import annotations

from sekira.approvals import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="approvals",
    description="Human-in-the-loop approval queue and decisions.",
    routers=(routes.router,),
)
