"""HTTP plugin declaration for the engagements module."""

from __future__ import annotations

from sekira.engagements import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="engagements",
    description="Engagements, companies, targets, scope rules, and engagement streams.",
    routers=(routes.router,),
)
