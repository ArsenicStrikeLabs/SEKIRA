"""HTTP plugin declaration for the c2 module."""

from __future__ import annotations

from sekira.c2 import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="c2",
    description="Real C2 sessions, persistence actions, and operator terminal handoff.",
    routers=(routes.router,),
)
