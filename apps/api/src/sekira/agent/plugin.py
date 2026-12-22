"""HTTP plugin declaration for the agent module."""

from __future__ import annotations

from sekira.agent import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="agent",
    description="Agent runs, messages, and tool-call inspection.",
    routers=(routes.router,),
)
