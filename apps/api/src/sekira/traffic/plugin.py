"""HTTP plugin declaration for the traffic module."""

from __future__ import annotations

from sekira.plugins import ModulePlugin
from sekira.traffic import routes

plugin = ModulePlugin(
    name="traffic",
    description="Traffic capture records.",
    routers=(routes.router,),
)
