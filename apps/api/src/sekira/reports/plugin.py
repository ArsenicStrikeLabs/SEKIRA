"""HTTP plugin declaration for the reports module."""

from __future__ import annotations

from sekira.plugins import ModulePlugin
from sekira.reports import routes

plugin = ModulePlugin(
    name="reports",
    description="Generated engagement reports.",
    routers=(routes.router,),
)
