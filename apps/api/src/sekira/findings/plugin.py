"""HTTP plugin declaration for the findings module."""

from __future__ import annotations

from sekira.findings import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="findings",
    description="Engagement findings.",
    routers=(routes.router,),
)
