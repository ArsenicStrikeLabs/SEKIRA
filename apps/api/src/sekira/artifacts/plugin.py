"""HTTP plugin declaration for the artifacts module."""

from __future__ import annotations

from sekira.artifacts import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="artifacts",
    description="Evidence artifact upload and download.",
    routers=(routes.router,),
)
