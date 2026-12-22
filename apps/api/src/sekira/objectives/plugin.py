"""HTTP plugin declaration for the objectives module."""

from __future__ import annotations

from sekira.objectives import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="objectives",
    description="Objective CRUD and lifecycle actions.",
    routers=(routes.router,),
)
