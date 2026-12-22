"""HTTP plugin declaration for the graph module."""

from __future__ import annotations

from sekira.graph import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="graph",
    description="Attack graph nodes, edges, paths, and snapshots.",
    routers=(routes.router,),
)
