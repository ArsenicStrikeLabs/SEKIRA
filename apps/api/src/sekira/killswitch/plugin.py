"""HTTP plugin declaration for the killswitch module."""

from __future__ import annotations

from sekira.killswitch import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="killswitch",
    description="Engagement kill switch.",
    routers=(routes.router,),
)
