"""HTTP plugin declaration for the killchain module."""

from __future__ import annotations

from sekira.killchain import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="killchain",
    description="Kill-chain events, transitions, and ATT&CK matrix.",
    routers=(routes.router,),
)
