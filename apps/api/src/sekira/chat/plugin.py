"""HTTP plugin declaration for the chat module."""

from __future__ import annotations

from sekira.chat import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="chat",
    description="Agent chat threads and messages.",
    routers=(routes.router,),
)
