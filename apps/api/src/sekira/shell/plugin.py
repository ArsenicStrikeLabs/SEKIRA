"""HTTP plugin declaration for the shell module."""

from __future__ import annotations

from sekira.plugins import ModulePlugin
from sekira.shell import routes

plugin = ModulePlugin(
    name="shell",
    description="Sandbox shell sessions, command logs, and PTY WebSocket.",
    routers=(routes.router,),
)
