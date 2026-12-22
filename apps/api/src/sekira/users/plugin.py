"""HTTP plugin declaration for the users module."""

from __future__ import annotations

from sekira.plugins import ModulePlugin
from sekira.users import routes

plugin = ModulePlugin(
    name="users",
    description="User and role administration.",
    routers=(routes.router,),
)
