"""HTTP plugin declaration for the auth module."""

from __future__ import annotations

from sekira.auth import me_routes, routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="auth",
    description="Authentication, sessions, and current-user stream.",
    routers=(routes.router, me_routes.router),
)
