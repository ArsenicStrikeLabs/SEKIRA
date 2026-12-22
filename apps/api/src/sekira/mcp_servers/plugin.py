"""HTTP plugin declaration for the mcp_servers module."""

from __future__ import annotations

from sekira.mcp_servers import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="mcp_servers",
    description="MCP server registry, permissions, health, and tools.",
    routers=(routes.router,),
)
