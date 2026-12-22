"""HTTP plugin declaration for the llm_profiles module."""

from __future__ import annotations

from sekira.llm_profiles import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="llm_profiles",
    description="LLM profile CRUD and connection testing.",
    routers=(routes.router,),
)
