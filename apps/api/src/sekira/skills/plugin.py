"""HTTP plugin declaration for the skills module."""

from __future__ import annotations

from sekira.plugins import ModulePlugin
from sekira.skills import routes

plugin = ModulePlugin(
    name="skills",
    description="Skill library and immutable versions.",
    routers=(routes.router,),
)
