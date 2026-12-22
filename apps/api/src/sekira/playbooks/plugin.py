"""HTTP plugin declaration for the playbooks module."""

from __future__ import annotations

from sekira.playbooks import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="playbooks",
    description="Playbook definitions and runs.",
    routers=(routes.router,),
)
