"""HTTP plugin declaration for the audit module."""

from __future__ import annotations

from sekira.audit import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="audit",
    description="Audit log inspection, verification, and archives.",
    routers=(routes.router,),
)
