"""HTTP plugin declaration for ADR-0008 derived analytics read models."""

from __future__ import annotations

from sekira.analytics import routes
from sekira.plugins import ModulePlugin

plugin = ModulePlugin(
    name="analytics",
    description="Derived attack path DAG, ATT&CK heatmap, kill-chain flow, and agent metrics.",
    routers=(routes.router,),
)
