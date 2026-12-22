"""Plugin contract and registry for SEKIRA feature modules.

Each feature module is a vertical slice that exposes its HTTP surface through a
small :class:`ModulePlugin` descriptor. The composition root imports the static
plugin list once, and the API router mounts the registered routers. Keeping the
registry explicit (no filesystem magic) preserves deterministic ordering and
keeps import graphs easy to audit.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import APIRouter


@dataclass(frozen=True, slots=True)
class ModulePlugin:
    """A feature module's externally visible contribution to the application."""

    name: str
    description: str
    routers: tuple[APIRouter, ...] = ()


_PLUGINS: dict[str, ModulePlugin] = {}


def register_plugin(plugin: ModulePlugin) -> None:
    """Register one module plugin; repeated registration is idempotent."""

    _PLUGINS[plugin.name] = plugin
