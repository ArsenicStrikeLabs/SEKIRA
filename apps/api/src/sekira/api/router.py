"""API v1 router assembly driven by the module plugin registry."""

from __future__ import annotations

from fastapi import APIRouter

from sekira.api.routes import health
from sekira.bootstrap import load_plugins


def build_api_router(api_prefix: str) -> APIRouter:
    """Build the versioned API router with platform and feature routes."""

    router = APIRouter(prefix=api_prefix)
    # Platform health probes are always mounted first.
    router.include_router(health.router)
    for plugin in load_plugins():
        for child_router in plugin.routers:
            router.include_router(child_router)
    return router
