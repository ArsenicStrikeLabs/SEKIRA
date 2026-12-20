"""API v1 router assembly."""

from __future__ import annotations

from fastapi import APIRouter

from sekira.api.routes import (
    audit,
    auth,
    c2,
    engagements,
    health,
    killswitch,
    llm_profiles,
    mcp_servers,
    me,
    objectives,
    runs,
    shell,
    users,
)


def build_api_router(api_prefix: str) -> APIRouter:
    router = APIRouter(prefix=api_prefix)
    router.include_router(health.router)
    router.include_router(auth.router)
    router.include_router(me.router)
    router.include_router(users.router)
    router.include_router(engagements.router)
    router.include_router(objectives.router)
    router.include_router(runs.router)
    router.include_router(llm_profiles.router)
    router.include_router(mcp_servers.router)
    router.include_router(shell.router)
    router.include_router(c2.router)
    router.include_router(killswitch.router)
    router.include_router(audit.router)
    return router
