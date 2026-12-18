"""API v1 router assembly."""

from __future__ import annotations

from fastapi import APIRouter

from sekira.api.routes import auth, engagements, health, me, users


def build_api_router(api_prefix: str) -> APIRouter:
    router = APIRouter(prefix=api_prefix)
    router.include_router(health.router)
    router.include_router(auth.router)
    router.include_router(me.router)
    router.include_router(users.router)
    router.include_router(engagements.router)
    return router
