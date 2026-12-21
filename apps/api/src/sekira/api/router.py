"""API v1 router assembly."""

from __future__ import annotations

from fastapi import APIRouter

from sekira.api.routes import (
    approvals,
    artifacts,
    audit,
    auth,
    c2,
    chat,
    engagements,
    findings,
    graph,
    health,
    killchain,
    killswitch,
    llm_profiles,
    mcp_servers,
    me,
    objectives,
    playbooks,
    reports,
    runs,
    shell,
    skills,
    traffic,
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
    router.include_router(chat.router)
    router.include_router(approvals.router)
    router.include_router(skills.router)
    router.include_router(playbooks.router)
    router.include_router(findings.router)
    router.include_router(traffic.router)
    router.include_router(artifacts.router)
    router.include_router(reports.router)
    router.include_router(graph.router)
    router.include_router(killchain.router)
    return router
