"""All API routers, combined. main.py mounts `router` under /api."""

from fastapi import APIRouter

from app.api.routers import agent, graph, legacy, proposals, tokens

router = APIRouter()
for _r in (graph.router, legacy.router, agent.router, proposals.router, tokens.router):
    router.include_router(_r)
