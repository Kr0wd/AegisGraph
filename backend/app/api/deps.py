import os
from collections.abc import Iterator
from functools import lru_cache

import psycopg
from fastapi import HTTPException, Request
from psycopg_pool import PoolTimeout

from app.agents.claude import ClaudeClient
from app.agents.graph import Deps, InvestigationAgent
from app.agents.llm import LLMClient
from app.db.users import AuthUser
from app.graph.store import GraphStore
from app.intel import build_providers
from app.rag import FastEmbedder, retrieve_passages


def get_graph(request: Request) -> Iterator[GraphStore]:
    """Shared in-memory graph; one request at a time touches it (networkx is not thread-safe)."""
    with request.app.state.graph_lock:
        yield request.app.state.graph


@lru_cache
def get_llm() -> LLMClient:
    """Credentials are resolved by the Anthropic SDK from the environment and never leave the process."""
    return ClaudeClient()


def require_user(request: Request) -> AuthUser:
    """The authenticated per-user identity. A legacy shared API key authenticates but has no identity."""
    user = getattr(request.state, "user", None)
    if user is None:
        raise HTTPException(status_code=403, detail="A per-user API token is required for this endpoint")
    return user


def get_conn(request: Request) -> Iterator[psycopg.Connection]:
    """A pooled PostgreSQL connection for one request: committed on success, rolled back on error."""
    pool = request.app.state.pg
    if pool is None:
        raise HTTPException(status_code=503, detail="Investigation history needs PostgreSQL (AEGIS_POSTGRES_URL)")
    try:
        with pool.connection(timeout=3) as conn:
            yield conn
    except (PoolTimeout, psycopg.OperationalError):
        raise HTTPException(status_code=503, detail="Database unavailable") from None


def get_agent(request: Request) -> InvestigationAgent:
    """The investigation agent, built on first use from the app's own parts. Needs the database (503 without it).
    Claude only when ANTHROPIC_API_KEY is set (else the report records a gap). The knowledge base is queried through
    a closure over the pool and a lazily loaded embedder, so a missing corpus or model is a recorded gap, not a crash."""
    app = request.app
    pool = app.state.pg
    if pool is None:
        raise HTTPException(status_code=503, detail="Investigations need PostgreSQL (AEGIS_POSTGRES_URL)")
    with app.state.agent_lock:
        if app.state.agent is None:
            embedder = FastEmbedder()

            def knowledge(query: str):
                with pool.connection(timeout=3) as conn:
                    return retrieve_passages(conn, embedder, query)

            llm = get_llm() if os.environ.get("ANTHROPIC_API_KEY") else None
            app.state.agent = InvestigationAgent(
                Deps(providers=build_providers(app.state.cfg), knowledge=knowledge, llm=llm), pool
            )
        return app.state.agent
