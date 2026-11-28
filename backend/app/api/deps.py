from collections.abc import Iterator
from functools import lru_cache

import psycopg
from fastapi import HTTPException, Request
from psycopg_pool import PoolTimeout

from app.agents.claude import ClaudeClient
from app.agents.llm import LLMClient
from app.db.users import AuthUser
from app.graph.store import GraphStore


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
