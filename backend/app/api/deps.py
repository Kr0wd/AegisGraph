import os
import threading
from collections.abc import Iterator
from datetime import timedelta
from functools import lru_cache
from typing import Annotated

import psycopg
from fastapi import Depends, HTTPException, Request
from psycopg_pool import ConnectionPool, PoolTimeout

from app.agents.claude import ClaudeClient
from app.agents.graph import Deps, InvestigationAgent
from app.agents.llm import LLMClient
from app.agents.nvidia import NvidiaClient
from app.config import settings
from app.db.users import AuthUser
from app.graph.persistence import SHARED_OWNER
from app.graph.store import GraphStore
from app.intel import build_providers
from app.intel.store import PgResultStore
from app.rag import FastEmbedder, retrieve_passages


@lru_cache
def get_llm() -> LLMClient:
    """Credentials never leave the process: the Anthropic SDK reads its own env, NVIDIA uses AEGIS_NVIDIA_API_KEY."""
    return NvidiaClient() if settings.llm_provider == "nvidia" else ClaudeClient()


def get_pool(request: Request) -> ConnectionPool | None:
    """The PostgreSQL pool, or None when AEGIS_POSTGRES_URL is not set."""
    return request.app.state.pg


def get_optional_user(request: Request) -> AuthUser | None:
    """The identity the auth middleware attached, or None (no auth configured, or a legacy shared key)."""
    return getattr(request.state, "user", None)


def get_graph_owner(user: Annotated[AuthUser | None, Depends(get_optional_user)]) -> str:
    """Whose graph this request may touch. A personal token reaches only its own user's graph. A caller without an
    identity (a legacy shared API key, or authentication switched off) reaches only the shared graph, the single graph
    they have always shared; it cannot read or write any user's graph, and no user's token can read the shared one."""
    return str(user.id) if user is not None else SHARED_OWNER


def get_graph(request: Request, owner: Annotated[str, Depends(get_graph_owner)]) -> Iterator[GraphStore]:
    """The caller's own graph. One request at a time touches graphs (networkx is not thread-safe)."""
    with request.app.state.graph_lock:
        yield request.app.state.graphs.for_owner(owner)


def get_agent_slots(request: Request) -> threading.BoundedSemaphore:
    """The semaphore that caps simultaneous agent runs (AEGIS_AGENT_MAX_CONCURRENT)."""
    return request.app.state.agent_slots


def require_user(user: Annotated[AuthUser | None, Depends(get_optional_user)]) -> AuthUser:
    """The authenticated per-user identity. A legacy shared API key authenticates but has no identity."""
    if user is None:
        raise HTTPException(status_code=403, detail="A per-user API token is required for this endpoint")
    return user


def require_ingest_role(user: Annotated[AuthUser | None, Depends(get_optional_user)]) -> None:
    """Feeding the graph is an admin operation for per-user tokens. A caller without an identity (legacy shared key,
    or authentication off) keeps the access it has always had, on the shared graph only."""
    if user is not None and not user.is_admin:
        raise HTTPException(status_code=403, detail="The admin role is required for this endpoint")


def get_conn(pool: Annotated[ConnectionPool | None, Depends(get_pool)]) -> Iterator[psycopg.Connection]:
    """A pooled PostgreSQL connection for one request: committed on success, rolled back on error."""
    if pool is None:
        raise HTTPException(status_code=503, detail="Investigation history needs PostgreSQL (AEGIS_POSTGRES_URL)")
    try:
        with pool.connection(timeout=3) as conn:
            yield conn
    except (PoolTimeout, psycopg.OperationalError):
        raise HTTPException(status_code=503, detail="Database unavailable") from None


def get_agent(request: Request) -> InvestigationAgent:
    """The investigation agent, built on first use from the app's own parts. Needs the database (503 without it).
    The LLM only when its key is set (ANTHROPIC_API_KEY, or AEGIS_NVIDIA_API_KEY with AEGIS_LLM_PROVIDER=nvidia) (else the report records a gap). The knowledge base is queried through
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

            has_key = settings.nvidia_api_key.get_secret_value() if settings.llm_provider == "nvidia" else os.environ.get("ANTHROPIC_API_KEY")
            llm = get_llm() if has_key else None
            app.state.agent = InvestigationAgent(
                Deps(providers=build_providers(app.state.cfg, PgResultStore(pool)), knowledge=knowledge, llm=llm), pool,
                timedelta(minutes=app.state.cfg.run_stale_minutes),
            )
        return app.state.agent
