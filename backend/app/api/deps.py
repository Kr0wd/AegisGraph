from collections.abc import Iterator
from functools import lru_cache

from fastapi import Request

from app.agents.claude import ClaudeClient
from app.agents.llm import LLMClient
from app.graph.store import GraphStore


def get_graph(request: Request) -> Iterator[GraphStore]:
    """Shared in-memory graph; one request at a time touches it (networkx is not thread-safe)."""
    with request.app.state.graph_lock:
        yield request.app.state.graph


@lru_cache
def get_llm() -> LLMClient:
    """Credentials are resolved by the Anthropic SDK from the environment and never leave the process."""
    return ClaudeClient()
