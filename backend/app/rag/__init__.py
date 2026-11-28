"""RAG knowledge retrieval (PLAN-v2 phase 7). A library: no endpoint or UI uses it yet.

    from app.rag import FastEmbedder, retrieve_passages, query_for, passage_evidence
    passages = retrieve_passages(conn, FastEmbedder(), query_for(submission))
    evidence = [passage_evidence(p) for p in passages]      # kind="knowledge": never verified intel
"""

from app.rag.embed import Embedder, FastEmbedder
from app.rag.retrieve import DEFAULT_MIN_SCORE, Passage, passage_evidence, query_for
from app.rag.retrieve import retrieve as retrieve_passages
from app.rag.store import EmbedderMismatch

__all__ = ["DEFAULT_MIN_SCORE", "Embedder", "EmbedderMismatch", "FastEmbedder", "Passage", "passage_evidence",
           "query_for", "retrieve_passages"]
