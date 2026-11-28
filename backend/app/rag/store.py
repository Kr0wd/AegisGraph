"""PostgreSQL storage and search for knowledge chunks (pgvector). Functions take a connection and leave transaction
control to the caller, like app.db.repo. Writing is the ingest CLI's job; the application role can only read."""

from dataclasses import dataclass

import psycopg
from psycopg.rows import dict_row

from app.db import repo
from app.rag.chunk import Chunk
from app.rag.embed import to_vector_literal
from app.rag.manifest import Source


class EmbedderMismatch(RuntimeError):
    """The stored vectors were made by a different embedder than the one asked to search them."""


@dataclass(frozen=True)
class Hit:
    chunk_id: str
    doc_id: str
    title: str
    publisher: str
    url: str  # the chunk's own citation target if it has one, else the document's
    license: str
    attribution: str
    section: str
    text: str
    score: float  # cosine similarity, 1.0 = same direction
    doc_sha256: str


def up_to_date(conn: psycopg.Connection, source: Source, embedder: str, chunk_count: int) -> bool:
    """True if this exact document is already stored with `chunk_count` chunks, all embedded by `embedder`."""
    row = conn.execute(
        "SELECT d.sha256, count(c.id), count(c.id) FILTER (WHERE c.embedder = %s) "
        "FROM knowledge_documents d LEFT JOIN knowledge_chunks c ON c.doc_id = d.id WHERE d.id = %s GROUP BY d.sha256",
        (embedder, source.id),
    ).fetchone()
    return row is not None and row[0] == source.sha256 and row[1] == chunk_count == row[2]


def replace_document(
    conn: psycopg.Connection, source: Source, chunks: list[Chunk], vectors: list[list[float]], embedder: str
) -> None:
    """Store `source` and its chunks, replacing any earlier version, and audit it, in the caller's transaction."""
    if len(chunks) != len(vectors) or not chunks:
        raise ValueError("every chunk needs exactly one vector, and a document needs at least one chunk")
    conn.execute("DELETE FROM knowledge_documents WHERE id = %s", (source.id,))  # cascades to its chunks
    conn.execute(
        "INSERT INTO knowledge_documents (id, title, publisher, url, license, attribution, version, retrieved_at, sha256)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (source.id, source.title, source.publisher, source.url, source.license, source.attribution, source.version,
         source.retrieved_at, source.sha256),
    )
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO knowledge_chunks (id, doc_id, ord, section, url, text, content_sha256, embedder, embedding)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::vector)",
            [(f"{source.id}#{c.ord:04d}", source.id, c.ord, c.section, c.url, c.text, c.content_sha256, embedder,
              to_vector_literal(v)) for c, v in zip(chunks, vectors, strict=True)],
        )
    repo.append_audit(conn, "cli", "knowledge.ingest", None,
                      details={"doc": source.id, "chunks": len(chunks), "sha256": source.sha256, "embedder": embedder})


def search(conn: psycopg.Connection, query_vec: list[float], embedder: str, k: int) -> list[Hit]:
    """The `k` nearest chunks by cosine similarity. Raises EmbedderMismatch if the corpus was embedded by another
    model (so a model change is an error to fix, not silently empty results)."""
    stored = {r[0] for r in conn.execute("SELECT DISTINCT embedder FROM knowledge_chunks").fetchall()}
    if stored and embedder not in stored:
        raise EmbedderMismatch("the stored knowledge was embedded with a different model: re-run the ingest")
    literal = to_vector_literal(query_vec)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT c.id AS chunk_id, c.doc_id, d.title, d.publisher, coalesce(c.url, d.url) AS url, d.license, "
            "d.attribution, c.section, c.text, 1 - (c.embedding <=> %s::vector) AS score, d.sha256 AS doc_sha256 "
            "FROM knowledge_chunks c JOIN knowledge_documents d ON d.id = c.doc_id WHERE c.embedder = %s "
            "ORDER BY c.embedding <=> %s::vector, c.id LIMIT %s",
            (literal, embedder, literal, k),
        )
        return [Hit(**{**row, "score": float(row["score"])}) for row in cur.fetchall()]


def forget(conn: psycopg.Connection, doc_id: str) -> bool:
    """Remove one document and its chunks (operator use; the ingest CLI offers no bulk delete)."""
    return conn.execute("DELETE FROM knowledge_documents WHERE id = %s", (doc_id,)).rowcount == 1

