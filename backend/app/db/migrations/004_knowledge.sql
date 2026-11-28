-- Phase 7 (RAG): reference knowledge for retrieval. Requires the pgvector extension (image pgvector/pgvector:pg16).
-- Expand-only: new tables. The rows are derived, reproducible data (re-ingested from the corpus manifest), never
-- user data. Rollback: remove the two tables below (and the vector extension if nothing else uses it).

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE knowledge_documents (
    id           text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9._-]{0,47}$'),
    title        text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    publisher    text NOT NULL CHECK (length(publisher) BETWEEN 1 AND 200),
    url          text NOT NULL CHECK (url ~ '^https://' AND length(url) <= 2048),
    license      text NOT NULL CHECK (length(license) BETWEEN 1 AND 500),
    attribution  text NOT NULL DEFAULT '' CHECK (length(attribution) <= 500),
    version      text NOT NULL DEFAULT '' CHECK (length(version) <= 100),
    retrieved_at date NOT NULL,
    sha256       text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),   -- of the source file as retrieved
    ingested_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE knowledge_chunks (
    id             text PRIMARY KEY,                                  -- '<document id>#<ord>'
    doc_id         text NOT NULL REFERENCES knowledge_documents (id) ON DELETE CASCADE,
    ord            integer NOT NULL CHECK (ord >= 0),
    section        text NOT NULL DEFAULT '' CHECK (length(section) <= 300),
    url            text CHECK (url IS NULL OR (url ~ '^https://' AND length(url) <= 2048)),  -- finer than the document's
    text           text NOT NULL CHECK (length(text) BETWEEN 1 AND 4000),
    content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    embedder       text NOT NULL CHECK (length(embedder) BETWEEN 1 AND 100),  -- vectors are comparable only within one
    embedding      vector(384) NOT NULL,
    UNIQUE (doc_id, ord)
);
-- No vector index: the corpus is hundreds of chunks and an exact scan is fast and exact. Add HNSW past ~50k rows.

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_app') THEN
        GRANT SELECT ON knowledge_documents, knowledge_chunks TO aegis_app;  -- read-only: only the ingest CLI writes
    END IF;
END
$$;
