"""Split sections into overlapping, size-bounded chunks. Pure functions, no I/O."""

import hashlib
from dataclasses import dataclass

from app.rag.parse import Section

MAX_WORDS = 250
OVERLAP_WORDS = 40
MIN_WORDS = 5
MAX_TOKEN_CHARS = 100  # a single "word" longer than this (a blob, a long URL) is cut so chunks stay bounded


@dataclass(frozen=True)
class Chunk:
    ord: int
    section: str
    text: str
    url: str | None
    content_sha256: str


def _words(text: str) -> list[str]:
    out: list[str] = []
    for w in text.split():
        out += [w[i : i + MAX_TOKEN_CHARS] for i in range(0, len(w), MAX_TOKEN_CHARS)]
    return out


def chunk_sections(sections: list[Section], max_words: int = MAX_WORDS, overlap: int = OVERLAP_WORDS) -> list[Chunk]:
    if not 0 <= overlap < max_words:
        raise ValueError("overlap must be smaller than the chunk size")
    chunks: list[Chunk] = []
    for sec in sections:
        words = _words(sec.text)
        start = 0
        while start < len(words):
            window = words[start : start + max_words]
            end = start + len(window)
            if len(window) >= MIN_WORDS:
                text = " ".join(window)
                chunks.append(Chunk(len(chunks), sec.path[:300], text, sec.url,
                                    hashlib.sha256(text.encode()).hexdigest()))
            if end >= len(words):
                break
            start = end - overlap
    return chunks


def embedding_text(title: str, chunk: Chunk) -> str:
    """What is embedded: the passage with its document and section for context. Not what is stored or shown."""
    return " | ".join(p for p in (title, chunk.section, chunk.text) if p)
