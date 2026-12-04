"""Retrieval (PLAN-v2 phase 7): passages with their sources, as `knowledge` evidence, and nothing else.

Rules this module enforces:
- Retrieved text is reference knowledge. It becomes an EvidenceItem of kind "knowledge" only, so it can never be
  shown or scored as `verified_intel` (a provider reported it) or `model_prediction`. Nothing here says anything
  about whether a specific indicator is malicious.
- No answer without a citation: every Passage carries its document, publisher, licence and URL, and a result below
  the score threshold is dropped, so an off-topic query returns an empty list rather than the nearest text.
- Queries are built from fixed phrases (`query_for`), never from the submitted URL, domain, IP or email, so user data
  neither reaches the embedder nor lands in a log or a stored query.
"""

import psycopg

from app.evidence import EvidenceItem, text_excerpt
from app.ingest.submission import Submission
from app.rag import store
from app.rag.embed import Embedder

MAX_K = 20
MAX_QUERY_CHARS = 500
# Calibrated on the bundled corpus with the real bge-small model (2026-11-28, 12 on-topic and 10 off-topic synthetic
# queries): on-topic top-1 scores were 0.73-0.84 and unrelated ones 0.42-0.69, so 0.70 separates them but with a thin
# margin (security-adjacent topics the corpus does not cover, such as TLS pinning, reach 0.69). Re-measure when the
# corpus or the model changes; do not read a score as a probability.
DEFAULT_MIN_SCORE = 0.70

_BASE = {
    "url": "phishing link in a URL",
    "domain": "suspicious domain name registration and lookalike domains",
    "ip": "IP address used as the host of a link",
    "email": "phishing email sender authentication and spoofing",
    "hash": "malware file hash sample identification",
    "cve": "software vulnerability CVE identifier and exploitation",
    "actor": "threat actor group attribution and tactics",
}
_FLAG = {
    "defanged": "defanged indicators",
    "assumed_scheme": "link without an explicit scheme",
    "userinfo": "credentials embedded in a URL to deceive the user",
    "nonstandard_port": "non-standard port in a URL",
    "obfuscated_ip": "obfuscated IP address in a URL",
    "punycode": "internationalized domain name punycode",
    "idn": "internationalized domain name",
    "mixed_script": "mixed scripts in a domain name confusable characters",
    "homoglyph": "homoglyph homograph attack lookalike characters",
}


TOPICS = {**_BASE, **_FLAG}  # topic name -> fixed query phrase; the only queries the agent's search tool can issue

Passage = store.Hit  # one retrieved chunk with its citation (document, publisher, licence, URL) and score


def query_for(sub: Submission) -> str:
    """A search query for the knowledge base derived only from the submission's kind and flags (fixed phrases)."""
    return " ".join([_BASE[sub.kind], *(_FLAG[f] for f in sub.flags)])


def retrieve(
    conn: psycopg.Connection,
    embedder: Embedder,
    query: str,
    *,
    k: int = 5,
    min_score: float = DEFAULT_MIN_SCORE,
) -> list[Passage]:
    """Up to `k` passages scoring at least `min_score` (cosine similarity), best first. `query` should come from
    `query_for` or other fixed text: it is embedded locally and not stored or logged here."""
    if not 1 <= k <= MAX_K:
        raise ValueError(f"k must be between 1 and {MAX_K}")
    query = query.strip()
    if not query or len(query) > MAX_QUERY_CHARS:
        raise ValueError(f"query must be 1-{MAX_QUERY_CHARS} characters")
    hits = store.search(conn, embedder.embed_query(query), embedder.name, k)
    return [h for h in hits if h.score >= min_score]


def passage_evidence(p: Passage) -> EvidenceItem:
    """`knowledge` evidence: name = chunk id, source = document id, value = the passage text, version = the
    document's content hash prefix (so a stored citation can be checked against the corpus later)."""
    return EvidenceItem(kind="knowledge", name=p.chunk_id, value=p.text, source=p.doc_id, version=p.doc_sha256[:16],
                        provider="aegis.corpus", origin="local", **text_excerpt(p.text))
