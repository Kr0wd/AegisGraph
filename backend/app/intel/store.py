"""PostgreSQL-backed answer cache for threat-intel providers (table intel_cache, migration 008).

Only listed / not_listed answers are stored; the key is a hash of the provider request. Expiry is judged by the
database clock so several processes agree. Callers (Provider) treat every exception here as a cache miss."""

import hashlib
from datetime import datetime

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from app.intel.base import IntelResult


def _key(cache_id: str) -> str:
    return hashlib.sha256(cache_id.encode()).hexdigest()


class PgResultStore:
    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool

    def get(self, provider: str, cache_id: str) -> IntelResult | None:
        with self._pool.connection(timeout=2) as conn:
            row = conn.execute(
                "SELECT result FROM intel_cache WHERE provider = %s AND cache_key = %s AND expires_at > now()",
                (provider, _key(cache_id)),
            ).fetchone()
        if row is None:
            return None
        d = row[0]
        facts = d.get("facts")
        if d.get("status") not in ("listed", "not_listed") or not isinstance(facts, dict) or not all(
            isinstance(v, bool | int | float | str) for v in facts.values()
        ):
            return None  # not something we wrote: a miss, not a result
        return IntelResult(provider, str(d["version"]), d["status"], facts=facts, raw_sha256=d.get("raw_sha256"),
                           raw_excerpt=d.get("raw_excerpt") if isinstance(d.get("raw_excerpt"), str) else None,
                           retrieved_at=datetime.fromisoformat(d["retrieved_at"]), origin="cached")

    def put(self, cache_id: str, result: IntelResult, ttl_s: float) -> None:
        if result.status == "unavailable" or result.origin == "mock":
            return
        doc = {"version": result.version, "status": result.status, "facts": result.facts,
               "raw_sha256": result.raw_sha256, "raw_excerpt": result.raw_excerpt, "retrieved_at": result.retrieved_at.isoformat()}
        with self._pool.connection(timeout=2) as conn, conn.transaction():
            conn.execute(
                "INSERT INTO intel_cache (provider, cache_key, result, expires_at) "
                "VALUES (%s, %s, %s, now() + make_interval(secs => %s)) "
                "ON CONFLICT (provider, cache_key) DO UPDATE SET result = EXCLUDED.result, expires_at = EXCLUDED.expires_at",
                (result.provider, _key(cache_id), Jsonb(doc), ttl_s),
            )
            conn.execute("DELETE FROM intel_cache WHERE expires_at < now() - interval '1 day'")
