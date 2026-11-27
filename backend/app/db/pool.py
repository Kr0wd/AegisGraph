import logging

from psycopg_pool import ConnectionPool

from app.config import Settings

log = logging.getLogger("aegis")


def make_pool(cfg: Settings) -> ConnectionPool | None:
    """Connection pool for the optional PostgreSQL database; None when AEGIS_POSTGRES_URL is empty.

    Created closed: the app opens it at startup without waiting, so a database that is down does not stop the
    app from starting (readiness reports it instead) and the pool keeps retrying in the background."""
    url = cfg.postgres_url.get_secret_value()
    if not url:
        return None
    return ConnectionPool(url, min_size=1, max_size=cfg.postgres_pool_max, open=False, timeout=cfg.postgres_timeout_s)


def ping(pool: ConnectionPool) -> bool:
    """True if a connection can be borrowed and answers SELECT 1. Never raises; logs the error class only,
    because driver messages can contain the connection string."""
    try:
        with pool.connection(timeout=2) as conn:
            return conn.execute("SELECT 1").fetchone() == (1,)
    except Exception as e:  # noqa: BLE001 - any failure means "not ready"
        log.warning("postgres ping failed: %s", type(e).__name__)
        return False
