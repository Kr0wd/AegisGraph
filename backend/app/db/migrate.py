"""Plain numbered SQL migrations (app/db/migrations/NNN_name.sql), applied in order, each in its own transaction.

Forward-only: there are no down scripts; a migration that must be undone gets a new numbered migration.
Safe to run repeatedly and from several processes at once (advisory lock). A migration file edited after it was
applied, or an applied version missing on disk, stops the run instead of guessing.

    python -m app.db.migrate        # uses AEGIS_POSTGRES_URL
"""

import hashlib
import logging
import sys
from pathlib import Path

import psycopg

log = logging.getLogger("aegis")

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
_LOCK_KEY = 727_001  # arbitrary application-wide advisory lock id


class MigrationError(RuntimeError):
    pass


def _checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()  # same hash on any checkout


def migrate(conn: psycopg.Connection, directory: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending migrations; returns the versions applied by this call. `conn` must be autocommit."""
    if not conn.autocommit:
        raise MigrationError("migrate() needs an autocommit connection")
    files = sorted(directory.glob("[0-9][0-9][0-9]_*.sql"))
    versions = [f.stem.split("_")[0] for f in files]
    if len(versions) != len(set(versions)):
        raise MigrationError("two migration files share a version number")

    applied_now: list[str] = []
    conn.execute("SELECT pg_advisory_lock(%s)", (_LOCK_KEY,))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        done = dict(conn.execute("SELECT version, checksum FROM schema_migrations").fetchall())
        known = {f.stem for f in files}
        if missing := sorted(set(done) - known):
            raise MigrationError(f"database has migrations this code does not know: {', '.join(missing)}")
        for f in files:
            digest = _checksum(f)
            if f.stem in done:
                if done[f.stem] != digest:
                    raise MigrationError(f"migration {f.stem} was modified after it was applied")
                continue
            with conn.transaction():  # all-or-nothing: a failing statement leaves no partial schema
                conn.execute(f.read_text(encoding="utf-8"))
                conn.execute("INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)", (f.stem, digest))
            applied_now.append(f.stem)
            log.info("migration applied", extra={"fields": {"version": f.stem}})
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (_LOCK_KEY,))
    return applied_now


def main() -> int:
    from app.config import Settings

    url = Settings().postgres_url.get_secret_value()
    if not url:
        print("AEGIS_POSTGRES_URL is not set", file=sys.stderr)
        return 2
    try:
        with psycopg.connect(url, autocommit=True) as conn:
            applied = migrate(conn)
    except MigrationError as e:
        print(f"migration failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001 - driver messages can contain the connection string
        print(f"migration failed: {type(e).__name__}", file=sys.stderr)
        return 1
    print("applied: " + (", ".join(applied) if applied else "nothing (up to date)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
