"""Operator command: hand the shared graph to one named user, or list who owns how much.

    python -m app.graph.claim --list
    python -m app.graph.claim alice          # moves the shared graph into alice's graph, merging

Why it exists: graphs written before graphs had owners are kept as the "shared" graph, which only callers without a
personal identity (a shared API key, or no authentication) can reach and no personal token can read. Nothing gives that
data to a user until an operator, with shell access to the database file and PostgreSQL, decides who it belongs to. It
is one explicit action, audited, with no API endpoint and no admin role.

A running backend caches each owner's graph in memory: restart it after claiming. Needs AEGIS_DATABASE_PATH (the
SQLite file) and AEGIS_POSTGRES_URL (to look the user up).
"""

import argparse
import sys

import psycopg

from app.config import Settings
from app.db import repo
from app.graph.persistence import SHARED_OWNER, SqliteGraphDB


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.graph.claim", description=__doc__.split("\n\n")[0])
    p.add_argument("user", nargs="?", help="name of the active user who receives the shared graph")
    p.add_argument("--list", action="store_true", help="show the node count per owner and exit")
    args = p.parse_args(argv)
    if not args.list and not args.user:
        p.error("give a user name, or --list")

    cfg = Settings()
    if not cfg.database_path:
        print("AEGIS_DATABASE_PATH is not set: there is no persisted graph", file=sys.stderr)
        return 2
    url = cfg.postgres_url.get_secret_value()
    if not url:
        print("AEGIS_POSTGRES_URL is not set", file=sys.stderr)
        return 2

    db = SqliteGraphDB(cfg.database_path)
    try:
        if args.list:
            for owner, count in sorted(db.owners().items()):
                print(f"{owner}\t{count} nodes{'  (shared by callers without a personal identity)' if owner == SHARED_OWNER else ''}")
            return 0
        with psycopg.connect(url) as conn:
            row = conn.execute("SELECT id FROM users WHERE name = %s AND disabled_at IS NULL", (args.user,)).fetchone()
            if row is None:
                print("no such active user", file=sys.stderr)
                return 1
            nodes, edges = db.claim(SHARED_OWNER, str(row[0]))
            repo.append_audit(conn, "cli", "graph.claim", row[0], details={"user": args.user, "nodes": nodes, "edges": edges})
        print(f"moved {nodes} nodes and {edges} relationships to {args.user}; restart the backend to load them")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
