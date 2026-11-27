import sqlite3
from pathlib import Path

from app.graph.keys import NodeKey

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    type TEXT NOT NULL, value TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (type, value)
);
CREATE TABLE IF NOT EXISTS edges (
    src_type TEXT NOT NULL, src_value TEXT NOT NULL, relation TEXT NOT NULL,
    dst_type TEXT NOT NULL, dst_value TEXT NOT NULL,
    PRIMARY KEY (src_type, src_value, relation, dst_type, dst_value)
);
"""
SCHEMA_VERSION = 1


class SqliteGraphDB:
    """Durable copy of the graph (stdlib sqlite3, no extra dependency).

    GraphStore stays the in-memory working copy used for queries; every new node/edge is written here
    first, and the store is rebuilt from this file at startup. Callers serialize access (the API holds
    the graph lock), so one shared connection is safe.
    """

    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            self._conn.close()
            raise RuntimeError(f"database schema v{version} is newer than this app supports (v{SCHEMA_VERSION})")
        if str(path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self._conn.commit()

    def load(self) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str, str, str]]]:
        nodes = self._conn.execute("SELECT type, value, data FROM nodes ORDER BY rowid").fetchall()
        edges = self._conn.execute(
            "SELECT src_type, src_value, relation, dst_type, dst_value FROM edges ORDER BY rowid"
        ).fetchall()
        return nodes, edges

    def save_node(self, key: NodeKey, data_json: str) -> None:
        with self._conn:  # commits (or rolls back) this one write
            self._conn.execute("INSERT OR IGNORE INTO nodes (type, value, data) VALUES (?, ?, ?)", (*key, data_json))

    def save_edge(self, src: NodeKey, relation: str, dst: NodeKey) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO edges (src_type, src_value, relation, dst_type, dst_value) VALUES (?, ?, ?, ?, ?)",
                (*src, relation, *dst),
            )

    def close(self) -> None:
        self._conn.close()