import sqlite3
from pathlib import Path

from app.graph.keys import NodeKey

# The one graph callers without a personal identity share: a legacy shared API key, or authentication switched off
# (a single-user dev instance). It is where every row written before graphs had owners ends up, exactly as those
# callers used to see it. A personal token never reads it, and nothing here reads a personal graph; the shared graph
# can only be handed to a named user explicitly (python -m app.graph.claim).
SHARED_OWNER = "shared"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    owner TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (owner, type, value)
);
CREATE TABLE IF NOT EXISTS edges (
    owner TEXT NOT NULL,
    src_type TEXT NOT NULL, src_value TEXT NOT NULL, relation TEXT NOT NULL,
    dst_type TEXT NOT NULL, dst_value TEXT NOT NULL,
    PRIMARY KEY (owner, src_type, src_value, relation, dst_type, dst_value)
);
"""
SCHEMA_VERSION = 2  # v1 had no owner column


class SqliteGraphDB:
    """Durable copy of the graphs of all owners (stdlib sqlite3, no extra dependency).

    GraphStore stays the in-memory working copy used for queries (one per owner, see GraphRegistry); every new
    node/edge is written here first, and a store is rebuilt from this file when its owner is first used. Callers
    serialize access (the API holds the graph lock), so one shared connection is safe. Every method takes an `owner`
    and only ever touches that owner's rows; `owner` defaults to SHARED_OWNER.

    Opening a v1 file (no owner column) first copies it to `<file>.v1.bak`, then moves every row to SHARED_OWNER in
    one transaction. Older code refuses the upgraded file (its schema version is newer), so a rollback is: stop,
    restore the .bak, start the old version.
    """

    def __init__(self, path: str | Path) -> None:
        in_memory = str(path) == ":memory:"
        if not in_memory:
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            self._conn.close()
            raise RuntimeError(f"database schema v{version} is newer than this app supports (v{SCHEMA_VERSION})")
        columns = [row[1] for row in self._conn.execute("PRAGMA table_info(nodes)")]
        legacy = bool(columns) and "owner" not in columns
        if legacy and not in_memory:
            self._backup(Path(path))
        if not in_memory:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        if legacy:
            self._migrate_v1()
        else:
            self._conn.executescript(_SCHEMA)
        self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self._conn.commit()

    def _backup(self, path: Path) -> None:
        """A consistent copy of the pre-owner database beside it. Never overwrites an earlier backup."""
        target, n = path.with_name(path.name + ".v1.bak"), 1
        while target.exists():
            n += 1
            target = path.with_name(f"{path.name}.v1.{n}.bak")
        dest = sqlite3.connect(str(target))
        try:
            self._conn.backup(dest)
        finally:
            dest.close()

    def _migrate_v1(self) -> None:
        """Add the owner column: every existing row goes to SHARED_OWNER, all or nothing."""
        c = self._conn
        c.execute("BEGIN")
        try:
            c.execute("ALTER TABLE nodes RENAME TO nodes_v1")
            c.execute("ALTER TABLE edges RENAME TO edges_v1")
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    c.execute(statement)
            c.execute("INSERT INTO nodes (owner, type, value, data) SELECT ?, type, value, data FROM nodes_v1 ORDER BY rowid",
                      (SHARED_OWNER,))
            c.execute(
                "INSERT INTO edges (owner, src_type, src_value, relation, dst_type, dst_value) "
                "SELECT ?, src_type, src_value, relation, dst_type, dst_value FROM edges_v1 ORDER BY rowid",
                (SHARED_OWNER,),
            )
            for new, old in (("nodes", "nodes_v1"), ("edges", "edges_v1")):
                if c.execute(f"SELECT count(*) FROM {new}").fetchone() != c.execute(f"SELECT count(*) FROM {old}").fetchone():
                    raise RuntimeError(f"graph migration lost rows from {old}")
            c.execute("DROP TABLE nodes_v1")
            c.execute("DROP TABLE edges_v1")
            c.commit()
        except BaseException:
            c.rollback()
            raise

    def load(self, owner: str = SHARED_OWNER) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str, str, str]]]:
        nodes = self._conn.execute(
            "SELECT type, value, data FROM nodes WHERE owner = ? ORDER BY rowid", (owner,)
        ).fetchall()
        edges = self._conn.execute(
            "SELECT src_type, src_value, relation, dst_type, dst_value FROM edges WHERE owner = ? ORDER BY rowid",
            (owner,),
        ).fetchall()
        return nodes, edges

    def save_node(self, key: NodeKey, data_json: str, owner: str = SHARED_OWNER) -> None:
        with self._conn:  # commits (or rolls back) this one write
            self._conn.execute(
                "INSERT OR IGNORE INTO nodes (owner, type, value, data) VALUES (?, ?, ?, ?)", (owner, *key, data_json)
            )

    def save_edge(self, src: NodeKey, relation: str, dst: NodeKey, owner: str = SHARED_OWNER) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO edges (owner, src_type, src_value, relation, dst_type, dst_value) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (owner, *src, relation, *dst),
            )

    def owners(self) -> dict[str, int]:
        """Node count per owner, for operators and the startup check. Never exposed through the API."""
        return dict(self._conn.execute("SELECT owner, count(*) FROM nodes GROUP BY owner").fetchall())

    def claim(self, from_owner: str, to_owner: str) -> tuple[int, int]:
        """Move one owner's graph to another owner, merging: where the target already has a node or relationship
        its own row is kept. One transaction. Returns (nodes, edges) actually added to the target."""
        with self._conn:
            nodes = self._conn.execute(
                "INSERT OR IGNORE INTO nodes (owner, type, value, data) SELECT ?, type, value, data FROM nodes WHERE owner = ?",
                (to_owner, from_owner),
            ).rowcount
            edges = self._conn.execute(
                "INSERT OR IGNORE INTO edges (owner, src_type, src_value, relation, dst_type, dst_value) "
                "SELECT ?, src_type, src_value, relation, dst_type, dst_value FROM edges WHERE owner = ?",
                (to_owner, from_owner),
            ).rowcount
            self._conn.execute("DELETE FROM nodes WHERE owner = ?", (from_owner,))
            self._conn.execute("DELETE FROM edges WHERE owner = ?", (from_owner,))
        return nodes, edges

    def close(self) -> None:
        self._conn.close()


class OwnedGraphDB:
    """One owner's view of a SqliteGraphDB, in the shape GraphStore expects (no owner argument anywhere).
    close() does nothing: the shared database is closed once, by the registry."""

    def __init__(self, db: SqliteGraphDB, owner: str) -> None:
        self._db, self._owner = db, owner

    def load(self):
        return self._db.load(self._owner)

    def save_node(self, key: NodeKey, data_json: str) -> None:
        self._db.save_node(key, data_json, self._owner)

    def save_edge(self, src: NodeKey, relation: str, dst: NodeKey) -> None:
        self._db.save_edge(src, relation, dst, self._owner)

    def close(self) -> None:
        pass
