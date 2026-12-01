from app.graph.persistence import OwnedGraphDB, SqliteGraphDB
from app.graph.store import GraphStore


class GraphRegistry:
    """One GraphStore per owner, built on first use. The API's only way to reach a graph: a request is handed the
    store of the owner it was authenticated as, so there is no store that spans owners.

    With a `db` every owner's store is backed by that owner's rows; without one the stores live in memory only.
    Not thread-safe by itself: callers hold the graph lock (app.api.deps.get_graph)."""

    def __init__(self, db: SqliteGraphDB | None = None) -> None:
        self._db = db
        self._stores: dict[str, GraphStore] = {}

    def for_owner(self, owner: str) -> GraphStore:
        store = self._stores.get(owner)
        if store is None:
            store = self._stores[owner] = GraphStore(OwnedGraphDB(self._db, owner) if self._db else None)
        return store

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
