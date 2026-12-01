import itertools
import logging

import networkx as nx
from pydantic import TypeAdapter, ValidationError

from app.graph.keys import NodeKey
from app.graph.persistence import SqliteGraphDB
from app.models import Indicator

log = logging.getLogger("aegis")
_indicator = TypeAdapter(Indicator)

# (source type, relation, target type)
ALLOWED_RELATIONS: set[tuple[str, str, str]] = {
    ("actor", "uses", "ip"),
    ("actor", "uses", "domain"),
    ("actor", "uses", "hash"),
    ("actor", "exploits", "cve"),
    ("domain", "resolves_to", "ip"),
    ("hash", "communicates_with", "ip"),
    ("hash", "communicates_with", "domain"),
    ("hash", "exploits", "cve"),
}


class GraphError(ValueError):
    """Unknown node or relationship not allowed between the given types."""


def key_of(ind: Indicator) -> NodeKey:
    return (ind.type, ind.value)


class GraphStore:
    """In-memory graph (networkx). With a `db`, it is rebuilt from it at startup and every new node/edge is
    persisted before being added in memory, so a failed write never leaves memory ahead of disk."""

    def __init__(self, db: SqliteGraphDB | None = None) -> None:
        self._g = nx.MultiDiGraph()  # one edge per (src, dst, relation)
        self._db = db
        if db is not None:
            self._load(db)

    def _load(self, db: SqliteGraphDB) -> None:
        nodes, edges = db.load()
        skipped = 0
        for type_, value, data in nodes:
            try:
                ind = _indicator.validate_json(data)
                if key_of(ind) != (type_, value):
                    raise ValueError("stored key does not match stored data")
            except (ValidationError, ValueError) as e:
                skipped += 1
                log.warning("skipping unreadable stored node", extra={"fields": {"type": type_, "reason": type(e).__name__}})
                continue
            self._g.add_node(key_of(ind), indicator=ind)
        for s_type, s_value, relation, d_type, d_value in edges:
            src, dst = (s_type, s_value), (d_type, d_value)
            try:
                self._check_edge(src, relation, dst)
            except GraphError as e:
                skipped += 1
                log.warning("skipping invalid stored relationship", extra={"fields": {"reason": str(e)}})
                continue
            self._g.add_edge(src, dst, key=relation)
        log.info("graph loaded", extra={"fields": {"nodes": len(self._g), "edges": self._g.number_of_edges(), "skipped": skipped}})

    def close(self) -> None:
        if self._db is not None:
            self._db.close()

    def __len__(self) -> int:
        return self._g.number_of_nodes()

    def add_node(self, ind: Indicator) -> bool:
        """Insert indicator; returns False (and keeps the original) if it already exists."""
        k = key_of(ind)
        if k in self._g:
            return False
        if self._db is not None:
            self._db.save_node(k, ind.model_dump_json())
        self._g.add_node(k, indicator=ind)
        return True

    def get_node(self, key: NodeKey) -> Indicator | None:
        return self._g.nodes[key]["indicator"] if key in self._g else None

    def _check_edge(self, src: NodeKey, relation: str, dst: NodeKey) -> None:
        for k in (src, dst):
            if k not in self._g:
                raise GraphError(f"unknown node: {k}")
        if (src[0], relation, dst[0]) not in ALLOWED_RELATIONS:
            raise GraphError(f"invalid relationship: {src[0]} -{relation}-> {dst[0]}")

    def add_edge(self, src: NodeKey, relation: str, dst: NodeKey) -> bool:
        """Insert relationship; returns False if it already exists."""
        self._check_edge(src, relation, dst)
        if self._g.has_edge(src, dst, key=relation):
            return False
        if self._db is not None:
            self._db.save_edge(src, relation, dst)
        self._g.add_edge(src, dst, key=relation)
        return True

    def edges(self) -> list[tuple[NodeKey, str, NodeKey]]:
        return [(s, r, d) for s, d, r in self._g.edges(keys=True)]

    def neighbors(self, key: NodeKey, relation: str | None = None) -> list[NodeKey]:
        """Nodes directly connected to key (either direction), optionally filtered by relation."""
        if key not in self._g:
            raise GraphError(f"unknown node: {key}")
        out = {d for _, d, r in self._g.out_edges(key, keys=True) if relation in (None, r)}
        out |= {s for s, _, r in self._g.in_edges(key, keys=True) if relation in (None, r)}
        return sorted(out)

    def find_path(self, src: NodeKey, dst: NodeKey) -> list[tuple[NodeKey, str, NodeKey]] | None:
        """Shortest relationship path ignoring edge direction; each step keeps its stored direction."""
        for k in (src, dst):
            if k not in self._g:
                raise GraphError(f"unknown node: {k}")
        try:
            nodes = nx.shortest_path(self._g.to_undirected(as_view=True), src, dst)
        except nx.NetworkXNoPath:
            return None
        steps = []
        for a, b in itertools.pairwise(nodes):
            if self._g.has_edge(a, b):
                steps.append((a, min(self._g[a][b]), b))
            else:
                steps.append((b, min(self._g[b][a]), a))
        return steps

    def related(self, key: NodeKey, max_hops: int = 2) -> dict[NodeKey, int]:
        """Nodes within max_hops of key (either direction), mapped to hop distance; includes key at 0."""
        if key not in self._g:
            raise GraphError(f"unknown node: {key}")
        return dict(nx.single_source_shortest_path_length(self._g.to_undirected(as_view=True), key, cutoff=max_hops))

    def nodes(self) -> list[Indicator]:
        return [d["indicator"] for _, d in self._g.nodes(data=True)]