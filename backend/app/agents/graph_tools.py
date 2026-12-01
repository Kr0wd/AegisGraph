import json
from typing import Literal

from pydantic import BaseModel

from app.agents.tools import Tool, ToolRegistry
from app.graph.store import GraphStore

IndicatorType = Literal["ip", "domain", "hash", "cve", "actor"]


class NodeArgs(BaseModel):
    type: IndicatorType
    value: str
    relation: str | None = None


class PathArgs(BaseModel):
    src_type: IndicatorType
    src_value: str
    dst_type: IndicatorType
    dst_value: str


def graph_registry(graph: GraphStore) -> ToolRegistry:
    """Read-only graph tools. Graph errors (e.g. unknown node) surface as ToolError via the registry."""

    def neighbors(a: NodeArgs) -> str:
        return json.dumps([f"{t}:{v}" for t, v in graph.neighbors((a.type, a.value), a.relation)])

    def path(a: PathArgs) -> str:
        steps = graph.find_path((a.src_type, a.src_value), (a.dst_type, a.dst_value))
        if steps is None:
            return json.dumps(None)
        return json.dumps([{"source": "{}:{}".format(*s), "relation": r, "target": "{}:{}".format(*d)} for s, r, d in steps])

    return ToolRegistry([
        Tool("get_neighbors", "List indicators directly linked to an indicator, optionally by relation.", NodeArgs, neighbors),
        Tool("find_path", "Shortest relationship path between two indicators (null if none).", PathArgs, path),
    ])
