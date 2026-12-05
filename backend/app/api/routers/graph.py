"""The indicator graph: ingest, indicator lookup and the whole-graph snapshot."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import get_graph, require_ingest_role
from app.api.ids import MAX_ID, key_or_422, parse_id
from app.graph.store import GraphStore, key_of
from app.ingest.parser import parse_feed
from app.models import FeedRecord

router = APIRouter()


class Relationship(BaseModel):
    source: str = Field(max_length=MAX_ID)
    relation: str = Field(max_length=64)
    target: str = Field(max_length=MAX_ID)


class IngestRequest(BaseModel):
    indicators: list[FeedRecord] = Field(max_length=1000)
    relationships: list[Relationship] = Field(default=[], max_length=1000)


class RejectedItem(BaseModel):
    index: int
    error: str


class IngestResponse(BaseModel):
    indicators_added: int
    indicators_duplicate: int
    indicators_rejected: list[RejectedItem]
    relationships_added: int
    relationships_rejected: list[RejectedItem]


@router.post("/ingest", response_model=IngestResponse, dependencies=[Depends(require_ingest_role)])
def ingest(req: IngestRequest, graph: GraphStore = Depends(get_graph)) -> dict:
    valid, rejected = parse_feed([i.model_dump() for i in req.indicators])
    added = sum(graph.add_node(i) for i in valid)

    rels_added, rels_rejected = 0, []
    for idx, rel in enumerate(req.relationships):
        try:
            rels_added += graph.add_edge(key_of(parse_id(rel.source)), rel.relation, key_of(parse_id(rel.target)))
        except ValueError as e:  # malformed id, unknown node, or disallowed relationship (GraphError)
            rels_rejected.append({"index": idx, "error": str(e)})
    return {
        "indicators_added": added,
        "indicators_duplicate": len(valid) - added,
        "indicators_rejected": rejected,
        "relationships_added": rels_added,
        "relationships_rejected": rels_rejected,
    }


class GraphEdge(BaseModel):
    source: str
    relation: str
    target: str


class IndicatorDetail(BaseModel):
    # Indicator kinds carry different extra fields (algorithm, aliases, ...), so those pass through.
    model_config = ConfigDict(extra="allow")
    type: str
    value: str


class IndicatorResponse(BaseModel):
    id: str
    indicator: IndicatorDetail
    relationships: list[GraphEdge]


@router.get("/indicators/{indicator_id:path}", response_model=IndicatorResponse)
def get_indicator(indicator_id: str, graph: GraphStore = Depends(get_graph)) -> dict:
    key = key_or_422(indicator_id)
    node = graph.get_node(key)
    if node is None:
        raise HTTPException(status_code=404, detail=f"indicator not found: {key[0]}:{key[1]}")
    rels = [
        {"source": f"{s[0]}:{s[1]}", "relation": r, "target": f"{d[0]}:{d[1]}"}
        for s, r, d in graph.edges()
        if key in (s, d)
    ]
    return {"id": f"{key[0]}:{key[1]}", "indicator": node.model_dump(), "relationships": rels}


class GraphNode(IndicatorDetail):
    id: str


class GraphSnapshotResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


@router.get("/graph", response_model=GraphSnapshotResponse)
def get_graph_snapshot(graph: GraphStore = Depends(get_graph)) -> dict:
    """Whole graph: indicator details as nodes, relationships as edges (all ids are '<type>:<value>')."""
    return {
        "nodes": [{"id": f"{n.type}:{n.value}", **n.model_dump()} for n in graph.nodes()],
        "edges": [
            {"source": f"{s[0]}:{s[1]}", "relation": r, "target": f"{d[0]}:{d[1]}"} for s, r, d in graph.edges()
        ],
    }
