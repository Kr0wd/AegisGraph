from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from app.agents import investigate
from app.agents.llm import LLMClient
from app.agents.reports import InvestigationReport
from app.api.deps import get_graph, get_llm
from app.graph.store import GraphStore, NodeKey, key_of
from app.ingest.parser import parse_feed
from app.models import Indicator

router = APIRouter()
_indicator = TypeAdapter(Indicator)
MAX_ID = 300


def parse_id(raw: str) -> Indicator:
    """'<type>:<value>' -> normalized indicator model. Raises ValueError if malformed."""
    if len(raw) > MAX_ID:
        raise ValueError(f"indicator id too long (max {MAX_ID} characters)")
    type_, sep, value = raw.partition(":")
    if not sep:
        raise ValueError(f"indicator id must look like '<type>:<value>': {raw!r}")
    try:
        return _indicator.validate_python({"type": type_, "value": value})
    except ValidationError as e:
        raise ValueError(f"invalid indicator id {raw!r}: {e.errors(include_url=False, include_input=False)[0]['msg']}") from e


def key_or_422(raw: str) -> NodeKey:
    try:
        return key_of(parse_id(raw))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


class Relationship(BaseModel):
    source: str = Field(max_length=MAX_ID)
    relation: str = Field(max_length=64)
    target: str = Field(max_length=MAX_ID)


class IngestRequest(BaseModel):
    indicators: list[dict] = Field(max_length=1000)
    relationships: list[Relationship] = Field(default=[], max_length=1000)


class InvestigateRequest(BaseModel):
    workflow: Literal["triage", "correlate", "report"] = "report"
    indicators: list[Annotated[str, Field(max_length=MAX_ID)]] = Field(min_length=1, max_length=20)
    max_hops: int = Field(default=2, ge=1, le=3)  # ignored by triage (always 1 hop)


class InvestigateResponse(BaseModel):
    workflow: str
    reports: list[InvestigationReport]


@router.post("/ingest")
def ingest(req: IngestRequest, graph: GraphStore = Depends(get_graph)) -> dict:
    valid, rejected = parse_feed(req.indicators)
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


@router.post("/investigate", response_model=InvestigateResponse)
def run_investigation(
    req: InvestigateRequest, graph: GraphStore = Depends(get_graph), llm: LLMClient = Depends(get_llm)
) -> InvestigateResponse:
    try:
        models = [parse_id(i) for i in req.indicators]
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e

    if req.workflow == "triage":
        reports = investigate.triage(graph, models, llm)
    else:
        run = investigate.correlate if req.workflow == "correlate" else investigate.report
        reports = [run(graph, key_of(m), llm, max_hops=req.max_hops) for m in models]
    return InvestigateResponse(workflow=req.workflow, reports=reports)


@router.get("/indicators/{indicator_id:path}")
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

@router.get("/graph")
def get_graph_snapshot(graph: GraphStore = Depends(get_graph)) -> dict:
    """Whole graph: indicator details as nodes, relationships as edges (all ids are '<type>:<value>')."""
    return {
        "nodes": [{"id": f"{n.type}:{n.value}", **n.model_dump()} for n in graph.nodes()],
        "edges": [
            {"source": f"{s[0]}:{s[1]}", "relation": r, "target": f"{d[0]}:{d[1]}"} for s, r, d in graph.edges()
        ],
    }

