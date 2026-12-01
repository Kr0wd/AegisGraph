import logging
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout
from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from app.agents import investigate
from app.agents.graph import AgentReport, InvestigationAgent
from app.agents.llm import LLMClient
from app.agents.reports import InvestigationReport
from app.api.deps import get_agent, get_conn, get_graph, get_llm, require_user
from app.db import proposals, repo, users
from app.db.users import AuthUser
from app.graph.store import GraphStore, NodeKey, key_of
from app.ingest.parser import parse_feed
from app.ingest.submission import MAX_INPUT, SubmissionError
from app.models import Indicator

router = APIRouter()
log = logging.getLogger("aegis")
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
    saved_ids: list[UUID] = []  # same order as reports; empty when not saved (no user identity, or storage failed)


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
    req: InvestigateRequest, request: Request, graph: GraphStore = Depends(get_graph), llm: LLMClient = Depends(get_llm)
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
    return InvestigateResponse(workflow=req.workflow, reports=reports, saved_ids=_save(request, req.workflow, reports))


def _save(request: Request, workflow: str, reports: list[InvestigationReport]) -> list[UUID]:
    """Persist reports for the authenticated user, all or none. A storage failure must not lose the analysis the
    caller already waited for, so it is logged (error class only) and the response simply has no saved ids."""
    user: AuthUser | None = getattr(request.state, "user", None)
    pool = request.app.state.pg
    if user is None or pool is None:
        return []
    try:
        with pool.connection(timeout=3) as conn:
            return [
                repo.save_report(conn, user.id, user.name, workflow, r.observed.indicator, r.model_dump(mode="json"))
                for r in reports
            ]
    except (psycopg.Error, ValueError, OSError) as e:
        log.warning("investigation not saved: %s", type(e).__name__)
        return []


class InvestigationSummary(BaseModel):
    id: UUID
    at: datetime
    workflow: str | None
    kind: str
    target: str
    status: str  # pending, completed or failed
    severity: str | None
    verdict: str | None = None  # the risk engine's verdict; only agent investigations have one


class InvestigationDetail(InvestigationSummary):
    report: dict | None


@router.get("/investigations", response_model=list[InvestigationSummary])
def list_investigations(
    limit: int = Query(50, ge=1, le=100),
    conn: psycopg.Connection = Depends(get_conn),  # first: no database -> 503 before any identity question
    user: AuthUser = Depends(require_user),
) -> list[dict]:
    return repo.list_investigations(conn, user.id, limit)


@router.get("/investigations/{investigation_id}", response_model=InvestigationDetail)
def get_investigation(
    investigation_id: UUID, conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> dict:
    row = repo.get_investigation(conn, investigation_id, user.id)
    if row is None:  # someone else's investigation looks exactly like a missing one
        raise HTTPException(status_code=404, detail="Investigation not found")
    row["at"] = row["created_at"]
    row["severity"] = ((row["report"] or {}).get("assessment") or {}).get("severity")
    row["verdict"] = ((row["report"] or {}).get("risk") or {}).get("verdict")
    return row


class SubmissionRequest(BaseModel):
    target: str = Field(min_length=1, max_length=MAX_INPUT)  # a URL, domain, IP or email; parsed by the agent


@router.post("/submissions", response_model=AgentReport)
def submit(
    req: SubmissionRequest,
    user: Annotated[AuthUser, Depends(require_user)],
    agent: Annotated[InvestigationAgent, Depends(get_agent)],
    request: Request,
) -> AgentReport:
    """Run the investigation agent synchronously for the authenticated user and return its stored report. The same
    report is later readable (owner only) at GET /investigations/{run_id}. A busy server answers 503, never queues."""
    slots = request.app.state.agent_slots
    if not slots.acquire(blocking=False):
        raise HTTPException(status_code=503, detail="Too many investigations running; retry shortly", headers={"Retry-After": "5"})
    try:
        return agent.start(req.target, user)
    except SubmissionError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except (PoolTimeout, psycopg.OperationalError):
        raise HTTPException(status_code=503, detail="Database unavailable") from None
    finally:
        slots.release()


class ProposalOut(BaseModel):
    id: UUID
    investigation_id: UUID
    action: str
    target: str
    evidence_ids: list[str]
    risk_verdict: str
    risk_score: int
    rules_version: str
    status: Literal["draft", "approved", "rejected"]
    created_at: datetime
    decided_at: datetime | None
    decision_note: str | None


class DecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str | None = Field(default=None, max_length=proposals.MAX_NOTE)


@router.get("/proposals", response_model=list[ProposalOut])
def list_proposals(
    conn: Annotated[psycopg.Connection, Depends(get_conn)],
    user: Annotated[AuthUser, Depends(require_user)],
    status: Literal["draft", "approved", "rejected"] | None = None,
    limit: int = Query(50, ge=1, le=100),
) -> list[dict]:
    """The caller's own proposals (recommendations only: approving one never blocks or sends anything)."""
    return proposals.list_own(conn, user.id, status, limit)


@router.get("/proposals/{proposal_id}", response_model=ProposalOut)
def get_proposal(
    proposal_id: UUID, conn: Annotated[psycopg.Connection, Depends(get_conn)],
    user: Annotated[AuthUser, Depends(require_user)],
) -> dict:
    row = proposals.get(conn, proposal_id, user.id)
    if row is None:  # someone else's proposal looks exactly like a missing one
        raise HTTPException(status_code=404, detail="Proposal not found")
    return row


@router.post("/proposals/{proposal_id}/decision", response_model=ProposalOut)
def decide_proposal(
    proposal_id: UUID, req: DecisionRequest, conn: Annotated[psycopg.Connection, Depends(get_conn)],
    user: Annotated[AuthUser, Depends(require_user)],
) -> dict:
    """Record the owner's decision. Final, owner-only (not four-eyes), and it executes nothing."""
    try:
        return proposals.decide(conn, proposal_id, user, req.decision, req.note)
    except proposals.NotFound:
        raise HTTPException(status_code=404, detail="Proposal not found") from None
    except proposals.AlreadyDecided:
        raise HTTPException(status_code=409, detail="Proposal was already decided") from None
    except proposals.NotEligible:
        raise HTTPException(status_code=422, detail="Proposal is not eligible for approval") from None
    except proposals.InvalidNote as e:
        raise HTTPException(status_code=422, detail=str(e)) from None


@router.get("/investigations/{investigation_id}/export")
def export_investigation(
    investigation_id: UUID, conn: Annotated[psycopg.Connection, Depends(get_conn)],
    user: Annotated[AuthUser, Depends(require_user)],
) -> JSONResponse:
    """A JSON file of the investigation, its proposals and decisions, for a human to act on (and to archive)."""
    try:
        body = proposals.export_investigation(conn, investigation_id, user)
    except proposals.NotFound:
        raise HTTPException(status_code=404, detail="Investigation not found") from None
    except proposals.ExportTooLarge:
        raise HTTPException(status_code=413, detail="Export is too large") from None
    return JSONResponse(body, headers={"Content-Disposition": f'attachment; filename="aegis-investigation-{investigation_id}.json"'})


class TokenInfo(BaseModel):
    id: UUID
    label: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


@router.get("/tokens", response_model=list[TokenInfo])
def list_tokens(
    conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> list[dict]:
    """The caller's own tokens (ids and state only; token values are never stored or returned)."""
    return users.list_tokens(conn, user.id)


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_token(
    token_id: UUID, conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> None:
    """Revoke one of the caller's own tokens; the user's other tokens keep working."""
    if not users.revoke_token(conn, token_id, user.id):  # someone else's token looks exactly like a missing one
        raise HTTPException(status_code=404, detail="Token not found")
    repo.append_audit(conn, user.name, "token.revoke", token_id)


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

