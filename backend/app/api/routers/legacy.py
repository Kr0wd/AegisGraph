"""The legacy graph-based investigation workflow (POST /investigate)."""

import logging
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from app.agents import investigate
from app.agents.llm import LLMClient
from app.agents.reports import InvestigationReport
from app.api.deps import get_graph, get_llm, get_optional_user, get_pool
from app.api.ids import MAX_ID, parse_id
from app.db import repo
from app.db.users import AuthUser
from app.graph.store import GraphStore, key_of

router = APIRouter()
log = logging.getLogger("aegis")


class InvestigateRequest(BaseModel):
    workflow: Literal["triage", "correlate", "report"] = "report"
    indicators: list[Annotated[str, Field(max_length=MAX_ID)]] = Field(min_length=1, max_length=20)
    max_hops: int = Field(default=2, ge=1, le=3)  # ignored by triage (always 1 hop)


class InvestigateResponse(BaseModel):
    workflow: str
    reports: list[InvestigationReport]
    saved_ids: list[UUID] = []  # same order as reports; empty when not saved (no user identity, or storage failed)


@router.post("/investigate", response_model=InvestigateResponse)
def run_investigation(
    req: InvestigateRequest,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
    pool: Annotated[ConnectionPool | None, Depends(get_pool)],
    graph: GraphStore = Depends(get_graph),
    llm: LLMClient = Depends(get_llm),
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
    return InvestigateResponse(workflow=req.workflow, reports=reports, saved_ids=_save(user, pool, req.workflow, reports))


def _save(
    user: AuthUser | None, pool: ConnectionPool | None, workflow: str, reports: list[InvestigationReport]
) -> list[UUID]:
    """Persist reports for the authenticated user, all or none. A storage failure must not lose the analysis the
    caller already waited for, so it is logged (error class only) and the response simply has no saved ids."""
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
