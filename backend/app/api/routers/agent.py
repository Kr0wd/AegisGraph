"""Investigation history and the agent workflow (POST /submissions)."""

import threading
from datetime import datetime
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg_pool import PoolTimeout
from pydantic import BaseModel, Field

from app.agents.graph import AgentReport, InvestigationAgent
from app.api.deps import get_agent, get_agent_slots, get_conn, require_user
from app.db import repo
from app.db.users import AuthUser
from app.ingest.submission import MAX_INPUT, SubmissionError

router = APIRouter()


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
    slots: Annotated[threading.BoundedSemaphore, Depends(get_agent_slots)],
) -> AgentReport:
    """Run the investigation agent synchronously for the authenticated user and return its stored report. The same
    report is later readable (owner only) at GET /investigations/{run_id}. A busy server answers 503, never queues."""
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
