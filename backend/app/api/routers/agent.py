"""Investigation history and the agent workflow (POST /submissions)."""

import threading
from datetime import datetime
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from psycopg_pool import PoolTimeout
from pydantic import BaseModel, Field

from app.agents.graph import AgentReport, InvestigationAgent, KeyReused, RunInProgress
from app.api.deps import get_agent, get_agent_slots, get_conn, require_user
from app.db import repo
from app.db.users import AuthUser
from app.ingest.submission import MAX_INPUT, SubmissionError
from app.models import StoredReport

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
    report: StoredReport | None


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


class RunStatus(BaseModel):
    id: UUID
    status: str  # pending, completed or failed
    workflow: str | None
    target: str
    created_at: datetime
    completed_at: datetime | None
    stale: bool  # still pending past AEGIS_RUN_STALE_MINUTES: the run was lost and recovery will mark it failed


@router.get("/runs/{run_id}", response_model=RunStatus)
def get_run_status(
    run_id: UUID, request: Request, conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> dict:
    """Where one of the caller's runs stands (a lighter read than the report). Someone else's run looks missing."""
    row = repo.get_run_status(conn, run_id, user.id, request.app.state.cfg.run_stale_minutes * 60)
    if row is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return row


class SubmissionRequest(BaseModel):
    target: str = Field(
        min_length=1, max_length=MAX_INPUT,
        description="A URL, domain, IP address, email, MD5/SHA-1/SHA-256 file hash, CVE id (CVE-YYYY-NNNN) or a threat actor as 'actor:NAME'. Normalized by the agent; malformed input is 422.",
    )


@router.post("/submissions", response_model=AgentReport)
def submit(
    req: SubmissionRequest,
    user: Annotated[AuthUser, Depends(require_user)],
    agent: Annotated[InvestigationAgent, Depends(get_agent)],
    slots: Annotated[threading.BoundedSemaphore, Depends(get_agent_slots)],
    idempotency_key: Annotated[str | None, Header(pattern=r"^[A-Za-z0-9._:-]{8,128}$")] = None,
) -> AgentReport:
    """Run the investigation agent synchronously for the authenticated user and return its stored report. The same
    report is later readable (owner only) at GET /investigations/{run_id}. A busy server answers 503, never queues.
    With an Idempotency-Key header a repeat of the same request returns the finished report (or 409 while the first
    run is still going) instead of starting a second investigation."""
    if not slots.acquire(blocking=False):
        raise HTTPException(status_code=503, detail="Too many investigations running; retry shortly", headers={"Retry-After": "5"})
    try:
        return agent.start(req.target, user, idempotency_key)
    except RunInProgress as e:
        raise HTTPException(status_code=409, detail=f"This request is still running (run {e.run_id}); retry shortly",
                            headers={"Retry-After": "5"}) from e
    except KeyReused as e:
        raise HTTPException(status_code=422, detail="Idempotency-Key was already used for a different target") from e
    except SubmissionError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except (PoolTimeout, psycopg.OperationalError):
        raise HTTPException(status_code=503, detail="Database unavailable") from None
    except Exception as e:
        run_id = getattr(e, "run_id", None)  # the agent names the run it failed; the cause stays in the server log
        if run_id is None:
            raise
        raise HTTPException(status_code=500, detail=f"Investigation failed (run {run_id}); it is recorded as failed") from e
    finally:
        slots.release()
