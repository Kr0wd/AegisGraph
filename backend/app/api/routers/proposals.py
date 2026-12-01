"""Proposals, owner decisions and the investigation export."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.deps import get_conn, require_user
from app.db import proposals
from app.db.users import AuthUser

router = APIRouter()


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
