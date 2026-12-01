"""The caller's own API tokens."""

from datetime import datetime
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.api.deps import get_conn, require_user
from app.db import repo, users
from app.db.users import AuthUser

router = APIRouter()


class TokenInfo(BaseModel):
    id: UUID
    label: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None
    expires_at: datetime | None


@router.get("/tokens", response_model=list[TokenInfo])
def list_tokens(
    conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> list[dict]:
    """The caller's own tokens (ids and state only; token values are never stored or returned)."""
    return users.list_tokens(conn, user.id)


class IssuedToken(BaseModel):
    id: UUID
    token: str  # shown once; only its hash is stored
    expires_at: datetime | None


@router.post("/tokens/rotate", response_model=IssuedToken)
def rotate_token(
    request: Request, conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> dict:
    """Swap the token this request used for a new one (same label, fresh expiry). The old token stops working at once."""
    rotated = users.rotate_token(conn, user, request.app.state.cfg.token_ttl_days)
    if rotated is None:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    token, token_id = rotated
    repo.append_audit(conn, user.name, "token.rotate", token_id, details={"replaced": str(user.token_id)})
    expires = conn.execute("SELECT expires_at FROM api_tokens WHERE id = %s", (token_id,)).fetchone()[0]
    return {"id": token_id, "token": token, "expires_at": expires}


@router.delete("/tokens/current", status_code=204)
def sign_out(conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)) -> None:
    """Sign out: revoke the token this request used. Other tokens of the user keep working."""
    if user.token_id is not None and users.revoke_token(conn, user.token_id, user.id):
        repo.append_audit(conn, user.name, "token.revoke", user.token_id, details={"via": "sign-out"})


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_token(
    token_id: UUID, conn: psycopg.Connection = Depends(get_conn), user: AuthUser = Depends(require_user)
) -> None:
    """Revoke one of the caller's own tokens; the user's other tokens keep working."""
    if not users.revoke_token(conn, token_id, user.id):  # someone else's token looks exactly like a missing one
        raise HTTPException(status_code=404, detail="Token not found")
    repo.append_audit(conn, user.name, "token.revoke", token_id)
