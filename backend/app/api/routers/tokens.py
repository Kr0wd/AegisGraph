"""The caller's own API tokens."""

from datetime import datetime
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException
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
