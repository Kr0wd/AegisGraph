from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from app.api.deps import get_pool
from app.config import settings
from app.db.pool import ping

router = APIRouter()


class Health(BaseModel):
    status: Literal["ok"]
    app: str
    env: str


class Ready(BaseModel):
    status: Literal["ok", "unavailable"]
    postgres: Literal["ok", "unavailable", "not_configured"]


@router.get("/health", response_model=Health)
def health() -> Health:
    """Liveness: public, never touches a dependency (the container healthcheck uses it)."""
    return Health(status="ok", app=settings.app_name, env=settings.env)


@router.get("/health/ready", response_model=Ready)
def ready(response: Response, pool: Annotated[ConnectionPool | None, Depends(get_pool)]) -> Ready:
    """Readiness: needs the API key like every other /api route; 503 while a configured database is unreachable."""
    if pool is None:
        return Ready(status="ok", postgres="not_configured")
    if ping(pool):
        return Ready(status="ok", postgres="ok")
    response.status_code = 503
    return Ready(status="unavailable", postgres="unavailable")
