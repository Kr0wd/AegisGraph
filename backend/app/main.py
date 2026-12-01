import json
import logging
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import health, routers
from app.config import Settings, settings
from app.db import proposals
from app.db.pool import make_pool
from app.db.users import authenticate as authenticate_token
from app.db.users import well_formed
from app.graph.persistence import SHARED_OWNER, SqliteGraphDB
from app.graph.registry import GraphRegistry
from app.logging_config import configure_logging
from app.security import Protection

log = logging.getLogger("aegis")


def _headers(request: Request) -> dict[str, str]:
    return {"X-Request-ID": getattr(request.state, "request_id", "-")}


def _ids(request: Request) -> dict[str, str]:
    return {"request_id": getattr(request.state, "request_id", "-")}


def _lookup(pool, token: str):
    if not well_formed(token):
        return None  # do not spend a database connection on junk
    with pool.connection(timeout=2) as conn:  # commits on exit, which records last_used_at
        return authenticate_token(conn, token)


def _with_request_id(response: JSONResponse, request_id: str) -> JSONResponse:
    """The same JSON error response plus the request id, so a user can quote it and an operator can find the log line."""
    body = json.loads(response.body)
    headers = {k: v for k, v in response.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(status_code=response.status_code, content={**body, "request_id": request_id}, headers=headers)


def _recover_in_background(pool, stale_after: timedelta, interval_s: int, stop: threading.Event) -> None:
    """Once the database answers, mark investigations stuck 'pending' past the stale timeout as failed, now and every interval
    (idempotent, safe with several workers). In a thread so a database that is still starting never delays or fails app startup."""

    def run() -> None:
        try:
            pool.wait(timeout=30)
        except Exception as e:  # noqa: BLE001 - the pool keeps retrying; recovery just runs at the next start
            log.warning("stale-run recovery skipped: %s", type(e).__name__)
            return
        while True:
            proposals.recover_stale(pool, stale_after)
            if not interval_s or stop.wait(interval_s):
                return

    threading.Thread(target=run, name="aegis-recover", daemon=True).start()


def create_app(cfg: Settings = settings) -> FastAPI:
    stop = threading.Event()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if app.state.pg:
            app.state.pg.open(wait=False)
            _recover_in_background(app.state.pg, timedelta(minutes=cfg.run_stale_minutes), cfg.run_recovery_interval_s, stop)
        yield
        stop.set()
        if app.state.pg:
            app.state.pg.close(timeout=2)
        app.state.graphs.close()

    # No debug mode: tracebacks are logged server-side and never returned to clients.
    app = FastAPI(title=cfg.app_name, lifespan=lifespan)
    app.state.graph_lock = threading.Lock()
    graph_db = SqliteGraphDB(cfg.database_path) if cfg.database_path else None
    # One graph per owner, reached only through app.api.deps.get_graph; durable only when a database path is set.
    app.state.graphs = GraphRegistry(graph_db)
    app.state.cfg = cfg
    app.state.agent = None  # built on first use by app.api.deps.get_agent
    app.state.agent_lock = threading.Lock()
    app.state.agent_slots = threading.BoundedSemaphore(cfg.agent_max_concurrent)
    app.state.pg = make_pool(cfg)  # None unless AEGIS_POSTGRES_URL is set
    pool = app.state.pg
    protection = Protection(cfg, (lambda token: _lookup(pool, token)) if pool else None)
    if not protection.keys and not pool:
        log.warning("API authentication is disabled (AEGIS_API_KEYS is empty); do not expose this service")
    elif pool and graph_db and (shared := graph_db.owners().get(SHARED_OWNER, 0)):
        log.info("the shared graph (%d nodes: shared API key or no authentication) is hidden from personal tokens; "
                 "to give it to a user: python -m app.graph.claim", shared)
    if not cfg.database_path:
        log.warning("persistence is disabled (AEGIS_DATABASE_PATH is empty); the graph is lost on restart")

    @app.middleware("http")
    async def request_middleware(request: Request, call_next):
        request.state.request_id = uuid.uuid4().hex[:12]  # always server-generated (client input never reaches logs)
        start = time.perf_counter()
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > cfg.max_body_bytes:
            response = _with_request_id(JSONResponse(status_code=413, content={"detail": "Request body too large"}),
                                        request.state.request_id)
        elif (denied := await run_in_threadpool(protection.check, request)) is not None:
            response = _with_request_id(denied, request.state.request_id)
        else:
            response = await call_next(request)
        response.headers.update(_headers(request))
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        log.info(
            "request",
            extra={"fields": {
                "request_id": request.state.request_id, "method": request.method, "path": request.url.path,
                "status": response.status_code, "duration_ms": round((time.perf_counter() - start) * 1000, 1),
            }},
        )
        return response

    # Added last so CORS is the outermost layer (preflight and error responses carry CORS headers too).
    if cfg.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origin_list,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type"],
            allow_credentials=False,
        )

    app.include_router(health.router, prefix="/api")
    app.include_router(routers.router, prefix="/api")

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Report where and why, but never echo the submitted input back.
        detail = [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": detail, **_ids(request)}, headers=_headers(request))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        headers = {**(exc.headers or {}), **_headers(request)}
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail, **_ids(request)}, headers=headers)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.error(
            "unhandled error",
            exc_info=exc,
            extra={"fields": {"request_id": getattr(request.state, "request_id", "-"), "path": request.url.path}},
        )
        return JSONResponse(status_code=500, content={"detail": "Internal server error", **_ids(request)},
                            headers=_headers(request))

    return app


configure_logging(settings.log_level)
app = create_app()