import hashlib
import hmac
import logging
import math
import threading
import time
from collections import deque
from collections.abc import Callable

from fastapi import Request
from fastapi.responses import JSONResponse

from app.config import Settings
from app.db.users import AuthUser

log = logging.getLogger("aegis")

HEALTH_PATH = "/api/health"
AI_PATHS = ("/api/investigate", "/api/submissions")


class RateLimiter:
    """Sliding-window limiter, in memory and per process. limit <= 0 disables it."""

    def __init__(self, limit: int, window: float = 60.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.window, self._clock = limit, window, clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> float:
        """Record a hit. Returns 0 if allowed, else the seconds until the client may retry."""
        if self.limit <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            if len(self._hits) > 10_000:  # bound memory: drop clients with no recent hits
                self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > now - self.window}
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return max(q[0] + self.window - now, 0.001)
            q.append(now)
            return 0.0


def _bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def _key_matches(token: str, keys: list[str]) -> bool:
    ok = False
    for key in keys:  # no early exit: timing does not reveal which key (or how much of it) matched
        ok |= hmac.compare_digest(token.encode(), key.encode())
    return ok


def _deny(status: int, detail: str, headers: dict[str, str]) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail}, headers=headers)


class Protection:
    """Authentication plus rate limiting for everything under /api except the health check.

    A bearer token is accepted if it matches a static key (AEGIS_API_KEYS: no identity, the legacy shared-key
    mode) or, when `authenticate` is given, belongs to a live per-user token (sets request.state.user).
    Configuring either turns authentication on."""

    def __init__(self, cfg: Settings, authenticate: Callable[[str], AuthUser | None] | None = None) -> None:
        self.keys = cfg.api_key_list
        self.authenticate = authenticate
        self.general = RateLimiter(cfg.rate_limit_per_minute)
        self.ai = RateLimiter(cfg.ai_rate_limit_per_minute)

    def check(self, request: Request) -> JSONResponse | None:
        """Return a rejection response, or None to let the request through."""
        path = request.url.path
        if not path.startswith("/api") or path == HEALTH_PATH or request.method == "OPTIONS":
            return None

        ip = request.client.host if request.client else "unknown"
        client = f"ip:{ip}"
        # Throttle by IP before authenticating, which also bounds brute-force guessing of keys.
        if wait := self.general.check(client):
            return self._too_many(wait)

        request.state.user = None
        if self.keys or self.authenticate:
            token = _bearer_token(request)
            user: AuthUser | None = None
            ok = token is not None and bool(self.keys) and _key_matches(token, self.keys)
            if token is not None and not ok and self.authenticate:
                try:
                    user = self.authenticate(token)
                except Exception as e:  # noqa: BLE001 - a database outage is not a bad credential
                    log.warning("token lookup failed: %s", type(e).__name__)
                    return _deny(503, "Authentication service unavailable", {})
                ok = user is not None
            if not ok or token is None:
                return _deny(401, "Invalid or missing API key", {"WWW-Authenticate": "Bearer"})
            request.state.user = user
            client = f"user:{user.id}" if user else "key:" + hashlib.sha256(token.encode()).hexdigest()[:16]

        if request.method == "POST" and path in AI_PATHS and (wait := self.ai.check(client)):
            return self._too_many(wait)
        return None

    @staticmethod
    def _too_many(wait: float) -> JSONResponse:
        secs = math.ceil(wait)
        return _deny(429, f"Rate limit exceeded. Retry in {secs} seconds.", {"Retry-After": str(secs)})