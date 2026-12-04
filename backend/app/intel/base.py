"""Threat-intel provider protocol (PLAN-v2 phase 4).

A provider answers one question about one public indicator: is it listed by that provider? The result is one of
    listed       the provider reports the indicator (facts carry the provider's own fields, sanitized)
    not_listed   the provider answered and has no record. This is NOT "safe": absence from one list proves nothing.
    unavailable  no answer was obtained, for the fixed `reason`. Never a verdict, never cached, never "safe".

Privacy: only public URLs, domains and IPs are ever sent. Emails, private/internal hosts and raw submissions are
refused before any network code runs. A provider without its key configured answers `unavailable("no_key")`.
Keys are SecretStr, travel only in a request header, and appear in no result, log line or error.
"""

import contextlib
import hashlib
import json
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import SecretStr

from app.evidence import EvidenceItem, bounded_excerpt
from app.ingest.submission import Submission
from app.intel import fetch as net
from app.security import RateLimiter

Status = Literal["listed", "not_listed", "unavailable"]
Origin = Literal["live", "cached", "mock"]  # the provider just now, our cache, or the local mock server
Fact = bool | int | float | str

CACHE_TTL_S = 3600.0
CACHE_MAX = 1024
_SAFE_TEXT = re.compile(r"[^A-Za-z0-9 _.:/@+-]")


class BadResponse(Exception):
    """The provider answered 200 but the body is not what its documentation promises: treated as unavailable."""


def clean_text(value: object, limit: int = 64) -> str:
    """Provider text is untrusted: keep a short, plainly printable form so it cannot smuggle markup or control
    characters into evidence, logs or a model prompt."""
    return _SAFE_TEXT.sub("", str(value))[:limit]


@dataclass(frozen=True)
class IntelResult:
    provider: str
    version: str
    status: Status
    reason: str | None = None  # why it is unavailable
    facts: dict[str, Fact] = field(default_factory=dict)
    raw_sha256: str | None = None  # hash of the provider's raw response body (the body itself is not kept)
    retrieved_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    origin: Origin = "live"
    raw_excerpt: str | None = None  # bounded printable start of the raw body; its full hash is raw_sha256

    def to_evidence(self) -> list[EvidenceItem]:
        """`verified_intel` only for what a provider actually reported; a failed lookup is an `observation`."""
        prov = {"provider": self.provider, "origin": self.origin, "retrieved_at": self.retrieved_at}
        if self.status == "unavailable":
            return [EvidenceItem(kind="observation", name="intel_unavailable", value=self.reason or "unknown",
                                 source=self.provider, version=self.version, **prov)]

        def item(name: str, value: Fact, **extra: str) -> EvidenceItem:
            return EvidenceItem(kind="verified_intel", name=name, value=value, source=self.provider,
                                version=self.version, **prov, **extra)

        excerpt = {"excerpt": self.raw_excerpt, "excerpt_sha256": self.raw_sha256} if self.raw_excerpt and re.fullmatch(r"[0-9a-f]{64}", self.raw_sha256 or "") else {}
        out = [item("listed", self.status == "listed", **excerpt)]
        out += [item(k, v) for k, v in self.facts.items()]
        out += [item("raw_sha256", self.raw_sha256 or ""), item("retrieved_at", self.retrieved_at.isoformat())]
        out.append(EvidenceItem(kind="observation", name="intel_origin", value=self.origin, source=self.provider,
                                version=self.version, **prov))  # an observation: how we got the answer, not a provider claim
        return out


@dataclass(frozen=True)
class Request:
    host: str
    method: Literal["GET", "POST"]
    path: str
    headers: dict[str, str]
    body: bytes | None
    cache_id: str  # what the answer depends on, for the cache


class ResultStore(Protocol):
    """Persistent answer cache shared by processes. Failures must not escape: a broken store is a cache miss."""

    def get(self, provider: str, cache_id: str) -> IntelResult | None: ...
    def put(self, cache_id: str, result: IntelResult, ttl_s: float) -> None: ...


class Provider(ABC):
    name: str
    version: str
    kinds: frozenset[str]
    per_minute: int = 30
    # Circuit breaker, per provider: opens after `breaker_threshold` consecutive failures (a 429 opens it at once) for
    # backoff_base_s * 2**(failures beyond the threshold), capped; then one probe request is let through.
    breaker_threshold: int = 3
    backoff_base_s: float = 30.0
    backoff_max_s: float = 900.0

    def __init__(
        self,
        key: SecretStr,
        *,
        fetch: Callable[..., tuple[int, bytes]] = net.fetch,
        clock: Callable[[], float] = time.monotonic,
        ttl: float = CACHE_TTL_S,
        store: ResultStore | None = None,
        mock: bool = False,
    ) -> None:
        self._key, self._fetch, self._clock, self._ttl = key, fetch, clock, ttl
        # Mock answers are tagged "mock" and never reach the shared cache, so they cannot be replayed as live data.
        self._store, self._mock = (None if mock else store), mock
        self._fails, self._open_until, self._probing = 0, None, False
        self._last_failure: str | None = None
        self._last_failure_at = self._last_success_at = None
        self._limiter = RateLimiter(self.per_minute, clock=clock)
        self._cache: dict[str, tuple[float, IntelResult]] = {}
        self._lock = threading.Lock()

    @abstractmethod
    def request(self, sub: Submission, key: str) -> Request | None:
        """The request for this indicator, or None when this provider cannot handle it (e.g. IPv6)."""

    @abstractmethod
    def parse(self, sub: Submission, data: dict) -> tuple[Status, dict[str, Fact]]:
        """Interpret a documented 200 body; raise BadResponse for anything unexpected."""

    def lookup(self, sub: Submission) -> IntelResult:
        if sub.kind not in self.kinds:
            return self._unavailable("unsupported_kind")
        if not sub.ssrf_safe:
            return self._unavailable("non_public")  # private, internal and metadata hosts are never sent anywhere
        key = self._key.get_secret_value()
        if not key:
            return self._unavailable("no_key")
        req = self.request(sub, key)
        if req is None:
            return self._unavailable("unsupported_kind")

        with self._lock:
            hit = self._cache.get(req.cache_id)
            if hit and hit[0] > self._clock():
                return hit[1] if self._mock else replace(hit[1], origin="cached")
        if (stored := self._stored(req.cache_id)) is not None:
            self._remember(req.cache_id, stored)
            return stored
        with self._lock:
            if self._gate():
                return self._unavailable("circuit_open")  # the provider is not contacted while its breaker is open
            if self._limiter.check(self.name):
                self._probing = False
                return self._unavailable("rate_limited")  # our own limiter; the provider is not contacted

        result = self._ask(sub, req)
        self._record(result.reason if result.status == "unavailable" else None)
        if result.status != "unavailable":
            self._remember(req.cache_id, result)
            if self._store is not None and self._ttl > 0:
                with contextlib.suppress(Exception):  # the cache is an optimisation: a failed write is not a failed lookup
                    self._store.put(req.cache_id, result, self._ttl)
        return result

    def _ask(self, sub: Submission, req: Request) -> IntelResult:
        try:
            status, body = self._fetch(req.host, req.method, req.path, req.headers, req.body)
        except net.FetchError as e:
            return self._unavailable(e.reason)
        if status in (401, 403):
            return self._unavailable("auth_failed")
        if status == 429:
            return self._unavailable("rate_limited")
        if status != 200:
            return self._unavailable("http_error")
        try:
            data = json.loads(body)
            if not isinstance(data, dict):
                raise BadResponse
            verdict, facts = self.parse(sub, data)
        except (BadResponse, ValueError, TypeError, KeyError, RecursionError):
            return self._unavailable("bad_response")
        return IntelResult(self.name, self.version, verdict, facts=facts, raw_sha256=hashlib.sha256(body).hexdigest(),
                           raw_excerpt=bounded_excerpt(body), origin="mock" if self._mock else "live")

    def _stored(self, cache_id: str) -> IntelResult | None:
        if self._store is None or self._ttl <= 0:
            return None
        try:
            return self._store.get(self.name, cache_id)
        except Exception:  # noqa: BLE001 - a broken store is a miss
            return None

    def _remember(self, cache_id: str, result: IntelResult) -> None:
        if self._ttl <= 0:
            return
        with self._lock:
            if len(self._cache) >= CACHE_MAX:
                self._cache = {k: v for k, v in self._cache.items() if v[0] > self._clock()}
                if len(self._cache) >= CACHE_MAX:
                    self._cache.pop(next(iter(self._cache)))
            self._cache[cache_id] = (self._clock() + self._ttl, result)

    # ---- circuit breaker ----
    def _gate(self) -> bool:
        """True = blocked. The lock is held. Once the backoff has elapsed exactly one caller becomes the probe."""
        if self._open_until is None:
            return False
        if self._clock() < self._open_until or self._probing:
            return True
        self._probing = True
        return False

    def _record(self, failure: str | None) -> None:
        with self._lock:
            self._probing = False
            if failure is None:
                self._fails, self._open_until, self._last_success_at = 0, None, datetime.now(UTC)
                return
            self._fails += 1
            self._last_failure, self._last_failure_at = failure, datetime.now(UTC)
            if failure == "rate_limited" or self._fails >= self.breaker_threshold:
                n = max(self._fails - self.breaker_threshold, 0)
                self._open_until = self._clock() + min(self.backoff_max_s, self.backoff_base_s * 2**n)

    def health(self) -> dict:
        """What this process currently knows about the provider. Never contains the key or any response text."""
        with self._lock:
            now = self._clock()
            if not self._key.get_secret_value():
                state = "unconfigured"
            elif self._open_until is None:
                state = "closed"
            else:
                state = "open" if now < self._open_until else "half_open"
            return {
                "provider": self.name, "mode": "mock" if self._mock else "live", "state": state,
                "consecutive_failures": self._fails, "last_failure": self._last_failure,
                "retry_after_s": round(max(0.0, self._open_until - now)) if self._open_until is not None else 0,
                "last_failure_at": self._last_failure_at, "last_success_at": self._last_success_at,
            }

    def _unavailable(self, reason: str) -> IntelResult:
        return IntelResult(self.name, self.version, "unavailable", reason=reason)
