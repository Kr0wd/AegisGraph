"""Threat-intel provider protocol (PLAN-v2 phase 4).

A provider answers one question about one public indicator: is it listed by that provider? The result is one of
    listed       the provider reports the indicator (facts carry the provider's own fields, sanitized)
    not_listed   the provider answered and has no record. This is NOT "safe": absence from one list proves nothing.
    unavailable  no answer was obtained, for the fixed `reason`. Never a verdict, never cached, never "safe".

Privacy: only public URLs, domains and IPs are ever sent. Emails, private/internal hosts and raw submissions are
refused before any network code runs. A provider without its key configured answers `unavailable("no_key")`.
Keys are SecretStr, travel only in a request header, and appear in no result, log line or error.
"""

import hashlib
import json
import re
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from pydantic import SecretStr

from app.evidence import EvidenceItem
from app.ingest.submission import Submission
from app.intel import fetch as net
from app.security import RateLimiter

Status = Literal["listed", "not_listed", "unavailable"]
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

    def to_evidence(self) -> list[EvidenceItem]:
        """`verified_intel` only for what a provider actually reported; a failed lookup is an `observation`."""
        if self.status == "unavailable":
            return [EvidenceItem(kind="observation", name="intel_unavailable", value=self.reason or "unknown",
                                 source=self.provider, version=self.version)]

        def item(name: str, value: Fact) -> EvidenceItem:
            return EvidenceItem(kind="verified_intel", name=name, value=value, source=self.provider,
                                version=self.version)

        out = [item("listed", self.status == "listed")]
        out += [item(k, v) for k, v in self.facts.items()]
        out += [item("raw_sha256", self.raw_sha256 or ""), item("retrieved_at", self.retrieved_at.isoformat())]
        return out


@dataclass(frozen=True)
class Request:
    host: str
    method: Literal["GET", "POST"]
    path: str
    headers: dict[str, str]
    body: bytes | None
    cache_id: str  # what the answer depends on, for the cache


class Provider(ABC):
    name: str
    version: str
    kinds: frozenset[str]
    per_minute: int = 30

    def __init__(
        self,
        key: SecretStr,
        *,
        fetch: Callable[..., tuple[int, bytes]] = net.fetch,
        clock: Callable[[], float] = time.monotonic,
        ttl: float = CACHE_TTL_S,
    ) -> None:
        self._key, self._fetch, self._clock, self._ttl = key, fetch, clock, ttl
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
                return hit[1]
            if self._limiter.check(self.name):
                return self._unavailable("rate_limited")  # our own limiter; the provider is not contacted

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

        result = IntelResult(self.name, self.version, verdict, facts=facts, raw_sha256=hashlib.sha256(body).hexdigest())
        with self._lock:
            if len(self._cache) >= CACHE_MAX:
                self._cache = {k: v for k, v in self._cache.items() if v[0] > self._clock()}
                if len(self._cache) >= CACHE_MAX:
                    self._cache.pop(next(iter(self._cache)))
            self._cache[req.cache_id] = (self._clock() + self._ttl, result)
        return result

    def _unavailable(self, reason: str) -> IntelResult:
        return IntelResult(self.name, self.version, "unavailable", reason=reason)
