"""Typed evidence (PLAN-v2 design rules 1-2). Every item says what kind of claim it is, so a measurement can
never be shown as threat intelligence. Distinct from `agents.reports.Evidence`, which describes one graph edge
for the citation check in the existing workflows."""

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    computed_field,
    model_validator,
)

EvidenceKind = Literal["verified_intel", "observation", "model_prediction", "knowledge", "llm_inference"]
Origin = Literal["live", "cached", "mock", "local"]  # how we obtained it; "local" = computed or read here
Freshness = Literal["fresh", "stale", "undated"]
EXCERPT_MAX = 500
FRESH_FOR = timedelta(days=7)  # older than this, intelligence is shown as stale
_CTRL = re.compile("[" + chr(0) + "-" + chr(31) + chr(127) + "]")


def bounded_excerpt(raw: bytes | str) -> str:
    """A printable, length-bounded slice of untrusted raw text (control characters become spaces)."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return _CTRL.sub(" ", text)[:EXCERPT_MAX]


def text_excerpt(raw: str) -> dict[str, str]:
    """Excerpt fields for text held in full: the bounded slice plus the SHA-256 of the whole text."""
    return {"excerpt": bounded_excerpt(raw), "excerpt_sha256": hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()}


class EvidenceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    name: str = Field(max_length=64)
    # Strict members: a value keeps the exact type it was given. The lax union turned 0/1 into False/True, 1.0 into
    # True and the text "90" or "true" into an int or bool, so a score or a passage could silently change type.
    value: StrictBool | StrictInt | StrictFloat | StrictStr
    source: str = Field(max_length=64)  # who produced it, e.g. "aegis.features"
    version: str = Field(max_length=32)  # lets a stored item be reproduced or invalidated later

    # Provenance (Phase 14c). All optional so items stored earlier still load; None means "not recorded", never a guess.
    provider: str | None = Field(default=None, max_length=64)
    origin: Origin | None = None
    retrieved_at: AwareDatetime | None = None  # when we fetched or computed it
    observed_at: AwareDatetime | None = None  # when the source says it saw it; providers rarely say, so usually None
    excerpt: str | None = Field(default=None, max_length=EXCERPT_MAX)  # bounded raw text the item came from
    excerpt_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")  # hash of the WHOLE raw text

    @model_validator(mode="after")
    def _excerpt_has_hash(self) -> "EvidenceItem":
        if (self.excerpt is None) != (self.excerpt_sha256 is None):
            raise ValueError("excerpt and excerpt_sha256 go together")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        """Stable identity of the claim: same kind, name, source, version and exact value, whenever it was fetched."""
        claim = json.dumps([self.kind, self.name, self.source, self.version, self.value], separators=(",", ":"))
        return hashlib.sha256(claim.encode("utf-8", "replace")).hexdigest()


def freshness(item: EvidenceItem, now: datetime) -> Freshness:
    t = item.observed_at or item.retrieved_at
    if t is None:
        return "undated"
    return "fresh" if now - t <= FRESH_FOR else "stale"


@dataclass(frozen=True)
class Deduped:
    items: list[EvidenceItem]
    duplicates: int  # repeats merged into the first occurrence
    malformed: int  # entries that are not valid evidence and were dropped (always reported by the caller)


def dedupe(raw: Iterable[object]) -> Deduped:
    seen: set[str] = set()
    items: list[EvidenceItem] = []
    duplicates = malformed = 0
    for r in raw:
        try:
            item = r if isinstance(r, EvidenceItem) else EvidenceItem.model_validate(r)
        except ValidationError:
            malformed += 1
            continue
        if item.fingerprint in seen:
            duplicates += 1
        else:
            seen.add(item.fingerprint)
            items.append(item)
    return Deduped(items, duplicates, malformed)


class EvidenceSummary(BaseModel):
    """What happened to the evidence between collection and the report, so nothing is dropped silently."""

    collected: int
    unique: int
    duplicates_merged: int
    malformed_dropped: int
    by_kind: dict[str, int]
    fresh: int
    stale: int
    undated: int
    prompt_limit: int
    prompt_omitted: int  # items the AI prompt did not include because of the limit
    truncated: bool
