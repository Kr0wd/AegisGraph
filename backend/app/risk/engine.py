"""Risk engine (PLAN-v2 phase 9): a pure, deterministic function from evidence to an explained assessment.

    assess(items) -> RiskAssessment      (no network, no clock, no LLM, no randomness)

Rules (PLAN-v2 design rules 1-3):
- Only `verified_intel` (a named provider reported it) can move the score. `observation` features, `knowledge`,
  `llm_inference` and `model_prediction` are counted as "considered" and add 0 points. The LLM never calculates or
  overrides anything here: it only receives the result.
- "reported_malicious" means the contributing provider(s) report the indicator. It is not independent proof.
- There is no "safe" verdict or level. Absence from a list is `no_listing_found`, and only when at least one provider
  answered, none listed it and none is missing, malformed or unrated. Everything else is `unknown`.
- Unavailable, malformed, unrated and conflicting-duplicate evidence makes that provider "not checked": it adds no
  points, blocks `no_listing_found`, and is named in `not_checked`. It never cancels a listing from another provider.
- One provider is counted once however many duplicate items it produced.

The points and thresholds below are an INTERIM POLICY chosen by the project owner. They are not measured against data,
not calibrated, and the score is not a probability. Change them only with a new RULES_VERSION.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.evidence import EvidenceItem

RULES_VERSION = "risk-v1"
POLICY = "interim policy: not calibrated against data, the score is not a probability"

Verdict = Literal["reported_malicious", "suspicious", "no_listing_found", "unknown"]  # deliberately no "safe"
Level = Literal["high", "medium", "low", "unknown"]
Confidence = Literal["high", "medium", "low", "none"]

MALICIOUS_AT = 70  # score >= this: reported_malicious
SUSPICIOUS_AT = 25  # score >= this: suspicious; a listing scoring below it is a weak signal (level low, verdict unknown)
CORROBORATION = ("R5", 15)  # two or more providers listed the indicator


@dataclass(frozen=True)
class Rule:
    id: str
    provider: str
    min_score: int | None  # for providers that report a 0-100 score; None = a plain listing
    points: int
    reason: str


# Checked in order per provider; the first match wins.
RULES = (
    Rule("R1", "urlhaus", None, 70, "URLhaus lists the indicator"),
    Rule("R2", "abuseipdb", 75, 70, "AbuseIPDB abuse confidence score is 75 or more"),
    Rule("R3", "abuseipdb", 25, 35, "AbuseIPDB abuse confidence score is 25 to 74"),
    Rule("R4", "abuseipdb", 1, 10, "AbuseIPDB abuse confidence score is 1 to 24"),
)
_PROVIDERS = {r.provider for r in RULES}


class Contribution(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule: str
    provider: str | None  # None for the corroboration rule
    evidence_ids: list[str]  # E<n>: position in the evidence list given to assess()
    points: int
    reason: str


class RiskAssessment(BaseModel):
    model_config = ConfigDict(frozen=True)

    rules_version: str = RULES_VERSION
    policy: str = POLICY
    score: int
    level: Level
    verdict: Verdict
    confidence: Confidence
    conflicting: bool  # one provider listed it and another answered "not listed"
    summary: str
    contributions: list[Contribution]
    not_checked: dict[str, str]  # provider -> why its answer was not used (unavailable reason, malformed, unrated)
    considered: dict[str, int]  # evidence of other kinds that was looked at and scored 0


@dataclass
class _Reading:
    status: Literal["listed", "not_listed", "unavailable", "malformed", "unrated"]
    detail: str = ""
    ids: tuple[str, ...] = ()
    score: int | None = None


def _read(source: str, entries: list[tuple[str, EvidenceItem]]) -> _Reading:
    missing = [(i, e) for i, e in entries if e.name == "intel_unavailable"]
    facts = [(i, e) for i, e in entries if e.kind == "verified_intel"]
    if missing:
        return _Reading("malformed") if facts else _Reading("unavailable", str(missing[0][1].value))
    if source not in _PROVIDERS:
        return _Reading("unrated")

    def one(name: str) -> tuple[str, object] | None:
        found = [(i, e.value) for i, e in facts if e.name == name]
        return found[0] if found and all(v == found[0][1] and type(v) is type(found[0][1]) for _, v in found) else None

    listed = one("listed")
    if listed is None or not isinstance(listed[1], bool):  # none, conflicting duplicates, or not a real bool
        return _Reading("malformed")
    if not listed[1]:
        return _Reading("not_listed", ids=(listed[0],))
    ids, score = (listed[0],), None
    if source == "abuseipdb":
        s = one("abuse_confidence_score")
        if s is None or type(s[1]) is not int or not 1 <= s[1] <= 100:  # "listed" means a score above 0
            return _Reading("malformed")
        ids, score = (listed[0], s[0]), s[1]
    return _Reading("listed", ids=ids, score=score)


def _rule(source: str, score: int | None) -> Rule:
    return next(r for r in RULES if r.provider == source and (r.min_score is None or (score or 0) >= r.min_score))


def assess(items: Sequence[EvidenceItem]) -> RiskAssessment:
    by_source: dict[str, list[tuple[str, EvidenceItem]]] = {}
    considered: dict[str, int] = {}
    for n, item in enumerate(items, 1):
        if item.kind == "verified_intel" or item.name == "intel_unavailable":
            by_source.setdefault(item.source, []).append((f"E{n}", item))
        else:
            considered[item.kind] = considered.get(item.kind, 0) + 1

    contributions, not_checked = [], {}
    listed, not_listed = [], []
    for source, entries in sorted(by_source.items()):
        r = _read(source, entries)
        if r.status == "listed":
            rule = _rule(source, r.score)
            contributions.append(Contribution(rule=rule.id, provider=source, evidence_ids=list(r.ids),
                                              points=rule.points, reason=rule.reason))
            listed.append(source)
        elif r.status == "not_listed":
            not_listed.append(source)
        else:
            not_checked[source] = r.detail or r.status
    if len(listed) >= 2:
        ids = [i for c in contributions for i in c.evidence_ids]
        contributions.append(Contribution(rule=CORROBORATION[0], provider=None, evidence_ids=ids, points=CORROBORATION[1],
                                          reason="two or more independent providers list the indicator"))
    score = min(100, sum(c.points for c in contributions))
    conflicting = bool(listed and not_listed)

    if listed and score >= MALICIOUS_AT:
        verdict, level = "reported_malicious", "high"
        summary = f"Reported malicious by {', '.join(listed)} (provider reports, not independent proof)."
    elif listed and score >= SUSPICIOUS_AT:
        verdict, level = "suspicious", "medium"
        summary = f"Weakly reported by {', '.join(listed)}; treat as suspicious, not as confirmed."
    elif listed:
        verdict, level = "unknown", "low"
        summary = f"Only a weak report from {', '.join(listed)}; not enough to assess."
    elif not_listed and not not_checked:
        verdict, level = "no_listing_found", "unknown"
        summary = f"No listing found at {', '.join(not_listed)}. Absence from a list does not show the indicator is harmless."
    else:
        verdict, level = "unknown", "unknown"
        summary = "Not enough verified threat-intelligence evidence to assess this indicator."
    if conflicting:
        summary += f" Conflict: {', '.join(not_listed)} did not list it."
    if not_checked:
        summary += f" Not checked or unusable: {', '.join(not_checked)}."

    if verdict in ("reported_malicious", "suspicious"):
        confidence = "high" if len(listed) >= 2 and not conflicting else "medium"
    else:
        confidence = "low" if (listed or verdict == "no_listing_found") else "none"
    return RiskAssessment(score=score, level=level, verdict=verdict, confidence=confidence, conflicting=conflicting,
                          summary=summary, contributions=contributions, not_checked=not_checked, considered=considered)
