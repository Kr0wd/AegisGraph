"""Phase 14c: evidence deduplication, provenance, excerpts, the prompt limit and freshness. Offline and synthetic."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

import app.agents.graph as graph_module
from app.agents.graph import MAX_PROMPT_EVIDENCE
from app.evidence import EXCERPT_MAX, EvidenceItem, bounded_excerpt, dedupe, freshness, text_excerpt
from app.intel.base import IntelResult
from app.rag.retrieve import passage_evidence
from tests.test_agent_graph import ALICE, PHISH, FakeLLM, FakeProvider, agent, answer, hit

NOW = datetime(2026, 12, 2, tzinfo=UTC)
LISTED = {"threat": "malware"}


def item(**kw):
    base = {"kind": "verified_intel", "name": "listed", "value": True, "source": "urlhaus", "version": "t1"}
    return EvidenceItem(**{**base, **kw})


def prompt(llm):
    return json.loads(llm.calls[0]["messages"][0]["content"])


# ---- deduplication -------------------------------------------------------------------------------------------------
def test_fingerprint_ignores_times_but_not_kind_value_or_value_type():
    a = item(retrieved_at=NOW)
    assert a.fingerprint == item(retrieved_at=NOW - timedelta(days=9), origin="cached").fingerprint
    assert len({a.fingerprint, item(kind="observation").fingerprint, item(value=False).fingerprint,
                item(value=1).fingerprint, item(source="abuseipdb").fingerprint}) == 5


def test_dedupe_keeps_the_first_and_counts_the_rest():
    first, again = item(retrieved_at=NOW), item(retrieved_at=NOW - timedelta(days=1))
    d = dedupe([first, again.model_dump(), item(value=False)])
    assert d.items[0] is first and len(d.items) == 2 and d.duplicates == 1 and d.malformed == 0


def test_same_text_of_a_different_kind_is_never_merged():
    assert len(dedupe([item(kind="knowledge", value="x"), item(kind="llm_inference", value="x")]).items) == 2


def test_a_repeated_passage_is_one_citable_item_and_reported():
    p = hit()
    r = agent(knowledge=lambda q: [p, p])[0].start(PHISH, ALICE)
    assert r.evidence_summary.duplicates_merged >= 1
    assert len({c.item.fingerprint for c in r.evidence}) == len(r.evidence)


# ---- malformed evidence --------------------------------------------------------------------------------------------
def test_malformed_entries_are_dropped_and_counted_never_crash():
    d = dedupe([item(), None, "x", {"kind": "nope"}, {**item().model_dump(), "excerpt": "e"}])
    assert len(d.items) == 1 and d.malformed == 4


@pytest.mark.parametrize("bad", [
    {"excerpt": "text"},  # excerpt without its hash
    {"excerpt_sha256": "0" * 64},  # hash without its excerpt
    {"excerpt": "x" * (EXCERPT_MAX + 1), "excerpt_sha256": "0" * 64},
    {"excerpt": "x", "excerpt_sha256": "XYZ"},
    {"retrieved_at": datetime(2026, 1, 1)},  # naive time: ambiguous, rejected
])
def test_invalid_provenance_is_rejected(bad):
    with pytest.raises(ValidationError):
        item(**bad)


# ---- provenance and excerpts ---------------------------------------------------------------------------------------
def test_provider_evidence_carries_provider_origin_time_and_a_hashed_excerpt():
    sha = "a" * 64
    r = IntelResult("urlhaus", "t1", "listed", facts=LISTED, raw_sha256=sha, retrieved_at=NOW, origin="cached",
                    raw_excerpt=bounded_excerpt(b'{"query_status": "ok"}\x00\n' + b"x" * 2000))
    items = {i.name: i for i in r.to_evidence()}
    listed = items["listed"]
    assert listed.provider == "urlhaus" and listed.origin == "cached" and listed.retrieved_at == NOW
    assert listed.excerpt_sha256 == sha and len(listed.excerpt) == EXCERPT_MAX and "\x00" not in listed.excerpt
    assert listed.observed_at is None  # providers did not report one: never invented
    assert items["intel_origin"].kind == "observation" and items["threat"].kind == "verified_intel"


def test_unavailable_lookup_is_an_observation_with_provenance():
    (e,) = IntelResult("urlhaus", "t1", "unavailable", reason="timeout", retrieved_at=NOW).to_evidence()
    assert e.kind == "observation" and e.provider == "urlhaus" and e.retrieved_at == NOW and e.excerpt is None


def test_a_corrupt_cached_hash_drops_the_excerpt_instead_of_failing():
    r = IntelResult("urlhaus", "t1", "listed", raw_sha256="not-a-hash", raw_excerpt="abc", origin="cached")
    assert next(i for i in r.to_evidence() if i.name == "listed").excerpt is None


def test_passage_excerpt_is_bounded_and_hashes_the_whole_text():
    e = passage_evidence(hit(text="y" * 5000))
    assert e.kind == "knowledge" and e.origin == "local" and len(e.excerpt) == EXCERPT_MAX
    assert e.excerpt_sha256 == text_excerpt("y" * 5000)["excerpt_sha256"]


# ---- freshness -----------------------------------------------------------------------------------------------------
def test_freshness_uses_observation_time_before_retrieval_time():
    assert freshness(item(), NOW) == "undated"
    assert freshness(item(retrieved_at=NOW - timedelta(days=1)), NOW) == "fresh"
    assert freshness(item(retrieved_at=NOW - timedelta(days=8)), NOW) == "stale"
    assert freshness(item(retrieved_at=NOW, observed_at=NOW - timedelta(days=30)), NOW) == "stale"


def test_old_intel_is_marked_stale_and_reported(monkeypatch):
    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2027, 6, 1, tzinfo=UTC)

    monkeypatch.setattr(graph_module, "datetime", Later)
    r = agent(providers=[FakeProvider(status="listed", facts=LISTED)])[0].start(PHISH, ALICE)
    assert r.evidence_summary.stale > 0 and any("older than" in g for g in r.gaps)
    assert {c.freshness for c in r.evidence if c.item.provider == "urlhaus"} == {"stale"}
    assert all(c.freshness == "undated" for c in r.evidence if c.item.kind == "llm_inference")


def test_recent_intel_is_fresh_and_raises_no_warning():
    r = agent(providers=[FakeProvider(status="listed", facts=LISTED)])[0].start(PHISH, ALICE)
    assert r.evidence_summary.stale == 0 and not any("older than" in g for g in r.gaps)


# ---- prompt limit --------------------------------------------------------------------------------------------------
def test_evidence_over_the_prompt_limit_is_reported_and_the_model_is_told():
    llm = FakeLLM(answer(cites=["E1", f"E{MAX_PROMPT_EVIDENCE + 5}"]))
    many = FakeProvider(status="listed", facts={f"fact_{i}": i for i in range(80)})
    r = agent(llm=llm, providers=[many])[0].start(PHISH, ALICE)
    s, sent = r.evidence_summary, prompt(llm)
    assert s.truncated and s.prompt_limit == MAX_PROMPT_EVIDENCE and s.prompt_omitted > 0
    assert len(sent["evidence"]) == MAX_PROMPT_EVIDENCE and sent["evidence_omitted"] == s.prompt_omitted
    assert any("truncated" in g and str(s.prompt_omitted) in g for g in r.gaps)
    assert r.narrative.cited_evidence == ["E1"]  # E65 was never shown to the model, so that citation is dropped
    assert len(r.evidence) == s.unique  # the report itself keeps everything


def test_evidence_within_the_limit_is_not_flagged():
    llm = FakeLLM(answer())
    r = agent(llm=llm)[0].start(PHISH, ALICE)
    assert not r.evidence_summary.truncated and prompt(llm)["evidence_omitted"] == 0
    assert not any("truncated" in g for g in r.gaps)


def test_the_prompt_never_carries_excerpts():
    llm = FakeLLM(answer())
    agent(llm=llm, providers=[FakeProvider(status="listed", facts=LISTED)])[0].start(PHISH, ALICE)
    assert "excerpt" not in llm.calls[0]["messages"][0]["content"]
    assert {e["freshness"] for e in prompt(llm)["evidence"]} <= {"fresh", "stale", "undated"}


# ---- separation of kinds -------------------------------------------------------------------------------------------
def test_kinds_stay_separate_in_the_summary():
    r = agent(providers=[FakeProvider(status="listed", facts=LISTED)])[0].start(PHISH, ALICE)
    by = r.evidence_summary.by_kind
    assert by["llm_inference"] == 1 and by["verified_intel"] > 0 and sum(by.values()) == r.evidence_summary.unique
