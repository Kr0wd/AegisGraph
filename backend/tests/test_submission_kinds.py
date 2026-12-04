"""Phase 14b: hash, CVE and actor submissions. Unit (parsing, features, provider request), agent (evidence, risk, gaps)
and API tests. The URLhaus payload answer is the SYNTHETIC fixture app/intel/fixtures/urlhaus_payload_listed.json
(documented shape, not real data). API tests need a DISPOSABLE PostgreSQL (tests/test_rag.py) and skip without one."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.agents.graph import Deps, InvestigationAgent
from app.db.users import AuthUser
from app.features import extract_features
from app.ingest.submission import SubmissionError, hash_algorithm, parse_submission
from app.intel import URLhaus, lookup_all
from app.rag.retrieve import TOPICS, query_for
from tests.test_intel_reliability import KEY, Script, fx
from tests.test_proposals import URL
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)
from tests.test_submissions_api import Env, make

needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")
MD5, SHA1, SHA256 = "a" * 32, "b" * 40, "c" * 64
ALICE = AuthUser(id=uuid4(), name="alice")


# ---------------------------------------------------------------- parsing and normalization
@pytest.mark.parametrize(("raw", "kind", "value"), [
    (MD5.upper(), "hash", MD5), (f"  {SHA1}  ", "hash", SHA1), (SHA256, "hash", SHA256),
    ("cve-2021-44228", "cve", "CVE-2021-44228"), ("CVE-2024-0001", "cve", "CVE-2024-0001"),
    ("CVE-2023-1234567", "cve", "CVE-2023-1234567"),
    ("actor:APT29", "actor", "APT29"), ("Actor: Lazarus   Group ", "actor", "Lazarus Group"),
    ("actor:Storm-0558", "actor", "Storm-0558"), ("ACTOR:O'Brien.team_1", "actor", "O'Brien.team_1"),
])
def test_valid_kinds_are_normalized(raw, kind, value):
    s = parse_submission(raw)
    assert (s.kind, s.value, s.host, s.host_class, s.flags) == (kind, value, "", "not_applicable", ())
    assert s.ssrf_safe and repr(s) and s.log_fields()["kind"] == kind


@pytest.mark.parametrize("raw", [
    "a" * 31, "a" * 33, "a" * 41, "g" * 32, "z" * 64,  # not a hash length, or not hex
    "CVE-2021-123", "CVE-2021-12345678", "CVE-1998-1234", "CVE-3000-1234", "CVE-21-1234", "CVE-2021-12a4",
    "actor:", "actor:   ", "actor:a;b", "actor:<script>", "actor:x\ty", "actor:x\ny", "actor:x\\y", "actor:" + chr(0x202E) + "evil",
    "actor:é", "actor:" + "x" * 65, "actor:-bad", "actor:bad-", "actor:..",
])
def test_malformed_input_is_rejected_without_echoing_it(raw):
    with pytest.raises(SubmissionError) as e:
        parse_submission(raw)
    assert raw.strip()[:12] not in str(e.value) or not raw.strip()[:12].strip()


def test_existing_kinds_are_unchanged():
    assert [parse_submission(v).kind for v in ("example.com", "93.184.216.34", "http://example.com/x", "a@example.com")] == [
        "domain", "ip", "url", "email"]
    with pytest.raises(SubmissionError):
        parse_submission("APT29")  # a bare name is not a host and not an actor: the prefix is required


def test_hash_algorithm_follows_the_length():
    assert [hash_algorithm(v) for v in (MD5, SHA1, SHA256)] == ["md5", "sha1", "sha256"]


# ---------------------------------------------------------------- features
def feats(raw):
    return {i.name: i.value for i in extract_features(parse_submission(raw))}


def test_features_per_kind_are_offline_deterministic_and_have_no_host_measures():
    assert feats(MD5) == {"hash_algorithm": "md5", "hash_length": 32, "hash_is_empty_file": False}
    assert feats("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")["hash_is_empty_file"] is True
    assert feats("cve-2021-44228") == {"cve_year": 2021, "cve_sequence_digits": 5}
    assert feats("actor:Lazarus Group") == {"actor_name_length": 13, "actor_word_count": 2, "actor_has_digits": False}
    assert feats("actor:APT29")["actor_has_digits"] is True
    assert all(i.kind == "observation" for raw in (MD5, "CVE-2021-44228", "actor:APT29") for i in extract_features(parse_submission(raw)))


# ---------------------------------------------------------------- threat intel
def lookup(raw, *responses):
    p = URLhaus(KEY, fetch=(f := Script(*responses)))
    return p.lookup(parse_submission(raw)), f


@pytest.mark.parametrize(("raw", "field"), [(MD5, "md5_hash"), (SHA256, "sha256_hash")])
def test_urlhaus_looks_up_md5_and_sha256_on_the_payload_endpoint(raw, field):
    seen = []
    p = URLhaus(KEY, fetch=lambda *a: (seen.append(a), fx("urlhaus_payload_listed.json"))[1])
    r = p.lookup(parse_submission(raw))
    assert (r.status, r.facts) == ("listed", {"file_type": "exe", "signature": "SyntheticFamily", "url_count": 4})
    host, method, path, _, body = seen[0]
    assert (host, method, path, body) == ("urlhaus-api.abuse.ch", "POST", "/v1/payload/", f"{field}={raw}".encode())


def test_a_hash_unknown_to_urlhaus_is_not_listed_which_is_not_safe():
    r, _ = lookup(MD5, fx("urlhaus_no_results.json"))
    assert (r.status, r.facts) == ("not_listed", {})


def test_sha1_is_unavailable_never_not_listed_and_nothing_is_sent():
    r, f = lookup(SHA1, fx("urlhaus_no_results.json"))
    assert (r.status, r.reason, f.calls) == ("unavailable", "unsupported_kind", 0)


@pytest.mark.parametrize("body", [{"query_status": "invalid_md5"}, {"query_status": "ok"}, {"query_status": "ok", "url_count": "x"}])
def test_a_malformed_payload_answer_is_unavailable(body):
    import json

    r, _ = lookup(MD5, (200, json.dumps(body).encode()))
    assert (r.status, r.reason) == ("unavailable", "bad_response")


@pytest.mark.parametrize("raw", ["CVE-2021-44228", "actor:APT29"])
def test_no_provider_covers_cve_or_actor_and_nothing_is_fabricated(raw):
    p = URLhaus(KEY, fetch=(f := Script(fx("urlhaus_no_results.json"))))
    sub = parse_submission(raw)
    assert lookup_all([p], sub) == [] and p.lookup(sub).reason == "unsupported_kind" and f.calls == 0


# ---------------------------------------------------------------- RAG
@pytest.mark.parametrize(("raw", "word"), [(MD5, "hash"), ("CVE-2021-44228", "CVE"), ("actor:APT29", "actor")])
def test_knowledge_queries_use_fixed_phrases_never_the_submitted_value(raw, word):
    q = query_for(parse_submission(raw))
    assert word in q and raw.lower() not in q.lower() and q in TOPICS.values()


# ---------------------------------------------------------------- agent
def run(raw, *responses):
    p = URLhaus(KEY, fetch=Script(*responses))
    return InvestigationAgent(Deps(providers=[p])).start(raw, ALICE)


def test_a_listed_hash_is_reported_with_provenance_and_drafts_no_host_block():
    r = run(MD5, fx("urlhaus_payload_listed.json"))
    intel = [c.item for c in r.evidence if c.item.kind == "verified_intel"]
    assert {i.source for i in intel} == {"urlhaus"} and any(i.name == "listed" and i.value is True for i in intel)
    assert r.risk.verdict == "reported_malicious" and r.proposals == []  # a proposal targets a public host
    assert r.submission["kind"] == "hash" and r.submission["target"] == MD5
    assert {h.provider: h.origin for h in r.provider_health} == {"urlhaus": "live"}


def test_an_unknown_hash_is_no_listing_found_not_safe():
    r = run(MD5, fx("urlhaus_no_results.json"))
    assert r.risk.verdict == "no_listing_found" and all(c.item.name != "intel_unavailable" for c in r.evidence)


def test_an_unsupported_sha1_is_a_gap_and_never_a_negative_finding():
    r = run(SHA1, fx("urlhaus_no_results.json"))
    assert r.risk.verdict != "no_listing_found" and "urlhaus unavailable: unsupported_kind" in r.gaps
    assert "urlhaus" in r.risk.not_checked


@pytest.mark.parametrize("raw", ["CVE-2021-44228", "actor:Lazarus Group"])
def test_cve_and_actor_runs_carry_features_and_gaps_but_no_verdict_evidence(raw):
    r = run(raw, fx("urlhaus_no_results.json"))
    kinds = {c.item.kind for c in r.evidence}
    assert kinds == {"observation"} and "no threat-intel provider covers this kind of indicator" in r.gaps
    assert r.risk.verdict not in ("reported_malicious", "no_listing_found") and r.proposals == []
    assert r.submission["host_class"] == "not_applicable"


# ---------------------------------------------------------------- API
@pytest.fixture
def env(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch, run_stale_minutes=5)
    with TestClient(app) as client:
        yield Env(client, tokens, db)


@needs_db
@pytest.mark.parametrize(("target", "kind", "stored"), [
    (MD5, "hash", MD5), ("CVE-2021-44228", "cve", "CVE-2021-44228"), ("actor:APT29", "actor", "APT29"),
])
def test_the_api_accepts_each_new_kind_and_stores_the_normalized_target(env, target, kind, stored):
    r = env.client.post("/api/submissions", json={"target": target}, headers=env.h("alice"))
    assert r.status_code == 200
    body = r.json()
    assert body["submission"]["kind"] == kind and body["submission"]["target"] == stored
    row = env.db.execute("SELECT kind, host, host_class, target FROM investigations WHERE id = %s", (body["run_id"],)).fetchone()
    assert row == (kind, "", "not_applicable", stored)
    assert env.client.get(f"/api/runs/{body['run_id']}", headers=env.h("alice")).json()["target"] == stored


@needs_db
@pytest.mark.parametrize("target", ["CVE-1998-1", "actor:<b>", "a" * 33, "actor:"])
def test_the_api_rejects_malformed_new_kinds_and_creates_nothing(env, target):
    r = env.client.post("/api/submissions", json={"target": target}, headers=env.h("alice"))
    assert r.status_code == 422 and target not in r.text and env.count() == 0
