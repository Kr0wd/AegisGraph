"""Phase 14a: provider reliability. Persistent cache, backoff and circuit breaker, mock/cached/live provenance, the local
mock server, health in reports. No real network: providers get a scripted fetch or talk to the loopback mock server.
All response bodies are the SYNTHETIC fixtures in app/intel/fixtures (documented shapes, not real provider data).
Database tests need a DISPOSABLE PostgreSQL (see tests/test_rag.py) and skip without one."""

import json
from pathlib import Path
from uuid import uuid4

import pytest
from psycopg_pool import ConnectionPool
from pydantic import SecretStr, ValidationError

import app.intel as intel_pkg
from app.agents.graph import Deps, InvestigationAgent
from app.config import Settings
from app.db.users import AuthUser
from app.ingest.submission import parse_submission
from app.intel import AbuseIPDB, URLhaus, build_providers
from app.intel.fetch import FetchError
from app.intel.mock_server import mock_fetch, serve
from app.intel.store import PgResultStore
from app.security import RateLimiter
from tests.test_proposals import URL
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)

needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")
FIXTURES = Path(intel_pkg.__file__).parent / "fixtures"
KEY = SecretStr("KEYSENTINEL0123456789")
PAGE, DOMAIN, IP_LISTED, IP_CLEAN = (parse_submission(v) for v in (
    "http://example.com/x", "example.com", "93.184.216.66", "93.184.216.34"))
ALICE = AuthUser(id=uuid4(), name="alice")


def fx(name: str) -> tuple[int, bytes]:
    return 200, (FIXTURES / name).read_bytes()


class Script:
    """A fetch function that plays back responses (an exception is raised); the last one repeats."""

    def __init__(self, *responses):
        self.responses, self.calls = list(responses), 0

    def __call__(self, host, method, path, headers, body=None):
        self.calls += 1
        r = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(r, Exception):
            raise r
        return r


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# ---------------------------------------------------------------- recorded-fixture contract tests
@pytest.mark.parametrize(("cls", "fixture", "sub", "status", "facts"), [
    (URLhaus, "urlhaus_url_listed.json", PAGE, "listed", {"url_status": "online", "threat": "malware_download",
                                                           "spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"}),
    (URLhaus, "urlhaus_host_listed.json", DOMAIN, "listed", {"url_count": 3, "spamhaus_dbl": "not listed",
                                                              "surbl": "not listed"}),
    (URLhaus, "urlhaus_no_results.json", PAGE, "not_listed", {}),
    (AbuseIPDB, "abuseipdb_listed.json", IP_LISTED, "listed", {"abuse_confidence_score": 87, "total_reports": 12,
                                                               "max_age_days": 90}),
    (AbuseIPDB, "abuseipdb_clean.json", IP_CLEAN, "not_listed", {"abuse_confidence_score": 0, "total_reports": 0,
                                                                 "max_age_days": 90}),
])
def test_recorded_responses_parse_to_the_documented_result(cls, fixture, sub, status, facts):
    r = cls(KEY, fetch=Script(fx(fixture))).lookup(sub)
    assert (r.status, r.facts, r.origin) == (status, facts, "live") and r.raw_sha256


@pytest.mark.parametrize(("cls", "sub", "response", "reason"), [
    (URLhaus, PAGE, fx("urlhaus_invalid.json"), "bad_response"),
    (AbuseIPDB, IP_LISTED, fx("abuseipdb_malformed.json"), "bad_response"),
    (URLhaus, PAGE, (200, b"<html>maintenance</html>"), "bad_response"),
    (URLhaus, PAGE, (200, b"[]"), "bad_response"),
    (URLhaus, PAGE, (401, b""), "auth_failed"),
    (AbuseIPDB, IP_LISTED, (429, b""), "rate_limited"),
    (URLhaus, PAGE, (500, b""), "http_error"),
    (URLhaus, PAGE, FetchError("timeout"), "timeout"),
    (AbuseIPDB, IP_LISTED, FetchError("tls_failed"), "tls_failed"),
])
def test_failures_are_unavailable_with_a_fixed_reason_and_never_a_verdict(cls, sub, response, reason):
    r = cls(KEY, fetch=Script(response)).lookup(sub)
    assert (r.status, r.reason, r.facts) == ("unavailable", reason, {})
    assert KEY.get_secret_value() not in repr(r)


# ---------------------------------------------------------------- in-memory cache expiry
def test_a_cached_answer_is_tagged_cached_and_expires():
    clock, fetch = Clock(), Script(fx("urlhaus_no_results.json"))
    p = URLhaus(KEY, fetch=fetch, clock=clock, ttl=60)
    assert p.lookup(PAGE).origin == "live"
    assert p.lookup(PAGE).origin == "cached" and fetch.calls == 1
    clock.now += 61
    assert p.lookup(PAGE).origin == "live" and fetch.calls == 2


def test_ttl_zero_turns_caching_off():
    fetch = Script(fx("urlhaus_no_results.json"))
    p = URLhaus(KEY, fetch=fetch, ttl=0)
    p.lookup(PAGE), p.lookup(PAGE)
    assert fetch.calls == 2


# ---------------------------------------------------------------- backoff and the circuit breaker
def test_the_circuit_opens_after_repeated_failures_and_stops_calling_the_provider():
    clock, fetch = Clock(), Script(FetchError("timeout"))
    p = URLhaus(KEY, fetch=fetch, clock=clock)
    assert [p.lookup(PAGE).reason for _ in range(3)] == ["timeout"] * 3
    r = p.lookup(PAGE)
    assert (r.status, r.reason) == ("unavailable", "circuit_open") and fetch.calls == 3
    h = p.health()
    assert (h["state"], h["consecutive_failures"], h["last_failure"], h["retry_after_s"]) == ("open", 3, "timeout", 30)


def test_a_probe_after_the_backoff_closes_the_circuit_on_success():
    clock, fetch = Clock(), Script(*[FetchError("timeout")] * 3, fx("urlhaus_no_results.json"))
    p = URLhaus(KEY, fetch=fetch, clock=clock)
    for _ in range(3):
        p.lookup(PAGE)
    clock.now += 29
    assert p.lookup(PAGE).reason == "circuit_open"
    clock.now += 2  # the 30 s backoff is over: half open
    assert p.health()["state"] == "half_open"
    assert p.lookup(PAGE).status == "not_listed"
    h = p.health()
    assert (h["state"], h["consecutive_failures"], h["last_success_at"] is not None) == ("closed", 0, True)


def test_a_failed_probe_doubles_the_backoff_up_to_the_cap():
    clock = Clock()
    p = URLhaus(KEY, fetch=Script(FetchError("timeout")), clock=clock)
    for _ in range(3):
        p.lookup(PAGE)
    waits = []
    for _ in range(8):
        waits.append(p.health()["retry_after_s"])
        clock.now += waits[-1] + 1
        assert p.lookup(PAGE).reason == "timeout"  # the probe goes out and fails
    assert waits == [30, 60, 120, 240, 480, 900, 900, 900]  # 30 s doubling, capped at 15 minutes


def test_only_one_probe_is_let_through_while_half_open():
    clock = Clock()
    p = URLhaus(KEY, fetch=Script(FetchError("timeout")), clock=clock)
    for _ in range(3):
        p.lookup(PAGE)
    clock.now += 31
    with p._lock:
        assert p._gate() is False  # this caller is the probe
        assert p._gate() is True  # everyone else waits for its outcome


def test_a_remote_429_opens_the_circuit_at_once_and_backoff_is_provider_specific():
    clock, fetch = Clock(), Script((429, b""))
    p = AbuseIPDB(KEY, fetch=fetch, clock=clock)
    assert p.lookup(IP_LISTED).reason == "rate_limited"
    assert p.lookup(IP_CLEAN).reason == "circuit_open" and fetch.calls == 1
    assert p.health()["retry_after_s"] == 60 and URLhaus.backoff_base_s == 30.0 and AbuseIPDB.breaker_threshold == 2


def test_our_own_rate_limit_does_not_count_as_a_provider_failure():
    p = AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_clean.json")), ttl=0)
    p._limiter = RateLimiter(1)
    p.lookup(IP_CLEAN)
    assert p.lookup(IP_CLEAN).reason == "rate_limited"
    assert p.health()["state"] == "closed" and p.health()["consecutive_failures"] == 0


def test_a_cached_answer_is_served_while_the_circuit_is_open():
    p = URLhaus(KEY, fetch=Script(fx("urlhaus_no_results.json"), FetchError("timeout")), clock=Clock(), ttl=10_000)
    first = p.lookup(PAGE)
    others = [parse_submission(f"http://example.com/{i}") for i in range(3)]
    assert [p.lookup(s).reason for s in others] == ["timeout"] * 3  # trips the breaker
    assert p.health()["state"] == "open"
    again = p.lookup(PAGE)
    assert (again.status, again.origin, again.raw_sha256) == ("not_listed", "cached", first.raw_sha256)


def test_unconfigured_and_unavailable_providers_report_it_in_health():
    assert URLhaus(SecretStr("")).health()["state"] == "unconfigured"
    p = URLhaus(KEY, fetch=Script(FetchError("dns_failed")))
    p.lookup(PAGE)
    h = p.health()
    assert (h["state"], h["last_failure"], h["last_failure_at"] is not None) == ("closed", "dns_failed", True)
    assert KEY.get_secret_value() not in json.dumps(h, default=str)


# ---------------------------------------------------------------- persistent cache
@pytest.fixture
def pool(db):  # noqa: F811
    with ConnectionPool(URL, min_size=1, max_size=2, open=True) as p:
        yield p


@needs_db
def test_a_new_process_reuses_the_persistent_cache_and_tags_it_cached(pool):
    first = AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_listed.json")), store=PgResultStore(pool)).lookup(IP_LISTED)
    restarted = Script(FetchError("timeout"))  # a fresh provider (empty memory) whose network is down
    again = AbuseIPDB(KEY, fetch=restarted, store=PgResultStore(pool)).lookup(IP_LISTED)
    assert first.origin == "live" and restarted.calls == 0
    assert (again.origin, again.status, again.facts, again.raw_sha256, again.retrieved_at) == (
        "cached", "listed", first.facts, first.raw_sha256, first.retrieved_at)


@needs_db
def test_a_persistent_entry_expires(pool, db):  # noqa: F811
    AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_clean.json")), store=PgResultStore(pool)).lookup(IP_CLEAN)
    db.execute("UPDATE intel_cache SET expires_at = now() - interval '1 second'")
    fetch = Script(fx("abuseipdb_clean.json"))
    r = AbuseIPDB(KEY, fetch=fetch, store=PgResultStore(pool)).lookup(IP_CLEAN)
    assert (r.origin, fetch.calls) == ("live", 1)


@needs_db
def test_failures_and_mock_answers_are_never_persisted(pool, db):  # noqa: F811
    AbuseIPDB(KEY, fetch=Script((500, b"")), store=PgResultStore(pool)).lookup(IP_LISTED)
    mock = AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_listed.json")), store=PgResultStore(pool), mock=True)
    result = mock.lookup(IP_LISTED)
    PgResultStore(pool).put("x", result, 60)  # the store itself refuses a mock answer
    assert result.origin == "mock" and db.execute("SELECT count(*) FROM intel_cache").fetchone()[0] == 0


@needs_db
def test_a_corrupt_row_is_a_miss_and_a_broken_store_never_breaks_a_lookup(pool, db):  # noqa: F811
    AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_listed.json")), store=PgResultStore(pool)).lookup(IP_LISTED)
    db.execute("UPDATE intel_cache SET result = '{\"status\": \"listed\", \"facts\": [1]}'")
    fetch = Script(fx("abuseipdb_listed.json"))
    assert AbuseIPDB(KEY, fetch=fetch, store=PgResultStore(pool)).lookup(IP_LISTED).origin == "live" and fetch.calls == 1

    class Broken:
        def get(self, *a):
            raise RuntimeError("database down")

        def put(self, *a):
            raise RuntimeError("database down")

    r = AbuseIPDB(KEY, fetch=Script(fx("abuseipdb_listed.json")), store=Broken()).lookup(IP_LISTED)
    assert (r.status, r.origin) == ("listed", "live")


# ---------------------------------------------------------------- the local mock server
@pytest.fixture(scope="module")
def mock_url():
    server, url = serve()
    yield url
    server.shutdown()


def mock_providers(url, **kw):
    f = mock_fetch(url, **kw)
    return URLhaus(SecretStr("mock"), fetch=f, mock=True), AbuseIPDB(SecretStr("mock"), fetch=f, mock=True)


def test_the_mock_server_serves_both_providers_and_tags_answers_mock(mock_url):
    uh, ab = mock_providers(mock_url)
    listed, clean = uh.lookup(parse_submission("http://malware.example.com/x")), uh.lookup(PAGE)
    assert (listed.status, listed.origin, clean.status) == ("listed", "mock", "not_listed")
    assert ab.lookup(IP_LISTED).facts["abuse_confidence_score"] == 87 and ab.lookup(IP_CLEAN).status == "not_listed"
    assert {e.value for e in listed.to_evidence() if e.name == "intel_origin"} == {"mock"}
    assert ab.lookup(IP_LISTED).origin == "mock"  # a repeat stays "mock", never "cached"


@pytest.mark.parametrize(("sub", "reason"), [
    (parse_submission("93.184.216.99"), "rate_limited"),
    (parse_submission("93.184.216.98"), "http_error"),
    (parse_submission("93.184.216.97"), "bad_response"),
])
def test_the_mock_server_reproduces_provider_failures(mock_url, sub, reason):
    assert mock_providers(mock_url)[1].lookup(sub).reason == reason


def test_the_mock_server_times_out_a_slow_answer_and_refuses_a_missing_key(mock_url):
    slow = mock_providers(mock_url, timeout=0.3)[1].lookup(parse_submission("93.184.216.96"))
    assert slow.reason == "timeout"
    status, _ = mock_fetch(mock_url)("x", "GET", "/api/v2/check?ipAddress=93.184.216.34", {})
    assert status == 401


def test_mock_mode_is_loopback_only_and_refused_in_production():
    assert Settings(_env_file=None, intel_mock_url="http://127.0.0.1:8099").intel_mock_url
    for bad in ("https://api.abuseipdb.com", "http://10.0.0.5:8099", "http://127.0.0.1.evil.test"):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, intel_mock_url=bad)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="prod", api_keys="k" * 20, intel_mock_url="http://127.0.0.1:8099")


def test_build_providers_uses_the_mock_only_when_asked(mock_url):
    live = build_providers(Settings(_env_file=None))
    assert {p.health()["mode"] for p in live} == {"live"} and {p.health()["state"] for p in live} == {"unconfigured"}
    mocked = build_providers(Settings(_env_file=None, intel_mock_url=mock_url))
    assert {p.health()["mode"] for p in mocked} == {"mock"} and {p.health()["state"] for p in mocked} == {"closed"}


# ---------------------------------------------------------------- reports
def test_a_report_says_where_each_answer_came_from_and_how_each_provider_is(mock_url):
    r = InvestigationAgent(Deps(providers=list(mock_providers(mock_url)))).start("93.184.216.66", ALICE)
    health = {h.provider: h for h in r.provider_health}
    assert (health["abuseipdb"].origin, health["abuseipdb"].mode, health["abuseipdb"].state) == ("mock", "mock", "closed")
    assert health["abuseipdb"].reason is None
    origins = {c.item.source: c.item.value for c in r.evidence if c.item.name == "intel_origin"}
    assert origins["abuseipdb"] == "mock"
    assert all(c.item.kind == "observation" for c in r.evidence if c.item.name == "intel_origin")  # never intel itself
    assert any(c.item.kind == "verified_intel" and c.item.name == "listed" and c.item.value for c in r.evidence)


def test_a_report_names_an_unavailable_provider_and_its_failure():
    broken = AbuseIPDB(KEY, fetch=Script(FetchError("timeout")))
    r = InvestigationAgent(Deps(providers=[broken])).start("93.184.216.66", ALICE)
    (h,) = r.provider_health
    assert (h.provider, h.origin, h.reason, h.last_failure, h.consecutive_failures) == ("abuseipdb", None, "timeout", "timeout", 1)
    assert "abuseipdb unavailable: timeout" in r.gaps and r.risk.verdict != "reported_malicious"
    assert KEY.get_secret_value() not in r.model_dump_json()
