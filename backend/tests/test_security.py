import json
import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
from app.main import create_app
from app.security import RateLimiter

KEY = "test-key-aaaaaaaaaaaa"
KEY2 = "test-key-bbbbbbbbbbbb"
AUTH = {"Authorization": f"Bearer {KEY}"}


def make(**kw) -> TestClient:
    kw.setdefault("database_path", "")
    return TestClient(create_app(Settings(_env_file=None, **kw)), raise_server_exceptions=False)


# --- configuration ---

def test_key_settings_are_validated_and_secret():
    with pytest.raises(ValidationError, match="at least 16"):
        Settings(_env_file=None, api_keys="short")
    with pytest.raises(ValidationError, match="AEGIS_API_KEYS must be set"):
        Settings(_env_file=None, env="prod")
    s = Settings(_env_file=None, env="prod", api_keys=f" {KEY} , {KEY2} ")
    assert s.api_key_list == [KEY, KEY2]
    assert KEY not in repr(s) and KEY not in str(s.model_dump())
    with pytest.raises(ValidationError):
        Settings(_env_file=None, rate_limit_per_minute=-1)


def test_keys_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEYS", KEY)
    assert Settings(_env_file=None).api_key_list == [KEY]


# --- authentication ---

def test_auth_disabled_by_default_but_warns(caplog):
    caplog.set_level(logging.WARNING, logger="aegis")
    c = make()
    assert c.get("/api/graph").status_code == 200
    assert any("authentication is disabled" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("headers", [
    {}, {"Authorization": "Bearer wrong-key-000000000"}, {"Authorization": "Bearer"}, {"Authorization": "Bearer "},
    {"Authorization": f"Basic {KEY}"}, {"Authorization": KEY}, {"Authorization": f"Bearer {KEY}x"},
    {"Authorization": f"Bearer {KEY[:-1]}"}, {"X-API-Key": KEY},
])
def test_protected_endpoints_reject_missing_or_bad_credentials(headers):
    c = make(api_keys=KEY)
    for method, path in [("get", "/api/graph"), ("get", "/api/indicators/ip:1.1.1.1"),
                         ("post", "/api/ingest"), ("post", "/api/investigate")]:
        r = getattr(c, method)(path, headers=headers)
        assert r.status_code == 401, (method, path)
        assert r.json() == {"detail": "Invalid or missing API key"} and r.headers["www-authenticate"] == "Bearer"


def test_valid_keys_are_accepted_including_rotation():
    c = make(api_keys=f"{KEY},{KEY2}")
    assert c.get("/api/graph", headers=AUTH).status_code == 200
    assert c.get("/api/graph", headers={"Authorization": f"bearer {KEY2}"}).status_code == 200  # scheme is case-insensitive
    assert c.post("/api/ingest", json={"indicators": []}, headers=AUTH).status_code == 200


def test_health_stays_public():
    r = make(api_keys=KEY).get("/api/health")
    assert r.status_code == 200 and set(r.json()) == {"status", "app", "env"}


def test_unauthenticated_requests_are_rejected_before_the_body_is_parsed():
    r = make(api_keys=KEY).post("/api/ingest", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 401  # not 422


def test_keys_never_appear_in_logs_or_responses(caplog):
    caplog.set_level(logging.DEBUG)
    c = make(api_keys=KEY)
    r1 = c.get("/api/graph", headers=AUTH)
    r2 = c.get("/api/graph", headers={"Authorization": "Bearer attacker-guess-0000"})
    assert KEY not in r1.text + r2.text and "attacker-guess" not in r2.text
    logged = " ".join(r.getMessage() + json.dumps(getattr(r, "fields", {})) for r in caplog.records)
    assert KEY not in logged and "attacker-guess" not in logged


# --- rate limiting ---

def test_rate_limiter_window_and_isolation():
    now = [0.0]
    rl = RateLimiter(2, window=60, clock=lambda: now[0])
    assert rl.check("a") == 0 and rl.check("a") == 0
    assert rl.check("a") == pytest.approx(60)  # blocked until the oldest hit leaves the window
    assert rl.check("b") == 0  # other clients are independent
    now[0] = 59
    assert rl.check("a") == pytest.approx(1)
    now[0] = 60.5
    assert rl.check("a") == 0  # window slid
    assert RateLimiter(0).check("x") == 0  # 0 disables


def test_rate_limiter_forgets_idle_clients():
    now = [0.0]
    rl = RateLimiter(1, window=10, clock=lambda: now[0])
    for i in range(10_001):
        rl.check(f"c{i}")
    now[0] = 100
    rl.check("fresh")
    assert len(rl._hits) < 10  # idle clients were dropped, memory is bounded


def test_ai_endpoint_is_limited_per_key_and_other_endpoints_are_not():
    c = make(api_keys=f"{KEY},{KEY2}", ai_rate_limit_per_minute=2)
    body = {"indicators": ["ip:203.0.113.7"]}  # unknown to the graph: answered without any model call
    assert [c.post("/api/investigate", json=body, headers=AUTH).status_code for _ in range(2)] == [200, 200]
    r = c.post("/api/investigate", json=body, headers=AUTH)
    assert r.status_code == 429 and 1 <= int(r.headers["retry-after"]) <= 60
    assert "Retry in" in r.json()["detail"] and "x-request-id" in r.headers
    assert c.post("/api/investigate", json=body, headers={"Authorization": f"Bearer {KEY2}"}).status_code == 200
    assert c.get("/api/graph", headers=AUTH).status_code == 200  # only the AI endpoint is limited
    assert c.get("/api/health").status_code == 200


def test_general_limit_per_ip_applies_before_authentication_and_exempts_health():
    c = make(api_keys=KEY, rate_limit_per_minute=3)
    assert [c.get("/api/graph", headers={"Authorization": "Bearer guess-guess-guess-1"}).status_code for _ in range(3)] == [401] * 3
    r = c.get("/api/graph", headers=AUTH)  # even a valid key is throttled once the IP is over its budget
    assert r.status_code == 429 and "retry-after" in r.headers
    assert all(c.get("/api/health").status_code == 200 for _ in range(10))


def test_limits_can_be_disabled():
    c = make(rate_limit_per_minute=0, ai_rate_limit_per_minute=0)
    assert all(c.post("/api/investigate", json={"indicators": ["ip:1.1.1.1"]}).status_code == 200 for _ in range(15))