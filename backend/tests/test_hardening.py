import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
from app.logging_config import JsonFormatter
from app.main import create_app

ORIGIN = "http://localhost:5173"


def make(**kw) -> TestClient:
    return TestClient(create_app(Settings(_env_file=None, **kw)), raise_server_exceptions=False)


# --- configuration ---

def test_settings_cors_parsing_and_validation():
    assert Settings(_env_file=None).cors_origin_list == []
    s = Settings(_env_file=None, cors_origins=f"{ORIGIN}, https://app.example.com")
    assert s.cors_origin_list == [ORIGIN, "https://app.example.com"]
    for bad in ("*", "localhost:5173", "http://x.test/", "http://*.x.test"):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, cors_origins=bad)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, log_level="TRACE")


def test_env_example_is_loadable():
    example = Path(__file__).resolve().parents[1] / ".env.example"
    s = Settings(_env_file=example)
    assert s.cors_origin_list == [] and s.env == "dev"


def test_settings_read_environment(monkeypatch):
    monkeypatch.setenv("AEGIS_CORS_ORIGINS", ORIGIN)
    monkeypatch.setenv("AEGIS_MAX_BODY_BYTES", "123")
    s = Settings(_env_file=None)
    assert s.cors_origin_list == [ORIGIN] and s.max_body_bytes == 123


def test_repo_text_files_have_no_utf8_bom():
    root = Path(__file__).resolve().parents[2]
    skip = {"node_modules", "dist", "__pycache__", ".pytest_cache"}
    bad = [
        str(p.relative_to(root))
        for p in root.rglob("*")
        if p.is_file() and not skip & set(p.parts) and p.suffix in {".py", ".json", ".md", ".txt", ".ini", ".example", ".ts", ".tsx", ".css", ".html"}
        and p.read_bytes()[:3] == b"\xef\xbb\xbf"
    ]
    assert bad == []


# --- CORS ---

def test_cors_allows_only_configured_origins():
    c = make(cors_origins=ORIGIN)
    ok = c.get("/api/health", headers={"Origin": ORIGIN})
    assert ok.headers["access-control-allow-origin"] == ORIGIN
    assert "access-control-allow-credentials" not in ok.headers
    assert "access-control-allow-origin" not in c.get("/api/health", headers={"Origin": "http://evil.test"}).headers
    pre = c.options("/api/ingest", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "POST"})
    assert pre.status_code == 200 and "POST" in pre.headers["access-control-allow-methods"]
    assert "access-control-allow-origin" not in make().get("/api/health", headers={"Origin": ORIGIN}).headers


# --- request handling ---

def test_security_headers_and_server_generated_request_id():
    c = make()
    a = c.get("/api/health", headers={"X-Request-ID": "attacker\nforged"})
    b = c.get("/api/health")
    assert a.headers["x-content-type-options"] == "nosniff" and a.headers["cache-control"] == "no-store"
    assert a.headers["x-request-id"] != "attacker\nforged" and a.headers["x-request-id"] != b.headers["x-request-id"]


def test_oversized_body_rejected_with_413():
    c = make(max_body_bytes=200)
    r = c.post("/api/ingest", json={"indicators": [{"type": "ip", "value": "1.1.1.1"}] * 50})
    assert r.status_code == 413 and r.json() == {"detail": "Request body too large"} and "x-request-id" in r.headers
    assert c.post("/api/ingest", json={"indicators": []}).status_code == 200


def test_validation_errors_do_not_echo_input():
    c = make()
    r = c.post("/api/ingest", json={"indicators": "SECRET-VALUE-123"})
    assert r.status_code == 422 and "SECRET-VALUE-123" not in r.text
    assert r.json()["detail"][0].keys() == {"loc", "msg"}
    r = c.post("/api/investigate", json={"indicators": ["ip:" + "9" * 5000]})
    assert r.status_code == 422 and len(r.text) < 500


def test_input_size_limits():
    c = make()
    too_many = {"indicators": [{"type": "ip", "value": "1.1.1.1"}] * 1001}
    assert c.post("/api/ingest", json=too_many).status_code == 422
    body = c.post("/api/ingest", json={"indicators": [
        {"type": "actor", "value": "A" * 5000},
        {"type": "actor", "value": "ok", "aliases": ["x" * 201]},
        {"type": "domain", "value": "a" * 400 + ".test"},
        {"type": "actor", "value": "fine", "aliases": ["y"]},
    ]}).json()
    assert body["indicators_added"] == 1 and [e["index"] for e in body["indicators_rejected"]] == [0, 1, 2]
    assert all(len(e["error"]) < 200 for e in body["indicators_rejected"])
    assert c.get("/api/indicators/ip:" + "1" * 400).status_code == 422
    rel = {"indicators": [], "relationships": [{"source": "a" * 301, "relation": "uses", "target": "b"}]}
    assert c.post("/api/ingest", json=rel).status_code == 422


# --- logging & error handling ---

def test_request_log_is_structured_and_excludes_query_and_body(caplog):
    caplog.set_level(logging.INFO, logger="aegis")
    make().get("/api/health?token=secret")
    rec = next(r for r in caplog.records if r.getMessage() == "request")
    assert rec.fields["path"] == "/api/health" and rec.fields["status"] == 200 and rec.fields["method"] == "GET"
    assert "secret" not in json.dumps(rec.fields)
    line = json.loads(JsonFormatter().format(rec))
    assert line["level"] == "INFO" and line["request_id"] == rec.fields["request_id"] and "ts" in line


def test_unhandled_error_is_logged_with_traceback_but_not_returned(caplog):
    app = create_app(Settings(_env_file=None))

    @app.get("/boom")
    def boom():
        raise RuntimeError("sk-ant-should-not-leak")

    caplog.set_level(logging.ERROR, logger="aegis")
    r = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert r.status_code == 500 and r.json() == {"detail": "Internal server error"}
    assert "sk-ant" not in r.text and "Traceback" not in r.text and r.headers["x-request-id"] != "-"
    rec = next(r for r in caplog.records if r.getMessage() == "unhandled error")
    assert rec.exc_info and rec.fields["path"] == "/boom"
    assert "RuntimeError" in json.loads(JsonFormatter().format(rec))["exc"]