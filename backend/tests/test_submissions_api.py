"""POST /api/submissions (phase 11a): auth, ownership, validation, limits, persistence and retrieval over real
PostgreSQL. The agent is built lazily by the app itself; only the embedder (no model download) is replaced."""

import threading

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import users
from app.main import create_app
from tests.test_agent_graph import PHISH
from tests.test_proposals import STATIC, URL, user
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)

pytestmark = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")


class BrokenEmbedder:
    name = "broken"

    def embed_query(self, text):
        raise RuntimeError("model not available")


class Env:
    def __init__(self, client, tokens, conn):
        self.client, self.tokens, self.db = client, tokens, conn

    def h(self, who):
        return {"Authorization": f"Bearer {self.tokens[who]}"}

    def post(self, who, target=PHISH):
        return self.client.post("/api/submissions", json={"target": target}, headers=self.h(who))

    def count(self):
        return self.db.execute("SELECT count(*) FROM investigations").fetchone()[0]


def make(db, monkeypatch, **cfg):  # noqa: F811
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)  # tests never call Claude
    monkeypatch.setattr("app.api.deps.FastEmbedder", BrokenEmbedder)
    tokens = {n: users.issue_token(db, user(db, n).id, "t") for n in ("alice", "bob")}
    cfg = {"rate_limit_per_minute": 0, "ai_rate_limit_per_minute": 0, **cfg}
    settings = Settings(_env_file=None, database_path="", postgres_url=URL, api_keys=STATIC, **cfg)
    return create_app(settings), tokens


@pytest.fixture
def env(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch)
    with TestClient(app) as client:
        yield Env(client, tokens, db)


def test_requires_a_per_user_token_and_a_shared_key_is_forbidden(env):
    url, body = "/api/submissions", {"target": PHISH}
    assert env.client.post(url, json=body).status_code == 401
    assert env.client.post(url, json=body, headers={"Authorization": "Bearer " + "x" * 24}).status_code == 401
    shared = {"Authorization": f"Bearer {STATIC}"}
    assert env.client.post(url, json=body, headers=shared).status_code == 403
    assert env.client.post(url, json={}, headers=shared).status_code == 403  # identity is checked before the body
    assert env.count() == 0


@pytest.mark.parametrize("body", [{}, {"target": ""}, {"target": 5}, {"target": "x" * 2049}, {"target": "ftp://a.test"},
                                  {"target": "not a target"}])
def test_invalid_input_is_422_and_creates_nothing(env, body):
    r = env.client.post("/api/submissions", json=body, headers=env.h("alice"))
    assert r.status_code == 422 and "ftp" not in r.text
    assert env.count() == 0


def test_a_run_is_stored_as_the_agent_workflow_and_readable_only_by_its_owner(env):
    r = env.post("alice")
    assert r.status_code == 200
    rep = r.json()
    assert rep["status"] == "completed" and rep["risk"]["verdict"] == "unknown"  # no provider key: never "safe"
    gaps = " ".join(rep["gaps"])
    assert "knowledge retrieval failed: RuntimeError" in gaps and "no LLM configured" in gaps and rep["narrative"] is None
    assert env.count() == 1
    assert env.db.execute("SELECT workflow, status FROM investigations").fetchone() == ("agent", "completed")

    got = env.client.get(f"/api/investigations/{rep['run_id']}", headers=env.h("alice"))
    assert got.status_code == 200 and got.json()["report"]["run_id"] == rep["run_id"]
    assert got.json()["workflow"] == "agent" and got.json()["verdict"] == "unknown"
    listed = env.client.get("/api/investigations", headers=env.h("alice")).json()
    assert [(i["id"], i["workflow"], i["status"], i["verdict"]) for i in listed] == [(rep["run_id"], "agent", "completed", "unknown")]

    assert env.client.get(f"/api/investigations/{rep['run_id']}", headers=env.h("bob")).status_code == 404
    assert env.client.get("/api/investigations", headers=env.h("bob")).json() == []


def test_the_agent_is_built_lazily_and_once(env):
    assert env.client.app.state.agent is None
    assert env.post("alice").status_code == 200
    first = env.client.app.state.agent
    assert first is not None
    assert env.post("bob").status_code == 200
    assert env.client.app.state.agent is first


def test_the_ai_rate_limit_applies_per_user(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch, ai_rate_limit_per_minute=1)
    with TestClient(app) as client:
        e = Env(client, tokens, db)
        assert e.post("alice").status_code == 200
        second = e.post("alice")
        assert second.status_code == 429 and "Retry-After" in second.headers
        assert e.post("bob").status_code == 200  # another user has their own budget
        assert e.count() == 2


class SlowAgent:
    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()

    def start(self, raw, user, idempotency_key=None):
        self.entered.set()
        assert self.release.wait(10)
        raise RuntimeError("boom")  # a failing run must still free its slot


def test_concurrent_runs_are_capped_with_503_and_a_failed_run_frees_its_slot(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch, agent_max_concurrent=1)
    with TestClient(app, raise_server_exceptions=False) as client:
        e = Env(client, tokens, db)
        slow = app.state.agent = SlowAgent()
        first = {}
        t = threading.Thread(target=lambda: first.update(r=e.post("alice")))
        t.start()
        assert slow.entered.wait(10)
        busy = e.post("bob")
        assert busy.status_code == 503 and busy.headers["Retry-After"]
        slow.release.set()
        t.join(10)
        assert first["r"].status_code == 500 and "boom" not in first["r"].text
        app.state.agent = None  # back to the real, lazily built agent
        assert e.post("bob").status_code == 200
