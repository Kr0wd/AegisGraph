"""Phase 13c: idempotent submissions, the run-status endpoint, stale-run recovery and error propagation.
Database tests need a DISPOSABLE PostgreSQL (see tests/test_rag.py) and skip without one; the request-id tests always run."""

import threading
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import proposals, repo
from app.ingest.submission import parse_submission
from app.main import create_app
from tests.test_agent_graph import PHISH
from tests.test_proposals import STATIC, URL
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)
from tests.test_submissions_api import Env, make

needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")
KEY = "retry-key-0001"


@pytest.fixture
def env(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch, run_stale_minutes=5, run_recovery_interval_s=0, agent_max_concurrent=8)
    with TestClient(app, raise_server_exceptions=False) as client:
        for t in threading.enumerate():  # the one-shot startup recovery must finish before a test plants an old run
            if t.name == "aegis-recover":
                t.join(30)
        e = Env(client, tokens, db)
        e.app = app
        yield e


def submit(env, who="alice", key=KEY, target=PHISH):
    headers = {**env.h(who), **({"Idempotency-Key": key} if key else {})}
    return env.client.post("/api/submissions", json={"target": target}, headers=headers)


def uid(env, who):
    return env.db.execute("SELECT id FROM users WHERE name = %s", (who,)).fetchone()[0]


def pending_run(env, who="alice", key=KEY, age="0 seconds"):
    run = repo.create_investigation(env.db, parse_submission(PHISH), who, uid(env, who), "agent", key)
    env.db.execute("UPDATE investigations SET created_at = now() - %s::interval WHERE id = %s", (age, run))
    return run


# ---------------------------------------------------------------- idempotency
@needs_db
def test_a_repeated_request_returns_the_same_run_and_creates_nothing_new(env):
    first, again = submit(env), submit(env)
    assert first.status_code == again.status_code == 200
    assert first.json()["run_id"] == again.json()["run_id"]
    assert env.count() == 1


@needs_db
def test_without_a_key_every_request_is_a_new_run(env):
    assert submit(env, key=None).status_code == submit(env, key=None).status_code == 200
    assert env.count() == 2


@needs_db
def test_concurrent_requests_with_one_key_start_one_run(env):
    results = []
    threads = [threading.Thread(target=lambda: results.append(submit(env))) for _ in range(4)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert env.count() == 1
    assert {r.status_code for r in results} <= {200, 409} and any(r.status_code == 200 for r in results)
    assert len({r.json()["run_id"] for r in results if r.status_code == 200}) == 1


@needs_db
def test_a_key_cannot_be_reused_for_a_different_target(env):
    assert submit(env).status_code == 200
    other = submit(env, target="https://other.example-bank.test/login")
    assert other.status_code == 422 and "different target" in other.json()["detail"]
    assert env.count() == 1


@needs_db
def test_keys_are_per_user(env):
    a, b = submit(env, "alice"), submit(env, "bob")
    assert a.status_code == b.status_code == 200 and a.json()["run_id"] != b.json()["run_id"]
    assert env.count() == 2


@needs_db
@pytest.mark.parametrize("key", ["short", "has space in it", "x" * 129, "bad/key/chars"])
def test_a_malformed_key_is_422_and_creates_nothing(env, key):
    assert submit(env, key=key).status_code == 422 and env.count() == 0


@needs_db
def test_a_run_still_going_answers_409_with_the_run_id(env):
    run = pending_run(env)
    r = submit(env)
    assert r.status_code == 409 and str(run) in r.json()["detail"] and r.headers["Retry-After"]
    assert r.json()["request_id"] == r.headers["X-Request-ID"] and env.count() == 1


@needs_db
def test_a_failed_run_releases_its_key(env):
    first = submit(env).json()["run_id"]
    env.db.execute("UPDATE investigations SET status = 'failed' WHERE id = %s", (first,))
    again = submit(env)
    assert again.status_code == 200 and again.json()["run_id"] != first


# ---------------------------------------------------------------- stale runs and recovery
@needs_db
def test_a_stale_pending_run_does_not_block_its_key(env):
    lost = pending_run(env, age="10 minutes")  # the timeout in this fixture is 5 minutes
    r = submit(env)
    assert r.status_code == 200 and r.json()["run_id"] != str(lost)
    assert env.db.execute("SELECT status FROM investigations WHERE id = %s", (lost,)).fetchone()[0] == "failed"
    assert env.db.execute("SELECT count(*) FROM audit_log WHERE action = 'agent.recover'").fetchone()[0] == 1


@needs_db
def test_recovery_uses_the_configured_timeout(env):
    old, fresh = pending_run(env, key=None, age="10 minutes"), pending_run(env, key=None, age="1 minute")
    proposals.recover_stale(env.app.state.pg, timedelta(minutes=5))  # the startup thread may already have done it
    states = dict(env.db.execute("SELECT id, status FROM investigations").fetchall())
    assert states[old] == "failed" and states[fresh] == "pending"


@needs_db
def test_the_background_loop_recovers_runs_that_go_stale_while_running(db, monkeypatch):  # noqa: F811
    app, tokens = make(db, monkeypatch, run_stale_minutes=5, run_recovery_interval_s=1)
    with TestClient(app):
        env = Env(None, tokens, db)
        run = pending_run(env, key=None, age="10 minutes")  # went stale after startup recovery had already run
        for _ in range(100):
            if db.execute("SELECT status FROM investigations WHERE id = %s", (run,)).fetchone()[0] == "failed":
                break
            time.sleep(0.1)
        assert db.execute("SELECT status FROM investigations WHERE id = %s", (run,)).fetchone()[0] == "failed"


# ---------------------------------------------------------------- run status
@needs_db
def test_the_owner_reads_a_runs_status(env):
    run = submit(env).json()["run_id"]
    r = env.client.get(f"/api/runs/{run}", headers=env.h("alice"))
    body = r.json()
    assert r.status_code == 200 and body["status"] == "completed" and body["stale"] is False
    assert body["workflow"] == "agent" and body["completed_at"] is not None and "report" not in body


@needs_db
def test_status_reports_pending_and_stale(env):
    fresh, lost = pending_run(env, key=None), pending_run(env, key=None, age="10 minutes")

    def get(run):
        return env.client.get(f"/api/runs/{run}", headers=env.h("alice")).json()

    assert (get(fresh)["status"], get(fresh)["stale"]) == ("pending", False)
    assert (get(lost)["status"], get(lost)["stale"]) == ("pending", True)


@needs_db
def test_status_is_private_and_authenticated(env):
    run = submit(env).json()["run_id"]
    assert env.client.get(f"/api/runs/{run}", headers=env.h("bob")).status_code == 404  # not yours = missing
    assert env.client.get(f"/api/runs/{run}").status_code == 401
    assert env.client.get(f"/api/runs/{run}", headers={"Authorization": f"Bearer {STATIC}"}).status_code == 403
    assert env.client.get("/api/runs/not-a-uuid", headers=env.h("alice")).status_code == 422
    missing = env.client.get("/api/runs/00000000-0000-4000-8000-000000000000", headers=env.h("alice"))
    assert missing.status_code == 404 and missing.json()["request_id"] == missing.headers["X-Request-ID"]


# ---------------------------------------------------------------- error propagation
@needs_db
def test_a_failing_run_names_itself_in_the_error_and_keeps_the_cause_out_of_it(env):
    assert submit(env, key=None).status_code == 200  # builds the real agent

    def boom(*a, **k):
        raise ValueError("secret internal detail")

    env.app.state.agent._graph.invoke = boom
    r = submit(env, key="another-key-01", target="https://second.example-bank.test/x")
    run = env.db.execute("SELECT id FROM investigations WHERE status = 'failed'").fetchone()[0]
    assert r.status_code == 500 and str(run) in r.json()["detail"] and "secret" not in r.text
    assert r.json()["request_id"] == r.headers["X-Request-ID"]
    # the failed run released its key: the same request can be retried
    assert env.db.execute("SELECT count(*) FROM investigations WHERE idempotency_key = 'another-key-01' "
                          "AND status <> 'failed'").fetchone()[0] == 0


# ---------------------------------------------------------------- request ids (no database needed)
def test_every_error_carries_the_request_id_in_body_and_header():
    app = create_app(Settings(_env_file=None, database_path="", postgres_url="", api_keys=STATIC,
                              rate_limit_per_minute=0, ai_rate_limit_per_minute=0))
    with TestClient(app) as client:
        auth = {"Authorization": f"Bearer {STATIC}"}
        for r in (
            client.get("/api/graph"),  # 401 from the middleware
            client.get("/api/nothing", headers=auth),  # 404
            client.post("/api/ingest", json={}, headers=auth),  # 422
            client.get("/api/tokens", headers=auth),  # 503: no database
        ):
            assert r.status_code >= 400
            assert r.json()["request_id"] == r.headers["X-Request-ID"] and r.json()["detail"]
