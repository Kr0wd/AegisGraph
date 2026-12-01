"""Phase 13b: token expiry, rotation, sign-out revocation, the admin role, and isolation between users.
Needs a DISPOSABLE PostgreSQL database (AEGIS_TEST_POSTGRES_URL, see tests/test_rag.py); skips without one."""

import logging

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import users
from app.main import create_app
from tests.test_proposals import STATIC, URL, user
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)

needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")
SEED = {"indicators": [{"type": "ip", "value": "203.0.113.7"}]}


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def app_env(db, tmp_path):  # noqa: F811
    cfg = Settings(_env_file=None, database_path=str(tmp_path / "g.db"), postgres_url=URL, api_keys=STATIC,
                   rate_limit_per_minute=0, ai_rate_limit_per_minute=0)
    ids = {n: user(db, n).id for n in ("alice", "bob")}
    with TestClient(create_app(cfg), raise_server_exceptions=False) as client:
        yield client, db, ids


def test_setting_defaults_to_a_finite_lifetime():
    assert Settings(_env_file=None).token_ttl_days == 90


# ---------------------------------------------------------------- expiry
@needs_db
def test_a_token_stops_working_when_it_expires(app_env):
    client, conn, ids = app_env
    token = users.issue_token(conn, ids["alice"], "t", ttl_days=30)
    assert client.get("/api/tokens", headers=bearer(token)).status_code == 200
    conn.execute("UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE token_sha256 = %s",
               (users.hash_token(token),))
    assert client.get("/api/tokens", headers=bearer(token)).status_code == 401


@needs_db
def test_ttl_sets_the_expiry_and_zero_means_never(app_env):
    _, conn, ids = app_env
    short, forever = users.issue_token(conn, ids["alice"], "a", 1), users.issue_token(conn, ids["alice"], "b", 0)
    rows = {r[0]: r[1] for r in conn.execute("SELECT label, expires_at FROM api_tokens")}
    assert rows["a"] is not None and rows["b"] is None
    assert users.authenticate(conn, short) and users.authenticate(conn, forever)


# ---------------------------------------------------------------- rotation
@needs_db
def test_rotation_replaces_the_token_and_keeps_the_label(app_env, caplog):
    client, conn, ids = app_env
    old = users.issue_token(conn, ids["alice"], "laptop", 30)
    other = users.issue_token(conn, ids["alice"], "phone", 30)
    with caplog.at_level(logging.DEBUG):
        res = client.post("/api/tokens/rotate", headers=bearer(old))
    assert res.status_code == 200
    new = res.json()["token"]
    assert new != old and new.startswith("aeg_") and res.json()["expires_at"] is not None
    assert client.get("/api/tokens", headers=bearer(old)).status_code == 401  # the old token is dead at once
    assert client.get("/api/tokens", headers=bearer(new)).status_code == 200
    assert client.get("/api/tokens", headers=bearer(other)).status_code == 200  # other devices are untouched
    labels = {t["id"]: t["label"] for t in client.get("/api/tokens", headers=bearer(new)).json()}
    assert labels[res.json()["id"]] == "laptop"
    assert client.post("/api/tokens/rotate", headers=bearer(old)).status_code == 401  # cannot rotate a dead token
    audit = " ".join(str(r) for r in conn.execute("SELECT * FROM audit_log WHERE action = 'token.rotate'"))
    assert "token.rotate" in audit
    for secret in (old, new, other):
        assert secret not in caplog.text and secret not in audit  # raw tokens are never logged or audited


@needs_db
def test_a_shared_key_cannot_rotate_or_sign_out(app_env):
    client, _, _ = app_env
    assert client.post("/api/tokens/rotate", headers=bearer(STATIC)).status_code == 403
    assert client.delete("/api/tokens/current", headers=bearer(STATIC)).status_code == 403
    assert client.post("/api/tokens/rotate").status_code == 401


@needs_db
def test_rotating_one_users_token_never_touches_another_users(app_env):
    client, conn, ids = app_env
    a, b = users.issue_token(conn, ids["alice"], "t", 30), users.issue_token(conn, ids["bob"], "t", 30)
    new_a = client.post("/api/tokens/rotate", headers=bearer(a)).json()["token"]
    assert users.authenticate(conn, b) is not None
    assert len(client.get("/api/tokens", headers=bearer(b)).json()) == 1  # bob sees only his own token
    assert users.authenticate(conn, new_a).name == "alice"


# ---------------------------------------------------------------- sign-out
@needs_db
def test_sign_out_revokes_the_token_on_the_server(app_env):
    client, conn, ids = app_env
    mine, other = users.issue_token(conn, ids["alice"], "a", 30), users.issue_token(conn, ids["alice"], "b", 30)
    assert client.delete("/api/tokens/current", headers=bearer(mine)).status_code == 204
    assert client.get("/api/tokens", headers=bearer(mine)).status_code == 401
    assert client.delete("/api/tokens/current", headers=bearer(mine)).status_code == 401
    assert client.get("/api/tokens", headers=bearer(other)).status_code == 200  # only the presented token dies
    assert conn.execute("SELECT count(*) FROM audit_log WHERE action = 'token.revoke'").fetchone()[0] == 1


@needs_db
def test_signing_out_does_not_revoke_another_users_token(app_env):
    client, conn, ids = app_env
    a, b = users.issue_token(conn, ids["alice"], "t", 30), users.issue_token(conn, ids["bob"], "t", 30)
    client.delete("/api/tokens/current", headers=bearer(a))
    assert users.authenticate(conn, b) is not None


# ---------------------------------------------------------------- admin role
@needs_db
def test_ingest_needs_admin_for_a_user_token_but_not_for_a_shared_key(app_env):
    client, conn, ids = app_env
    alice = users.issue_token(conn, ids["alice"], "t", 30)
    assert client.post("/api/ingest", json=SEED, headers=bearer(alice)).status_code == 403
    assert client.post("/api/ingest", json=SEED).status_code == 401
    assert client.post("/api/ingest", json=SEED, headers=bearer("aeg_" + "x" * 43)).status_code == 401
    assert client.post("/api/ingest", json=SEED, headers=bearer(STATIC)).status_code == 200  # legacy flow kept
    assert users.set_admin(conn, "alice", True)
    assert client.post("/api/ingest", json=SEED, headers=bearer(alice)).status_code == 200  # no new token needed
    assert users.set_admin(conn, "alice", False)
    assert client.post("/api/ingest", json=SEED, headers=bearer(alice)).status_code == 403
    assert client.get("/api/graph", headers=bearer(alice)).status_code == 200  # reads stay open to every user


@needs_db
def test_an_admins_ingest_lands_only_in_their_own_graph(app_env):
    client, conn, ids = app_env
    alice, bob = users.issue_token(conn, ids["alice"], "t", 30), users.issue_token(conn, ids["bob"], "t", 30)
    users.set_admin(conn, "alice", True)
    assert client.post("/api/ingest", json=SEED, headers=bearer(alice)).json()["indicators_added"] == 1
    assert client.get("/api/graph", headers=bearer(bob)).json()["nodes"] == []
    assert client.post("/api/ingest", json=SEED, headers=bearer(bob)).status_code == 403
    assert client.get("/api/graph", headers=bearer(STATIC)).json()["nodes"] == []  # nor in the shared graph


@needs_db
def test_cli_issues_expiring_tokens_and_manages_admins(app_env, capsys, monkeypatch):
    _, conn, _ = app_env
    monkeypatch.setenv("AEGIS_POSTGRES_URL", URL)
    assert users.main(["add", "carol", "--ttl-days", "7"]) == 0
    assert "expires in 7 days" in capsys.readouterr().out
    assert users.main(["admin", "carol"]) == 0 and users.main(["admin", "nobody"]) == 1
    assert conn.execute("SELECT is_admin FROM users WHERE name = 'carol'").fetchone()[0] is True
    assert users.main(["admin", "carol", "--off"]) == 0
    assert conn.execute("SELECT is_admin FROM users WHERE name = 'carol'").fetchone()[0] is False
    assert users.main(["tokens", "carol"]) == 0 and "live" in capsys.readouterr().out
