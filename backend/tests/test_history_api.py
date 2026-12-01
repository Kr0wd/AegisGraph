"""Per-user tokens, ownership isolation, persistence and error handling of the investigation history API.

Most tests need a DISPOSABLE PostgreSQL database named *_test (see tests/test_db_audit.py); they skip without
AEGIS_TEST_POSTGRES_URL. The tests in the last section need no database and always run."""

import json
import os
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.agents.llm import LLMError
from app.api.deps import get_llm
from app.config import Settings
from app.db import repo, users
from app.db.migrate import migrate
from app.main import create_app
from tests.test_agents import ScriptedLLM, final

URL = os.environ.get("AEGIS_TEST_POSTGRES_URL", "")
needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test database")
RESET = "DROP SCHEMA public CASCADE; CREATE SCHEMA public"
IP = "ip:203.0.113.7"
STATIC_KEY = "s" * 24


def settings(**kw) -> Settings:
    base = {"_env_file": None, "database_path": "", "rate_limit_per_minute": 0, "ai_rate_limit_per_minute": 0}
    return Settings(**{**base, **kw})


def ai(severity="high"):
    return final(json.dumps({"severity": severity, "summary": "s", "rationale": "r", "cited_evidence": ["E1"]}))


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class Env:
    """A migrated disposable database, two users with tokens, and an app wired to it."""

    def __init__(self, conn, client):
        self.conn, self.client = conn, client
        self.alice = self.new_user("alice")
        users.set_admin(conn, "alice", True)  # alice seeds the graph in the fixture
        self.bob = self.new_user("bob")

    def new_user(self, name):
        uid = users.create_user(self.conn, name)
        return uid, users.issue_token(self.conn, uid, "test")

    def investigate(self, token, target=IP, workflow="report"):
        body = {"workflow": workflow, "indicators": [target]}
        return self.client.post("/api/investigate", json=body, headers=bearer(token))


@pytest.fixture
def env():
    if not URL:
        pytest.skip("no test database")
    with psycopg.connect(URL, autocommit=True) as conn:
        if not conn.execute("SELECT current_database()").fetchone()[0].endswith("_test"):
            raise RuntimeError("refusing to reset a database whose name does not end in _test")
        conn.execute(RESET)
        migrate(conn)
        app = create_app(settings(postgres_url=URL, api_keys=STATIC_KEY))
        app.dependency_overrides[get_llm] = lambda: ScriptedLLM(ai())
        with TestClient(app, raise_server_exceptions=False) as client:
            e = Env(conn, client)
            seed = {"indicators": [{"type": "ip", "value": "203.0.113.7"}]}
            assert client.post("/api/ingest", json=seed, headers=bearer(e.alice[1])).status_code == 200
            yield e
        conn.execute(RESET)


# ---------------------------------------------------------------- tokens
@needs_db
def test_only_the_hash_is_stored(env):
    _, token = env.alice
    dump = " ".join(r[0] for r in env.conn.execute("SELECT row_to_json(t)::text FROM api_tokens t")).lower()
    assert token.lower() not in dump and token[4:].lower() not in dump
    assert users.hash_token(token) in dump and len(users.hash_token(token)) == 64
    assert token.startswith("aeg_") and len(token) == users.TOKEN_LENGTH


@needs_db
def test_authenticate_accepts_live_tokens_and_rejects_the_rest(env):
    uid, token = env.alice
    assert users.authenticate(env.conn, token) == users.AuthUser(id=uid, name="alice", is_admin=True)
    junk = ("", "aeg_", token[:-1], token + "x", token.replace("aeg_", "xyz_"), "aeg_" + "A" * 43, "' OR 1=1 --")
    for bad in junk:
        assert users.authenticate(env.conn, bad) is None
    env.conn.execute("UPDATE api_tokens SET revoked_at = now() WHERE token_sha256 = %s", (users.hash_token(token),))
    assert users.authenticate(env.conn, token) is None  # revoked


@needs_db
def test_disabling_a_user_stops_all_their_tokens_immediately(env):
    _, token = env.alice
    assert env.client.get("/api/investigations", headers=bearer(token)).status_code == 200
    assert users.disable_user(env.conn, "alice") is True
    assert users.disable_user(env.conn, "alice") is False
    assert env.client.get("/api/investigations", headers=bearer(token)).status_code == 401


@needs_db
def test_revoking_one_token_leaves_the_users_other_tokens_working(env):
    uid, first = env.alice
    second = users.issue_token(env.conn, uid, "phone")
    ids = {t["label"]: t["id"] for t in env.client.get("/api/tokens", headers=bearer(first)).json()}
    assert set(ids) == {"test", "phone"} and first not in json.dumps(ids) and "token" not in str(ids.keys())
    assert env.client.delete(f"/api/tokens/{ids['phone']}", headers=bearer(first)).status_code == 204
    assert env.client.get("/api/investigations", headers=bearer(second)).status_code == 401  # revoked at once
    assert env.client.get("/api/investigations", headers=bearer(first)).status_code == 200
    assert env.client.delete(f"/api/tokens/{ids['phone']}", headers=bearer(first)).status_code == 404  # already gone
    revoked = {t["label"]: t["revoked_at"] for t in env.client.get("/api/tokens", headers=bearer(first)).json()}
    assert revoked["phone"] is not None and revoked["test"] is None
    assert env.conn.execute("SELECT count(*) FROM audit_log WHERE action = 'token.revoke'").fetchone()[0] == 1


@needs_db
def test_a_user_cannot_list_or_revoke_someone_elses_token(env):
    bob_id = env.client.get("/api/tokens", headers=bearer(env.bob[1])).json()[0]["id"]
    alice_ids = [t["id"] for t in env.client.get("/api/tokens", headers=bearer(env.alice[1])).json()]
    assert bob_id not in alice_ids
    assert env.client.delete(f"/api/tokens/{bob_id}", headers=bearer(env.alice[1])).status_code == 404
    assert env.client.get("/api/investigations", headers=bearer(env.bob[1])).status_code == 200  # untouched
    assert env.client.delete(f"/api/tokens/{uuid.uuid4()}", headers=bearer(env.alice[1])).status_code == 404
    assert env.client.delete("/api/tokens/not-a-uuid", headers=bearer(env.alice[1])).status_code == 422


@needs_db
def test_token_endpoints_need_a_personal_token(env):
    assert env.client.get("/api/tokens").status_code == 401
    assert env.client.delete(f"/api/tokens/{uuid.uuid4()}").status_code == 401
    assert env.client.get("/api/tokens", headers=bearer(STATIC_KEY)).status_code == 403  # shared key has no identity


@needs_db
def test_operator_revoke_by_id_and_cli(env, capsys, monkeypatch):
    uid, token = env.alice
    tid = env.conn.execute("SELECT id FROM api_tokens WHERE user_id = %s", (uid,)).fetchone()[0]
    monkeypatch.setenv("AEGIS_POSTGRES_URL", URL)
    assert users.main(["tokens", "alice"]) == 0
    out = capsys.readouterr().out
    assert str(tid) in out and token not in out
    assert users.main(["revoke", str(tid)]) == 0 and users.main(["revoke", str(tid)]) == 1
    assert users.authenticate(env.conn, token) is None


@needs_db
def test_deleting_a_user_cannot_erase_history_or_tokens(env):
    uid, token = env.alice
    assert env.investigate(token).status_code == 200
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        env.conn.execute("DELETE FROM users WHERE id = %s", (uid,))
    count = env.conn.execute("SELECT count(*) FROM investigations WHERE user_id = %s", (uid,)).fetchone()[0]
    assert count == 1 and env.conn.execute("SELECT count(*) FROM api_tokens WHERE user_id = %s", (uid,)).fetchone()[0]
    audited = env.conn.execute("SELECT count(*) FROM audit_log WHERE action = 'investigation.create'").fetchone()[0]
    assert audited == 1
    assert users.disable_user(env.conn, "alice")  # the supported way out: history is kept
    assert env.conn.execute("SELECT count(*) FROM investigations WHERE user_id = %s", (uid,)).fetchone()[0] == 1


@needs_db
def test_last_used_is_recorded_but_throttled(env):
    _, token = env.alice
    sql = "SELECT last_used_at FROM api_tokens WHERE label = 'test' ORDER BY created_at"
    users.authenticate(env.conn, token)
    first = env.conn.execute(sql).fetchone()
    users.authenticate(env.conn, token)
    again = env.conn.execute(sql).fetchone()
    assert first[0] is not None and first == again  # a second call within a minute does not write


# ---------------------------------------------------------------- authentication on the API
@needs_db
@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer aeg_" + "A" * 43}],
)
def test_missing_or_bad_credentials_are_401(env, headers):
    for path in ("/api/investigations", f"/api/investigations/{uuid.uuid4()}", "/api/graph"):
        r = env.client.get(path, headers=headers)
        assert r.status_code == 401 and r.json()["detail"] == "Invalid or missing API key"
    assert env.client.get("/api/health").status_code == 200  # liveness stays public


@needs_db
def test_static_key_authenticates_but_has_no_identity(env):
    h = bearer(STATIC_KEY)
    assert env.client.get("/api/graph", headers=h).status_code == 200
    r = env.client.get("/api/investigations", headers=h)
    assert r.status_code == 403 and "per-user" in r.json()["detail"]
    body = {"workflow": "report", "indicators": [IP]}
    r = env.client.post("/api/investigate", json=body, headers=h)
    assert r.status_code == 200 and r.json()["saved_ids"] == []  # still works; nothing owned, nothing stored
    assert env.conn.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0


# ---------------------------------------------------------------- persistence
@needs_db
def test_investigate_persists_and_history_returns_it(env):
    _, token = env.alice
    r = env.investigate(token)
    assert r.status_code == 200
    body = r.json()
    assert len(body["saved_ids"]) == 1

    listing = env.client.get("/api/investigations", headers=bearer(token)).json()
    assert [(i["id"], i["kind"], i["target"], i["workflow"], i["severity"]) for i in listing] == [
        (body["saved_ids"][0], "ip", "203.0.113.7", "report", "high")
    ]
    assert "report" not in listing[0]  # summaries only; reports can be large

    detail = env.client.get(f"/api/investigations/{body['saved_ids'][0]}", headers=bearer(token)).json()
    assert detail["status"] == "completed" and detail["report"] == body["reports"][0]
    assert detail["report"]["observed"]["indicator"] == IP


@needs_db
def test_history_is_newest_first_and_respects_limit(env):
    _, token = env.alice
    for _ in range(3):
        assert env.investigate(token).status_code == 200
    rows = env.client.get("/api/investigations", headers=bearer(token)).json()
    assert len(rows) == 3 and [r["at"] for r in rows] == sorted((r["at"] for r in rows), reverse=True)
    assert len(env.client.get("/api/investigations?limit=2", headers=bearer(token)).json()) == 2


@needs_db
def test_persistence_writes_an_audit_entry_without_the_raw_input(env):
    _, token = env.alice
    saved = env.investigate(token).json()["saved_ids"][0]
    entry = repo.list_audit(env.conn, subject_id=uuid.UUID(saved))[0]
    assert (entry["actor"], entry["action"]) == ("alice", "investigation.create")
    assert len(entry["inputs_sha256"]) == 64 and token not in json.dumps(entry, default=str)


@needs_db
def test_a_storage_failure_does_not_lose_the_analysis(env, monkeypatch):
    def boom(*a, **k):
        raise psycopg.OperationalError("db went away")

    monkeypatch.setattr(repo, "save_report", boom)
    r = env.investigate(env.alice[1])
    assert r.status_code == 200 and r.json()["saved_ids"] == [] and r.json()["reports"]
    assert env.conn.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0


@needs_db
def test_nothing_is_stored_for_an_invalid_request(env):
    body = {"workflow": "report", "indicators": ["bogus"]}
    r = env.client.post("/api/investigate", json=body, headers=bearer(env.alice[1]))
    assert r.status_code == 422
    assert env.conn.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0


# ---------------------------------------------------------------- ownership isolation
@needs_db
def test_users_only_see_their_own_investigations(env):
    _, a_tok = env.alice
    _, b_tok = env.bob
    a_id = env.investigate(a_tok).json()["saved_ids"][0]
    b_id = env.investigate(b_tok).json()["saved_ids"][0]

    assert [i["id"] for i in env.client.get("/api/investigations", headers=bearer(a_tok)).json()] == [a_id]
    assert [i["id"] for i in env.client.get("/api/investigations", headers=bearer(b_tok)).json()] == [b_id]
    assert env.client.get(f"/api/investigations/{a_id}", headers=bearer(a_tok)).status_code == 200
    assert env.client.get(f"/api/investigations/{b_id}", headers=bearer(a_tok)).status_code == 404
    assert env.client.get(f"/api/investigations/{a_id}", headers=bearer(b_tok)).status_code == 404


@needs_db
def test_someone_elses_investigation_is_indistinguishable_from_a_missing_one(env):
    a_id = env.investigate(env.alice[1]).json()["saved_ids"][0]
    theirs = env.client.get(f"/api/investigations/{a_id}", headers=bearer(env.bob[1]))
    missing = env.client.get(f"/api/investigations/{uuid.uuid4()}", headers=bearer(env.bob[1]))
    assert (theirs.status_code, theirs.json()["detail"]) == (missing.status_code, missing.json()["detail"])
    assert missing.status_code == 404 and missing.json()["detail"] == "Investigation not found"


@needs_db
def test_repository_filters_by_owner(env):
    a_uid, a_tok = env.alice
    b_uid, _ = env.bob
    a_id = uuid.UUID(env.investigate(a_tok).json()["saved_ids"][0])
    assert repo.get_investigation(env.conn, a_id, a_uid)["id"] == a_id
    assert repo.get_investigation(env.conn, a_id, b_uid) is None
    assert repo.list_investigations(env.conn, b_uid) == []


@needs_db
def test_unowned_legacy_rows_are_invisible_to_everyone(env):
    env.conn.execute("INSERT INTO investigations (kind, target) VALUES ('ip', '198.51.100.1')")
    for _, tok in (env.alice, env.bob):
        assert env.client.get("/api/investigations", headers=bearer(tok)).json() == []


# ---------------------------------------------------------------- API errors
@needs_db
@pytest.mark.parametrize("bad", ["not-a-uuid", "123", "%27%20OR%201=1", "00000000-0000-0000-0000-00000000000g"])
def test_malformed_id_is_422_and_does_not_echo_input(env, bad):
    r = env.client.get(f"/api/investigations/{bad}", headers=bearer(env.alice[1]))
    assert r.status_code == 422 and bad not in r.text


@needs_db
@pytest.mark.parametrize("limit", ["0", "-1", "101", "abc"])
def test_bad_limit_is_422(env, limit):
    assert env.client.get(f"/api/investigations?limit={limit}", headers=bearer(env.alice[1])).status_code == 422


@needs_db
def test_the_token_is_never_logged(env, caplog):
    tok = env.alice[1]
    with caplog.at_level("DEBUG"):
        env.client.get("/api/investigations", headers=bearer(tok))
        env.client.get("/api/investigations/not-a-uuid", headers=bearer(tok))
        env.investigate(tok)
    assert tok not in caplog.text


@needs_db
def test_history_endpoints_are_read_only(env):
    for method in ("post", "put", "delete", "patch"):
        r = getattr(env.client, method)("/api/investigations", headers=bearer(env.alice[1]))
        assert r.status_code in (404, 405)


# ---------------------------------------------------------------- CLI
@needs_db
def test_cli_add_list_disable(env, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_POSTGRES_URL", URL)
    assert users.main(["add", "carol", "--label", "laptop"]) == 0
    token = capsys.readouterr().out.strip().splitlines()[-1]
    assert users.authenticate(env.conn, token).name == "carol"
    assert users.main(["add", "carol"]) == 0  # a second token for the same user
    capsys.readouterr()
    assert users.main(["list"]) == 0
    assert "carol\tactive\t2 live token(s)" in capsys.readouterr().out
    assert users.main(["disable", "carol"]) == 0
    assert users.authenticate(env.conn, token) is None
    assert users.main(["disable", "nobody"]) == 1
    audit = repo.list_audit(env.conn)
    assert {"token.issue", "user.disable"} <= {e["action"] for e in audit}
    assert token not in json.dumps(audit, default=str)  # the token is never audited


# ---------------------------------------------------------------- no database needed
@pytest.mark.parametrize("name", ["", "a", "A", "1abc", "has space", "x" * 65, "al;ice", "al'ice", "ünï"])
def test_invalid_user_names_are_rejected(name):
    with pytest.raises(ValueError):
        users.create_user(None, name)  # type: ignore[arg-type]  # rejected before any SQL


def test_history_without_postgres_is_503_and_investigate_is_unchanged():
    app = create_app(settings(api_keys=STATIC_KEY))
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/api/investigations", headers=bearer(STATIC_KEY))
        assert r.status_code == 503 and "PostgreSQL" in r.json()["detail"]
        body = {"workflow": "report", "indicators": [IP]}
        assert c.post("/api/investigate", json=body, headers=bearer(STATIC_KEY)).status_code == 200


def test_database_outage_during_login_is_503_not_401():
    app = create_app(settings(postgres_url="postgresql://u:pw@127.0.0.1:1/db", postgres_timeout_s=1))
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/api/graph", headers=bearer("aeg_" + "A" * 43))
        assert r.status_code == 503 and r.json()["detail"] == "Authentication service unavailable"
        assert "pw" not in r.text
        assert c.get("/api/graph", headers=bearer("junk")).status_code == 401  # junk never reaches the database


def test_llm_failure_still_answers_and_saves_nothing_without_an_identity():
    class Boom:
        def complete(self, **_):
            raise LLMError("x")

    app = create_app(settings(api_keys=STATIC_KEY))
    app.dependency_overrides[get_llm] = lambda: Boom()
    with TestClient(app, raise_server_exceptions=False) as c:
        body = {"workflow": "report", "indicators": [IP]}
        r = c.post("/api/investigate", json=body, headers=bearer(STATIC_KEY))
        assert r.status_code == 200 and r.json()["saved_ids"] == []
