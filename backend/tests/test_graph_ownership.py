"""Graph ownership (phase 13a): each user has their own graph; callers without a personal identity share one "shared"
graph, as the single global graph used to behave; the two never see each other."""

import json
import logging
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_llm
from app.config import Settings
from app.db import users
from app.graph import claim
from app.graph.persistence import SHARED_OWNER, OwnedGraphDB, SqliteGraphDB
from app.graph.registry import GraphRegistry
from app.graph.store import GraphStore
from app.main import create_app
from app.models import IPAddress
from tests.test_agents import ScriptedLLM, final
from tests.test_proposals import STATIC, URL, user
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)

needs_db = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")

IP, DOM = "ip:203.0.113.7", "domain:evil.test"
SEED = {
    "indicators": [{"type": "ip", "value": "203.0.113.7"}, {"type": "domain", "value": "evil.test"}],
    "relationships": [{"source": DOM, "relation": "resolves_to", "target": IP}],
}
ASSESSMENT = final(json.dumps({"severity": "high", "summary": "s", "rationale": "r", "cited_evidence": ["E1"]}))


# ---- storage: no database server needed ----------------------------------------------------------------------------


def make_v1_file(path):
    """A database as the previous version wrote it: no owner column, schema version 1."""
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE nodes (type TEXT NOT NULL, value TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (type, value));
        CREATE TABLE edges (src_type TEXT NOT NULL, src_value TEXT NOT NULL, relation TEXT NOT NULL,
            dst_type TEXT NOT NULL, dst_value TEXT NOT NULL,
            PRIMARY KEY (src_type, src_value, relation, dst_type, dst_value));
        PRAGMA user_version=1;
    """)
    conn.execute("INSERT INTO nodes VALUES ('ip', '203.0.113.7', ?)", (IPAddress(value="203.0.113.7").model_dump_json(),))
    conn.execute("INSERT INTO nodes VALUES ('domain', 'evil.test', ?)", ('{"type": "domain", "value": "evil.test"}',))
    conn.execute("INSERT INTO edges VALUES ('domain', 'evil.test', 'resolves_to', 'ip', '203.0.113.7')")
    conn.commit()
    conn.close()


def test_a_v1_database_is_backed_up_and_all_rows_move_to_the_shared_owner(tmp_path):
    path = tmp_path / "g.db"
    make_v1_file(path)
    first = SqliteGraphDB(path)
    assert first.owners() == {SHARED_OWNER: 2}
    shared = GraphStore(OwnedGraphDB(first, SHARED_OWNER))
    assert len(shared) == 2 and len(shared.edges()) == 1
    assert len(GraphStore(OwnedGraphDB(first, "some-user"))) == 0  # a personal owner starts empty
    assert first._conn.execute("PRAGMA user_version").fetchone()[0] == 2
    first.close()

    backups = list(tmp_path.glob("g.db.v1*.bak"))
    assert len(backups) == 1
    old = sqlite3.connect(backups[0])
    assert "owner" not in [r[1] for r in old.execute("PRAGMA table_info(nodes)")]  # the copy is the original v1 file
    assert old.execute("SELECT count(*) FROM nodes").fetchone()[0] == 2
    old.close()

    SqliteGraphDB(path).close()  # reopening a v2 file migrates nothing and makes no further backup
    assert len(list(tmp_path.glob("g.db.v1*.bak"))) == 1


def test_a_fresh_database_is_created_at_v2_without_a_backup(tmp_path):
    db_ = SqliteGraphDB(tmp_path / "new.db")
    assert db_.owners() == {} and db_._conn.execute("PRAGMA user_version").fetchone()[0] == 2
    db_.close()
    assert list(tmp_path.glob("*.bak")) == []


@pytest.mark.parametrize("persist", [False, True])
def test_registry_keeps_owners_apart(tmp_path, persist):
    db_ = SqliteGraphDB(tmp_path / "g.db") if persist else None
    reg = GraphRegistry(db_)
    a, b = reg.for_owner("alice"), reg.for_owner("bob")
    assert a is not b and reg.for_owner("alice") is a
    a.add_node(IPAddress(value="203.0.113.7"))
    assert len(a) == 1 and len(b) == 0 and len(reg.for_owner(SHARED_OWNER)) == 0
    b.add_node(IPAddress(value="203.0.113.7"))  # the same indicator is a separate node for another owner
    assert len(b) == 1
    if persist:
        reg.close()
        again = GraphRegistry(SqliteGraphDB(tmp_path / "g.db"))
        assert len(again.for_owner("alice")) == 1 and len(again.for_owner("bob")) == 1
        assert len(again.for_owner("carol")) == 0
        again.close()


def test_claim_moves_the_shared_graph_and_keeps_the_targets_own_rows(tmp_path):
    path = tmp_path / "g.db"
    make_v1_file(path)
    db_ = SqliteGraphDB(path)
    mine = GraphStore(OwnedGraphDB(db_, "alice"))
    mine.add_node(IPAddress(value="203.0.113.7"))  # alice already has one of the two nodes
    assert db_.claim(SHARED_OWNER, "alice") == (1, 1)  # only the missing node, plus the relationship
    assert db_.owners() == {"alice": 2}  # nothing is left in the shared graph
    assert db_.claim(SHARED_OWNER, "alice") == (0, 0)  # repeating it changes nothing
    again = GraphStore(OwnedGraphDB(db_, "alice"))
    assert len(again) == 2 and len(again.edges()) == 1
    db_.close()


# ---- the API: two real users ---------------------------------------------------------------------------------------


class Env:
    def __init__(self, client, tokens, conn, cfg):
        self.client, self.tokens, self.conn, self.cfg = client, tokens, conn, cfg

    def h(self, who):
        return {"Authorization": f"Bearer {STATIC if who == 'shared' else self.tokens[who]}"}

    def get(self, who, path):
        return self.client.get(path, headers=self.h(who))

    def post(self, who, path, body):
        return self.client.post(path, json=body, headers=self.h(who))


def settings(tmp_path, **over):
    return Settings(_env_file=None, database_path=str(tmp_path / "graphs.db"), postgres_url=URL,
                    rate_limit_per_minute=0, ai_rate_limit_per_minute=0, api_keys=STATIC, **over)


@pytest.fixture
def env(db, tmp_path):  # noqa: F811
    tokens = {n: users.issue_token(db, user(db, n).id, "t") for n in ("alice", "bob")}
    for n in tokens:
        users.set_admin(db, n, True)  # ingesting into the graph is an admin operation
    cfg = settings(tmp_path)
    app = create_app(cfg)
    app.dependency_overrides[get_llm] = lambda: ScriptedLLM(ASSESSMENT)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield Env(client, tokens, db, cfg)


@needs_db
def test_a_users_graph_is_invisible_to_other_users_on_every_endpoint(env):
    assert env.post("alice", "/api/ingest", SEED).json()["indicators_added"] == 2

    own = env.get("alice", "/api/graph").json()
    assert {n["id"] for n in own["nodes"]} == {IP, DOM} and len(own["edges"]) == 1
    assert env.get("alice", f"/api/indicators/{IP}").status_code == 200

    # bob: reads
    assert env.get("bob", "/api/graph").json() == {"nodes": [], "edges": []}
    missing = env.get("bob", f"/api/indicators/{IP}")
    assert missing.status_code == 404 and missing.json()["detail"] == f"indicator not found: {IP}"
    assert env.get("bob", f"/api/indicators/{DOM}").status_code == 404

    # bob: investigating alice's indicator finds nothing, and the model is never asked
    r = env.post("bob", "/api/investigate", {"workflow": "report", "indicators": [IP]})
    report = r.json()["reports"][0]
    assert r.status_code == 200 and report["observed"]["in_graph"] is False and report["assessment"] is None
    assert any("not found in graph" in g for g in report["gaps"])
    mine = env.post("alice", "/api/investigate", {"workflow": "report", "indicators": [IP]}).json()["reports"][0]
    assert mine["observed"]["in_graph"] is True and mine["assessment"]["severity"] == "high"


@needs_db
def test_a_user_cannot_write_into_or_link_to_another_users_graph(env):
    env.post("alice", "/api/ingest", {"indicators": [{"type": "ip", "value": "203.0.113.7"}]})

    # bob cannot attach a relationship to alice's node: for bob it does not exist
    body = {"indicators": [{"type": "domain", "value": "evil.test"}],
            "relationships": [{"source": DOM, "relation": "resolves_to", "target": IP}]}
    res = env.post("bob", "/api/ingest", body).json()
    assert res["indicators_added"] == 1 and res["relationships_added"] == 0
    assert res["relationships_rejected"][0]["error"].startswith("unknown node")

    # the same indicator ingested by bob is new for him, not a duplicate of alice's
    assert env.post("bob", "/api/ingest", {"indicators": [{"type": "ip", "value": "203.0.113.7"}]}).json()[
        "indicators_added"] == 1
    # and alice's graph did not change: she still has one node, no domain, no relationship
    mine = env.get("alice", "/api/graph").json()
    assert [n["id"] for n in mine["nodes"]] == [IP] and mine["edges"] == []
    # a duplicate is still detected within one owner
    assert env.post("alice", "/api/ingest", {"indicators": [{"type": "ip", "value": "203.0.113.7"}]}).json()[
        "indicators_duplicate"] == 1


@needs_db
def test_callers_without_an_identity_share_one_graph_that_no_user_can_read_and_that_cannot_read_users(env):
    env.post("alice", "/api/ingest", SEED)
    assert env.get("shared", "/api/graph").json() == {"nodes": [], "edges": []}  # the shared key cannot see alice's
    assert env.get("shared", f"/api/indicators/{IP}").status_code == 404

    env.post("shared", "/api/ingest", {"indicators": [{"type": "actor", "value": "Shared Actor"}]})
    assert [n["id"] for n in env.get("shared", "/api/graph").json()["nodes"]] == ["actor:Shared Actor"]
    for who in ("alice", "bob"):
        assert "actor:Shared Actor" not in {n["id"] for n in env.get(who, "/api/graph").json()["nodes"]}
        assert env.get(who, "/api/indicators/actor:Shared Actor").status_code == 404


@needs_db
def test_each_users_graph_survives_a_restart_on_its_own(env):
    env.post("alice", "/api/ingest", SEED)
    env.post("bob", "/api/ingest", {"indicators": [{"type": "actor", "value": "Bobs Actor"}]})
    env.client.__exit__(None, None, None)  # the process exits: the registry closes the shared database file

    with TestClient(create_app(env.cfg)) as c:
        alice = c.get("/api/graph", headers=env.h("alice")).json()
        bob = c.get("/api/graph", headers=env.h("bob")).json()
        assert {n["id"] for n in alice["nodes"]} == {IP, DOM} and len(alice["edges"]) == 1
        assert [n["id"] for n in bob["nodes"]] == ["actor:Bobs Actor"] and bob["edges"] == []


@needs_db
def test_a_pre_ownership_graph_is_hidden_from_users_until_an_operator_claims_it(db, tmp_path, monkeypatch, caplog):  # noqa: F811
    path = tmp_path / "graphs.db"
    make_v1_file(path)
    tokens = {n: users.issue_token(db, user(db, n).id, "t") for n in ("alice", "bob")}
    for n in tokens:
        users.set_admin(db, n, True)  # ingesting into the graph is an admin operation
    cfg = settings(tmp_path)
    h = {n: {"Authorization": f"Bearer {t}"} for n, t in tokens.items()}

    caplog.set_level(logging.INFO, logger="aegis")
    with TestClient(create_app(cfg)) as c:
        for who in ("alice", "bob"):  # the old data is not shown to any user
            assert c.get("/api/graph", headers=h[who]).json() == {"nodes": [], "edges": []}
            assert c.get(f"/api/indicators/{IP}", headers=h[who]).status_code == 404
        assert len(c.get("/api/graph", headers={"Authorization": f"Bearer {STATIC}"}).json()["nodes"]) == 2
    assert any("shared graph" in r.getMessage() and "claim" in r.getMessage() for r in caplog.records)

    monkeypatch.setenv("AEGIS_DATABASE_PATH", str(path))
    monkeypatch.setenv("AEGIS_POSTGRES_URL", URL)
    assert claim.main(["no-such-user"]) == 1  # nothing moved for an unknown user
    assert claim.main(["alice"]) == 0
    assert claim.main(["--list"]) == 0

    with TestClient(create_app(cfg)) as c:
        mine = c.get("/api/graph", headers=h["alice"]).json()
        assert {n["id"] for n in mine["nodes"]} == {IP, DOM} and len(mine["edges"]) == 1
        assert c.get("/api/graph", headers=h["bob"]).json() == {"nodes": [], "edges": []}
        assert c.get("/api/graph", headers={"Authorization": f"Bearer {STATIC}"}).json() == {"nodes": [], "edges": []}
    audit = db.execute("SELECT actor, details FROM audit_log WHERE action = 'graph.claim'").fetchall()
    assert len(audit) == 1 and audit[0][0] == "cli" and audit[0][1]["nodes"] == 2 and audit[0][1]["user"] == "alice"


@needs_db
def test_claiming_for_a_disabled_user_moves_nothing(db, tmp_path, monkeypatch):  # noqa: F811
    path = tmp_path / "graphs.db"
    make_v1_file(path)
    users.disable_user(db, user(db, "carol").name)
    monkeypatch.setenv("AEGIS_DATABASE_PATH", str(path))
    monkeypatch.setenv("AEGIS_POSTGRES_URL", URL)
    assert claim.main(["carol"]) == 1
    check = SqliteGraphDB(path)
    assert check.owners() == {SHARED_OWNER: 2}
    check.close()
