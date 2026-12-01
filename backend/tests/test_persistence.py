import logging
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.graph.persistence import SqliteGraphDB
from app.graph.store import GraphStore, key_of
from app.main import create_app
from app.models import Domain, IPAddress, ThreatActor

ACTOR = ThreatActor(value="Sample Actor", aliases=["SA-1", "Sample Group"])
DOM, IP = Domain(value="evil.test"), IPAddress(value="203.0.113.7")


def populate(g: GraphStore) -> None:
    for n in (ACTOR, DOM, IP):
        g.add_node(n)
    g.add_edge(key_of(ACTOR), "uses", key_of(DOM))
    g.add_edge(key_of(DOM), "resolves_to", key_of(IP))


def test_graph_survives_reopen(tmp_path):
    path = tmp_path / "g.db"
    g = GraphStore(SqliteGraphDB(path))
    populate(g)
    g.close()

    g2 = GraphStore(SqliteGraphDB(path))
    assert sorted(n.value for n in g2.nodes()) == sorted(["Sample Actor", "evil.test", "203.0.113.7"])
    assert g2.get_node(key_of(ACTOR)) == ACTOR  # aliases and type survive the round trip
    assert sorted(g2.edges()) == sorted([
        (key_of(ACTOR), "uses", key_of(DOM)), (key_of(DOM), "resolves_to", key_of(IP))])
    assert len(g2.find_path(key_of(ACTOR), key_of(IP))) == 2
    assert g2.add_node(IP) is False and g2.add_edge(key_of(DOM), "resolves_to", key_of(IP)) is False
    g2.close()


def test_duplicates_are_not_stored_twice(tmp_path):
    path = tmp_path / "g.db"
    g = GraphStore(SqliteGraphDB(path))
    populate(g)
    populate(g)
    g.close()
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 3
    assert conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0] == 2
    conn.close()


def test_creates_missing_parent_directories(tmp_path):
    db = SqliteGraphDB(tmp_path / "a" / "b" / "g.db")
    db.close()
    assert (tmp_path / "a" / "b" / "g.db").exists()


def test_failed_write_leaves_memory_unchanged():
    class Failing(SqliteGraphDB):
        def save_node(self, key, data_json):
            raise sqlite3.OperationalError("disk full")

        def save_edge(self, src, relation, dst):
            raise sqlite3.OperationalError("disk full")

    db = Failing(":memory:")
    g = GraphStore(db)
    with pytest.raises(sqlite3.OperationalError):
        g.add_node(IP)
    assert len(g) == 0 and g.get_node(key_of(IP)) is None

    g._g.add_node(key_of(DOM), indicator=DOM)  # arrange two existing nodes to test the edge path
    g._g.add_node(key_of(IP), indicator=IP)
    with pytest.raises(sqlite3.OperationalError):
        g.add_edge(key_of(DOM), "resolves_to", key_of(IP))
    assert g.edges() == []
    db.close()


def test_unreadable_stored_rows_are_skipped_and_reported(tmp_path, caplog):
    path = tmp_path / "g.db"
    g = GraphStore(SqliteGraphDB(path))
    populate(g)
    g.close()
    conn = sqlite3.connect(path)
    conn.executemany("INSERT INTO nodes VALUES ('shared', ?, ?, ?)", [
        ("ip", "1.1.1.1", "{not json"),
        ("ip", "2.2.2.2", IP.model_dump_json()),  # key does not match its data
        ("ip", "999.9.9.9", '{"type": "ip", "value": "999.9.9.9"}'),  # no longer valid
    ])
    conn.executemany("INSERT INTO edges VALUES ('shared', ?, ?, ?, ?, ?)", [
        ("actor", "Sample Actor", "uses", "ip", "198.51.100.1"),  # unknown node
        ("ip", "203.0.113.7", "uses", "actor", "Sample Actor"),  # relationship not allowed
    ])
    conn.commit()
    conn.close()

    caplog.set_level(logging.INFO, logger="aegis")
    caplog.clear()
    g2 = GraphStore(SqliteGraphDB(path))
    assert len(g2) == 3 and len(g2.edges()) == 2
    done = next(r for r in caplog.records if r.getMessage() == "graph loaded")
    assert done.fields == {"nodes": 3, "edges": 2, "skipped": 5}
    assert sum(1 for r in caplog.records if r.levelno == logging.WARNING) == 5
    g2.close()


def test_database_from_a_newer_version_is_refused(tmp_path):
    path = tmp_path / "g.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version=99")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="newer"):
        SqliteGraphDB(path)


def test_api_data_survives_backend_restart(tmp_path):
    cfg = Settings(_env_file=None, database_path=str(tmp_path / "aegis.db"))
    first = create_app(cfg)
    r = TestClient(first).post("/api/ingest", json={
        "indicators": [{"type": "domain", "value": "evil.test"}, {"type": "ip", "value": "203.0.113.7"}],
        "relationships": [{"source": "domain:evil.test", "relation": "resolves_to", "target": "ip:203.0.113.7"}],
    })
    assert r.json()["indicators_added"] == 2
    first.state.graphs.close()  # simulates the process exiting

    second = create_app(cfg)
    c = TestClient(second)
    body = c.get("/api/graph").json()
    assert {n["id"] for n in body["nodes"]} == {"domain:evil.test", "ip:203.0.113.7"} and len(body["edges"]) == 1
    assert c.get("/api/indicators/domain:evil.test").status_code == 200
    assert c.post("/api/ingest", json={"indicators": [{"type": "domain", "value": "evil.test"}]}).json()["indicators_duplicate"] == 1
    second.state.graphs.close()


def test_empty_database_path_means_memory_only(tmp_path, caplog):
    caplog.set_level(logging.WARNING, logger="aegis")
    cfg = Settings(_env_file=None, database_path="")
    first = create_app(cfg)
    TestClient(first).post("/api/ingest", json={"indicators": [{"type": "ip", "value": "203.0.113.7"}]})
    assert TestClient(create_app(cfg)).get("/api/graph").json() == {"nodes": [], "edges": []}
    assert any("persistence is disabled" in r.getMessage() for r in caplog.records)