"""Real PostgreSQL round trips for the schema, migration runner, repository and append-only audit log.

Needs a DISPOSABLE database whose name ends in _test (the fixture drops and recreates the public schema and a
role named aegis_app, and refuses to touch any other database):

    docker run -d --rm -p 127.0.0.1:55433:5432 -e POSTGRES_PASSWORD=<pw> -e POSTGRES_DB=aegis_test pgvector/pgvector:pg16
    AEGIS_TEST_POSTGRES_URL=postgresql://postgres:<pw>@127.0.0.1:55433/aegis_test pytest tests/test_db_audit.py
"""

import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from psycopg import errors

from app.db import repo
from app.db.migrate import MIGRATIONS_DIR, MigrationError, migrate
from app.features import extract_features
from app.ingest.submission import parse_submission

URL = os.environ.get("AEGIS_TEST_POSTGRES_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test database")

RESET = "DROP SCHEMA public CASCADE; CREATE SCHEMA public"


@pytest.fixture
def conn():
    with psycopg.connect(URL, autocommit=True) as c:
        name = c.execute("SELECT current_database()").fetchone()[0]
        if not name.endswith("_test"):
            raise RuntimeError("refusing to reset a database whose name does not end in _test")
        c.execute(RESET)
        c.execute("DROP ROLE IF EXISTS aegis_app")
        c.execute("CREATE ROLE aegis_app NOLOGIN")  # must exist before migrating so the grants apply
        migrate(c)
        yield c
        c.execute("RESET ROLE")
        c.execute(RESET)
        c.execute("DROP ROLE IF EXISTS aegis_app")


def test_migrate_is_idempotent_and_records_checksums(conn):
    assert migrate(conn) == []
    rows = conn.execute("SELECT version, length(checksum) FROM schema_migrations").fetchall()
    assert rows == [("001_init", 64), ("002_users", 64), ("003_users_restrict", 64), ("004_knowledge", 64), ("005_proposals", 64), ("006_token_expiry_admin", 64), ("007_idempotency", 64), ("008_intel_cache", 64)]
    for table in ("investigations", "evidence", "audit_log"):
        assert conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0] is not None


def test_edited_migration_is_rejected(conn):
    conn.execute("UPDATE schema_migrations SET checksum = 'tampered'")
    with pytest.raises(MigrationError, match="modified after"):
        migrate(conn)


def test_unknown_applied_migration_is_rejected(conn, tmp_path):
    with pytest.raises(MigrationError, match="does not know"):
        migrate(conn, tmp_path)  # empty directory: the DB is ahead of this code


def test_failed_migration_leaves_nothing_behind(conn, tmp_path):
    for f in MIGRATIONS_DIR.glob("*.sql"):
        (tmp_path / f.name).write_bytes(f.read_bytes())
    (tmp_path / "009_bad.sql").write_text("CREATE TABLE half_done (a int);\nSELECT 1/0;")
    with pytest.raises(errors.DivisionByZero):
        migrate(conn, tmp_path)
    assert conn.execute("SELECT to_regclass('half_done')").fetchone()[0] is None
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions == ["001_init", "002_users", "003_users_restrict", "004_knowledge", "005_proposals", "006_token_expiry_admin", "007_idempotency", "008_intel_cache"]


def test_concurrent_migrations_apply_once():
    with psycopg.connect(URL, autocommit=True) as c:
        c.execute(RESET)

    def run(_):
        with psycopg.connect(URL, autocommit=True) as c:
            return migrate(c)

    try:
        with ThreadPoolExecutor(4) as ex:
            results = list(ex.map(run, range(4)))
        assert sorted(v for r in results for v in r) == ["001_init", "002_users", "003_users_restrict", "004_knowledge", "005_proposals", "006_token_expiry_admin", "007_idempotency", "008_intel_cache"]  # each applied exactly once
    finally:
        with psycopg.connect(URL, autocommit=True) as c:
            c.execute(RESET)


def test_round_trip_keeps_types(conn):
    sub = parse_submission("https://Example.com/a?x=1")
    inv = repo.create_investigation(conn, sub, actor="tester")
    items = extract_features(sub)
    repo.add_evidence(conn, inv, items)
    report = {"workflow": "report", "gaps": [], "n": 3, "ok": True}
    assert repo.complete_investigation(conn, inv, report) is True
    assert repo.complete_investigation(conn, inv, report) is False  # only a pending investigation completes

    got = repo.get_investigation(conn, inv)
    assert (got["kind"], got["host"], got["target"], got["status"], got["actor"]) == (
        "url", "example.com", "https://example.com/a?x=1", "completed", "tester",
    )
    assert got["report"] == report and got["completed_at"] is not None
    stored = {e["name"]: e["value"] for e in got["evidence"]}
    assert stored == {i.name: i.value for i in items}
    assert type(stored["host_is_ip"]) is bool and type(stored["host_entropy_bits"]) is float
    assert {e["kind"] for e in got["evidence"]} == {"observation"}


def test_fail_and_unknown_id(conn):
    inv = repo.create_investigation(conn, parse_submission("example.com"))
    assert repo.fail_investigation(conn, inv) is True
    assert repo.fail_investigation(conn, inv) is False
    assert repo.get_investigation(conn, inv)["status"] == "failed"
    assert repo.get_investigation(conn, uuid.uuid4()) is None


def test_duplicate_evidence_is_rejected(conn):
    sub = parse_submission("example.com")
    inv = repo.create_investigation(conn, sub)
    items = extract_features(sub)
    repo.add_evidence(conn, inv, items)
    with pytest.raises(errors.UniqueViolation):
        repo.add_evidence(conn, inv, items[:1])


def test_email_local_part_is_never_stored(conn):
    sub = parse_submission("Alice.Smith+news@Example.com")
    inv = repo.create_investigation(conn, sub, actor="tester")
    repo.add_evidence(conn, inv, extract_features(sub))
    repo.complete_investigation(conn, inv, {"target": repo.target_for(sub)})
    repo.append_audit(
        conn, "tester", "investigation.create", inv,
        inputs=repo.inputs_for(sub), details={"kind": sub.kind, "host": sub.host},
    )
    assert repo.get_investigation(conn, inv)["target"] == "***@example.com"
    dump = ""
    for table in ("investigations", "evidence", "audit_log"):
        dump += " ".join(r[0] for r in conn.execute(f"SELECT row_to_json(t)::text FROM {table} t")).lower()
    assert "example.com" in dump
    for leaked in ("alice", "smith", "news"):
        assert leaked not in dump


def test_audit_inputs_are_hashed_not_stored(conn):
    sub = parse_submission("https://example.com/secret-path")
    a = repo.append_audit(conn, "tester", "submission.parse", inputs=repo.inputs_for(sub))
    b = repo.append_audit(conn, "tester", "submission.parse", inputs=repo.inputs_for(sub))
    rows = {r["id"]: r for r in repo.list_audit(conn)}
    assert rows[a]["inputs_sha256"] == rows[b]["inputs_sha256"] and len(rows[a]["inputs_sha256"]) == 64
    c = repo.append_audit(conn, "tester", "x.y")
    assert {r["id"]: r for r in repo.list_audit(conn)}[c]["inputs_sha256"] is None
    assert "secret-path" not in json.dumps(rows[a], default=str)  # a URL path is in the hash only


def test_audit_is_append_only_for_the_owner(conn):
    audit_id = repo.append_audit(conn, "tester", "thing.happened", details={"k": "v"})
    with pytest.raises(errors.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET actor = 'attacker' WHERE id = %s", (audit_id,))
    with pytest.raises(errors.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log")
    with pytest.raises(errors.IntegrityError, match="append-only"):
        conn.execute("TRUNCATE audit_log")
    row = repo.list_audit(conn)[0]
    assert (row["actor"], row["details"]) == ("tester", {"k": "v"})


def test_audit_is_append_only_for_the_app_role(conn):
    conn.execute("SET ROLE aegis_app")
    audit_id = repo.append_audit(conn, "app", "thing.happened")  # insert and read work
    assert repo.list_audit(conn)[0]["id"] == audit_id
    for sql in (
        "UPDATE audit_log SET actor = 'x'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
        "DROP TRIGGER audit_log_no_update_delete ON audit_log",
        "ALTER TABLE audit_log DISABLE TRIGGER ALL",
    ):
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(sql)
    conn.execute("RESET ROLE")
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 1


def test_app_role_can_use_the_repository_end_to_end(conn):
    conn.execute("SET ROLE aegis_app")
    sub = parse_submission("example.com")
    inv = repo.create_investigation(conn, sub, actor="app")
    repo.add_evidence(conn, inv, extract_features(sub))
    assert repo.complete_investigation(conn, inv, {"ok": True})
    assert repo.delete_investigation(conn, inv, "app") is True


def test_delete_removes_data_but_audit_survives(conn):
    sub = parse_submission("example.com")
    inv = repo.create_investigation(conn, sub)
    repo.add_evidence(conn, inv, extract_features(sub))
    assert repo.delete_investigation(conn, inv, "tester") is True
    assert repo.delete_investigation(conn, inv, "tester") is False  # nothing to delete, no second audit row
    assert repo.get_investigation(conn, inv) is None
    assert conn.execute("SELECT count(*) FROM evidence").fetchone()[0] == 0
    assert [e["action"] for e in repo.list_audit(conn, subject_id=inv)] == ["investigation.delete"]


def test_hostile_text_is_stored_verbatim_not_executed(conn):
    nasty = "x'); DROP TABLE evidence; --"
    inv = repo.create_investigation(conn, parse_submission("example.com"), actor=nasty)
    repo.append_audit(conn, nasty, "thing.happened", inv, details={"note": nasty})
    assert repo.get_investigation(conn, inv)["actor"] == nasty
    assert repo.list_audit(conn)[0]["actor"] == nasty
    assert conn.execute("SELECT to_regclass('evidence')").fetchone()[0] is not None


@pytest.mark.parametrize("action", ["", "Upper", "has space", "x" * 65, "1abc", "drop;table"])
def test_audit_action_must_be_a_slug(conn, action):
    with pytest.raises(errors.CheckViolation):
        repo.append_audit(conn, "tester", action)


def test_check_constraints(conn):
    with pytest.raises(errors.CheckViolation):
        conn.execute("INSERT INTO investigations (kind, host, host_class, target) VALUES ('phone', 'h', 'public', 't')")
    inv = repo.create_investigation(conn, parse_submission("example.com"))
    with pytest.raises(errors.CheckViolation):
        conn.execute(
            "INSERT INTO evidence (investigation_id, kind, name, value, source, version) "
            "VALUES (%s, 'certainly_malicious', 'n', '1', 's', 'v')",
            (inv,),
        )
    with pytest.raises(errors.CheckViolation):
        conn.execute("UPDATE investigations SET status = 'done' WHERE id = %s", (inv,))


def test_size_limits(conn):
    inv = repo.create_investigation(conn, parse_submission("example.com"))
    with pytest.raises(ValueError, match="too large"):
        repo.complete_investigation(conn, inv, {"blob": "x" * (repo.MAX_REPORT_BYTES + 1)})
    with pytest.raises(ValueError, match="too large"):
        repo.append_audit(conn, "tester", "thing.happened", details={"blob": "x" * (repo.MAX_AUDIT_DETAILS_BYTES + 1)})
    assert repo.get_investigation(conn, inv)["status"] == "pending"
    assert repo.list_audit(conn) == []


def test_caller_transaction_rolls_back_everything(conn):
    sub = parse_submission("example.com")
    with pytest.raises(RuntimeError), conn.transaction():
        inv = repo.create_investigation(conn, sub)
        repo.append_audit(conn, "tester", "investigation.create", inv)
        raise RuntimeError("boom")
    assert conn.execute("SELECT count(*) FROM investigations").fetchone()[0] == 0
    assert repo.list_audit(conn) == []
