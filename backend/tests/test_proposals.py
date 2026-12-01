"""Durable proposals, owner decisions, recovery and export (PLAN-v2 phase 10).

Needs a DISPOSABLE pgvector PostgreSQL named *_test in AEGIS_TEST_POSTGRES_URL (see tests/test_rag.py); the tests skip
without it. Every host, user and report below is a SYNTHETIC fixture. Approving a proposal never executes anything: that
is asserted here (no network, no change outside the proposals and audit tables).
"""

import hashlib
import json
import os
import socket
import threading
import time
from datetime import timedelta
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from app.config import Settings
from app.db import migrate as migrate_module
from app.db import proposals, repo, users
from app.db.migrate import migrate
from app.db.users import AuthUser
from app.main import create_app
from tests.test_agent_graph import PHISH, OneConnectionPool, agent, listed
from tests.test_agent_graph import pool as agent_pool  # noqa: F401  (fixture: db + two users)
from tests.test_rag import db  # noqa: F401  (fixture: migrated disposable database)

URL = os.environ.get("AEGIS_TEST_POSTGRES_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="set AEGIS_TEST_POSTGRES_URL to a disposable *_test pgvector database")
RESET = "DROP SCHEMA public CASCADE; CREATE SCHEMA public"
RISK = {"verdict": "reported_malicious", "score": 70, "rules_version": "risk-v1"}
HOST = "evil.example.test"


def user(conn, name):
    return AuthUser(users.create_user(conn, name), name)


def investigation(conn, owner, *, verdict="reported_malicious", status="completed", evidence=("E1", "E2"), rules="risk-v1"):
    report = {"risk": {"verdict": verdict, "rules_version": rules, "score": 70}, "evidence": [{"id": e} for e in evidence]}
    return conn.execute(
        "INSERT INTO investigations (kind, host, host_class, target, status, report, user_id, workflow, completed_at) "
        "VALUES ('url', %s, 'public', %s, %s, %s, %s, 'agent', now()) RETURNING id",
        (HOST, HOST, status, Jsonb(report), owner.id),
    ).fetchone()[0]


def proposal(conn, owner, inv, target=HOST, evidence=("E1", "E2")):
    drafts = [{"action": "block_recommendation", "target": target, "evidence_ids": list(evidence)}]
    return proposals.create_drafts(conn, inv, owner, drafts, RISK)[0]


@pytest.fixture
def two(db):  # noqa: F811
    return user(db, "alice"), user(db, "bob")


@pytest.fixture
def one(db, two):  # noqa: F811
    alice, bob = two
    inv = investigation(db, alice)
    return alice, bob, inv, proposal(db, alice, inv)


def actions(conn, subject):
    return [r["action"] for r in reversed(repo.list_audit(conn, subject))]


def pending(conn, owner, age_hours, status="pending"):
    return conn.execute(
        "INSERT INTO investigations (kind, host, host_class, target, status, user_id, workflow, created_at) "
        "VALUES ('url','p.example.test','public','p.example.test',%s,%s,'agent', now() - %s * interval '1 hour') RETURNING id",
        (status, owner.id, age_hours)).fetchone()[0]


# ---- migration 005 -------------------------------------------------------------------------------------------------
@pytest.fixture
def raw():
    with psycopg.connect(URL, autocommit=True) as conn:
        if not conn.execute("SELECT current_database()").fetchone()[0].endswith("_test"):
            raise RuntimeError("refusing to reset a database whose name does not end in _test")
        conn.execute(RESET)
        conn.execute("DROP ROLE IF EXISTS aegis_app")
        conn.execute("CREATE ROLE aegis_app NOLOGIN")
        yield conn
        conn.execute("RESET ROLE")
        conn.execute(RESET)
        conn.execute("DROP ROLE IF EXISTS aegis_app")


def test_migration_005_is_expand_only_and_keeps_existing_data(raw, tmp_path):
    old = tmp_path / "old"
    old.mkdir()
    for f in migrate_module.MIGRATIONS_DIR.glob("00[1-4]_*.sql"):
        (old / f.name).write_bytes(f.read_bytes())
    try:
        assert len(migrate(raw, old)) == 4
    except psycopg.errors.FeatureNotSupported:
        pytest.skip("this PostgreSQL has no pgvector extension (use the pgvector/pgvector:pg16 image)")

    uid = users.create_user(raw, "carol")
    owned = raw.execute(
        "INSERT INTO investigations (kind, host, host_class, target, status, report, user_id, workflow) "
        "VALUES ('url','a.example.test','public','a.example.test','completed',%s,%s,'agent') RETURNING id",
        (Jsonb({"risk": {"verdict": "reported_malicious"}}), uid)).fetchone()[0]
    legacy = raw.execute("INSERT INTO investigations (kind, host, host_class, target) "
                         "VALUES ('domain','b.example.test','public','b.example.test') RETURNING id").fetchone()[0]
    raw.execute("INSERT INTO evidence (investigation_id, kind, name, value, source, version) "
                "VALUES (%s,'observation','n',%s,'s','1')", (owned, Jsonb(1)))
    repo.append_audit(raw, "carol", "investigation.create", owned, details={"k": 1})
    tables = ("users", "investigations", "evidence", "audit_log")
    rows = "SELECT to_jsonb(t) - 'is_admin' - 'idempotency_key' FROM {} t ORDER BY 1"  # columns added by 006 and 007
    before = {t: raw.execute(rows.format(t)).fetchall() for t in tables}
    old_checksums = raw.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()

    assert migrate(raw) == ["005_proposals", "006_token_expiry_admin", "007_idempotency", "008_intel_cache"]
    assert {t: raw.execute(rows.format(t)).fetchall() for t in tables} == before
    assert raw.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()[:4] == old_checksums
    assert raw.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0
    assert migrate(raw) == []  # idempotent
    assert raw.execute("SELECT user_id FROM investigations WHERE id = %s", (legacy,)).fetchone() == (None,)
    assert raw.execute("SELECT has_table_privilege('aegis_app', 'proposals', 'DELETE')").fetchone() == (False,)
    assert raw.execute("SELECT has_table_privilege('aegis_app', 'proposals', 'UPDATE')").fetchone() == (True,)


# ---- the database enforces the rules by itself ---------------------------------------------------------------------
def insert_sql(conn, owner, inv, **over):
    v = {"inv": inv, "uid": owner.id, "verdict": "reported_malicious", "ev": Jsonb(["E1"]), "target": HOST, **over}
    return conn.execute(
        "INSERT INTO proposals (investigation_id, user_id, action, target, evidence_ids, risk_verdict, risk_score, "
        "rules_version) VALUES (%(inv)s, %(uid)s, 'block_recommendation', %(target)s, %(ev)s, %(verdict)s, 70, 'risk-v1')", v)


@pytest.mark.parametrize("over", [{"verdict": "suspicious"}, {"verdict": "unknown"}, {"ev": Jsonb([])},
                                  {"ev": Jsonb({"a": 1})}, {"target": ""}])
def test_the_database_refuses_ineligible_or_malformed_drafts(db, two, over):  # noqa: F811
    alice, _ = two
    with pytest.raises(psycopg.errors.CheckViolation):
        insert_sql(db, alice, investigation(db, alice), **over)


def test_a_proposal_must_belong_to_the_investigations_owner(db, two):  # noqa: F811
    alice, bob = two
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        insert_sql(db, bob, investigation(db, alice))


def test_duplicate_proposals_for_one_investigation_and_target_are_refused(db, one):  # noqa: F811
    alice, _, inv, _ = one
    with pytest.raises(psycopg.errors.UniqueViolation):
        proposal(db, alice, inv)


def test_direct_sql_cannot_make_a_non_owner_the_decider(db, one):  # noqa: F811
    _, bob, _, pid = one
    with pytest.raises(psycopg.IntegrityError):
        db.execute("UPDATE proposals SET status='approved', decided_at=now(), decided_by=%s WHERE id=%s", (bob.id, pid))


def test_direct_sql_cannot_approve_without_a_reported_malicious_assessment(db, one):  # noqa: F811
    alice, _, inv, pid = one
    approve = "UPDATE proposals SET status='approved', decided_at=now(), decided_by=%s WHERE id=%s"
    db.execute("UPDATE investigations SET report = jsonb_set(report, '{risk,verdict}', '\"suspicious\"') WHERE id = %s", (inv,))
    with pytest.raises(psycopg.IntegrityError):
        db.execute(approve, (alice.id, pid))
    db.execute("UPDATE investigations SET report = jsonb_set(report, '{risk,verdict}', '\"reported_malicious\"'), "
               "status = 'failed' WHERE id = %s", (inv,))
    with pytest.raises(psycopg.IntegrityError):
        db.execute(approve, (alice.id, pid))
    assert db.execute("SELECT status FROM proposals WHERE id=%s", (pid,)).fetchone() == ("draft",)


def test_direct_sql_cannot_edit_a_draft_or_a_decided_proposal(db, one):  # noqa: F811
    alice, _, _, pid = one
    for sql in ("UPDATE proposals SET target = 'other.example.test' WHERE id = %s",
                "UPDATE proposals SET risk_score = 1 WHERE id = %s", "UPDATE proposals SET status = 'draft' WHERE id = %s"):
        with pytest.raises(psycopg.IntegrityError):
            db.execute(sql, (pid,))
    proposals.decide(db, pid, alice, "rejected")
    for sql in ("UPDATE proposals SET status = 'approved' WHERE id = %s", "UPDATE proposals SET decision_note = 'x' WHERE id = %s"):
        with pytest.raises(psycopg.IntegrityError):
            db.execute(sql, (pid,))


def test_a_disabled_user_cannot_decide_and_the_application_role_cannot_delete(db, one):  # noqa: F811
    alice, _, _, pid = one
    users.disable_user(db, "alice")
    with pytest.raises(proposals.NotEligible):
        proposals.decide(db, pid, alice, "approved")
    assert proposals.get(db, pid, alice.id)["status"] == "draft"
    db.execute("SET ROLE aegis_app")
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("DELETE FROM proposals")
    finally:
        db.execute("RESET ROLE")


def test_erasing_an_investigation_removes_its_proposals_but_not_the_audit_trail(db, one):  # noqa: F811
    alice, _, inv, pid = one
    proposals.decide(db, pid, alice, "approved")
    repo.delete_investigation(db, inv, alice.name)
    assert db.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0
    assert actions(db, pid) == ["proposal.create", "proposal.approve"]


# ---- lifecycle -----------------------------------------------------------------------------------------------------
def test_approve_records_who_when_and_audits_atomically(db, one):  # noqa: F811
    alice, _, inv, pid = one
    out = proposals.decide(db, pid, alice, "approved", "  confirmed with the provider  ")
    assert out["status"] == "approved" and out["decided_at"] and out["decision_note"] == "confirmed with the provider"
    assert db.execute("SELECT decided_by FROM proposals WHERE id=%s", (pid,)).fetchone() == (alice.id,)
    row = repo.list_audit(db, pid)[0]
    d = row["details"]
    assert row["action"] == "proposal.approve" and row["actor"] == "alice"
    assert d["investigation_id"] == str(inv) and d["target"] == HOST and d["evidence_ids"] == ["E1", "E2"]
    assert (d["risk_verdict"], d["risk_score"], d["rules_version"]) == ("reported_malicious", 70, "risk-v1")
    assert d["note_length"] == 27 and len(d["note_sha256"]) == 64 and "confirmed" not in json.dumps(d)  # no note text


def test_reject_with_and_without_a_note(db, two):  # noqa: F811
    alice, _ = two
    inv = investigation(db, alice)
    p1, p2 = proposal(db, alice, inv, "one.example.test"), proposal(db, alice, inv, "two.example.test")
    assert proposals.decide(db, p1, alice, "rejected")["decision_note"] is None
    assert proposals.decide(db, p2, alice, "rejected", "false positive")["decision_note"] == "false positive"
    assert actions(db, p2) == ["proposal.create", "proposal.reject"]


def test_a_decision_is_final_and_a_repeat_changes_nothing(db, one):  # noqa: F811
    alice, _, _, pid = one
    proposals.decide(db, pid, alice, "approved")
    for again in ("approved", "rejected"):
        with pytest.raises(proposals.AlreadyDecided):
            proposals.decide(db, pid, alice, again)
    assert proposals.get(db, pid, alice.id)["status"] == "approved"
    assert actions(db, pid) == ["proposal.create", "proposal.approve"]


@pytest.mark.parametrize("note", ["x" * 501, "bad\x00note", "bidi \u202e override", "zero\u200bwidth", "line\nbreak"])
def test_invalid_notes_are_refused_before_anything_changes(db, one, note):  # noqa: F811
    alice, _, _, pid = one
    with pytest.raises(proposals.InvalidNote):
        proposals.decide(db, pid, alice, "rejected", note)
    assert proposals.get(db, pid, alice.id)["status"] == "draft"


def test_note_limits_and_blank_notes(db, two):  # noqa: F811
    alice, _ = two
    inv = investigation(db, alice)
    p1, p2 = proposal(db, alice, inv, "a.example.test"), proposal(db, alice, inv, "b.example.test")
    assert len(proposals.decide(db, p1, alice, "rejected", "x" * 500)["decision_note"]) == 500
    assert proposals.decide(db, p2, alice, "rejected", "   ")["decision_note"] is None


def test_only_approved_or_rejected_are_valid_decisions(db, one):  # noqa: F811
    alice, _, _, pid = one
    for bad in ("draft", "approve", "", None, "APPROVED"):
        with pytest.raises(proposals.ProposalError):
            proposals.decide(db, pid, alice, bad)
    assert proposals.get(db, pid, alice.id)["status"] == "draft"


def test_only_the_owner_can_see_or_decide_and_others_look_like_missing(db, one):  # noqa: F811
    alice, bob, _, pid = one
    with pytest.raises(proposals.NotFound) as other:
        proposals.decide(db, pid, bob, "approved")
    with pytest.raises(proposals.NotFound) as missing:
        proposals.decide(db, uuid4(), bob, "approved")
    assert str(other.value) == str(missing.value)
    assert proposals.get(db, pid, bob.id) is None and proposals.list_own(db, bob.id) == []
    assert proposals.get(db, pid, alice.id)["status"] == "draft" and actions(db, pid) == ["proposal.create"]


def test_an_ineligible_proposal_cannot_be_approved_but_can_be_rejected(db, two):  # noqa: F811
    alice, _ = two
    cases = [investigation(db, alice, verdict="suspicious"), investigation(db, alice, evidence=("E1",)),
             investigation(db, alice, rules="risk-v0"), investigation(db, alice, status="pending")]
    for inv in cases:
        pid = proposal(db, alice, inv)
        with pytest.raises(proposals.NotEligible):
            proposals.decide(db, pid, alice, "approved")
        assert proposals.get(db, pid, alice.id)["status"] == "draft" and actions(db, pid) == ["proposal.create"]
        assert proposals.decide(db, pid, alice, "rejected")["status"] == "rejected"


def test_a_failed_audit_write_rolls_the_decision_back(db, one, monkeypatch):  # noqa: F811
    alice, _, _, pid = one

    def boom(*a, **k):
        raise psycopg.errors.InsufficientPrivilege("no audit")

    monkeypatch.setattr(proposals.repo, "append_audit", boom)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        proposals.decide(db, pid, alice, "approved")
    row = proposals.get(db, pid, alice.id)
    assert row["status"] == "draft" and row["decided_at"] is None


def test_approval_executes_nothing_and_touches_only_proposals_and_audit(db, one, monkeypatch):  # noqa: F811
    alice, _, _, pid = one
    watched = ("users", "investigations", "evidence", "api_tokens")
    before = {t: db.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in watched}

    def no_network(*a, **k):
        raise AssertionError("approval must not open a network connection")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    assert proposals.decide(db, pid, alice, "approved")["status"] == "approved"
    assert {t: db.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in watched} == before
    assert actions(db, pid)[-1] == "proposal.approve"


def test_list_filters_by_status_orders_newest_first_and_bounds_the_limit(db, two):  # noqa: F811
    alice, bob = two
    inv = investigation(db, alice)
    ids = [proposal(db, alice, inv, f"h{i}.example.test") for i in range(3)]
    proposals.decide(db, ids[0], alice, "approved")
    proposals.decide(db, ids[1], alice, "rejected")
    assert [p["id"] for p in proposals.list_own(db, alice.id)] == ids[::-1]
    assert [p["id"] for p in proposals.list_own(db, alice.id, "draft")] == [ids[2]]
    assert len(proposals.list_own(db, alice.id, limit=2)) == 2 and len(proposals.list_own(db, alice.id, limit=0)) == 1
    assert proposals.list_own(db, bob.id) == []


# ---- concurrency ---------------------------------------------------------------------------------------------------
def test_simultaneous_decisions_have_exactly_one_winner(db, two):  # noqa: F811
    alice, _ = two
    inv = investigation(db, alice)
    for n in range(8):
        pid = proposal(db, alice, inv, f"race{n}.example.test")
        barrier, outcome = threading.Barrier(2), []

        def attempt(decision, pid=pid, barrier=barrier, outcome=outcome):
            with psycopg.connect(URL, autocommit=True) as c:
                barrier.wait()
                try:
                    proposals.decide(c, pid, alice, decision)
                    outcome.append(decision)
                except proposals.AlreadyDecided:
                    outcome.append("lost")

        threads = [threading.Thread(target=attempt, args=(d,)) for d in ("approved", "rejected")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        winners = [o for o in outcome if o != "lost"]
        assert len(winners) == 1 and outcome.count("lost") == 1
        assert proposals.get(db, pid, alice.id)["status"] == winners[0]
        decided = [a for a in actions(db, pid) if a != "proposal.create"]
        assert decided == [f"proposal.{'approve' if winners[0] == 'approved' else 'reject'}"]


# ---- recovery ------------------------------------------------------------------------------------------------------
def test_only_genuinely_stale_pending_runs_are_failed_and_audited_once(db, two):  # noqa: F811
    alice, _ = two
    stale, fresh, done = pending(db, alice, 3), pending(db, alice, 0.01), pending(db, alice, 5, status="completed")
    assert proposals.recover_interrupted(db) == [stale]
    status = dict(db.execute("SELECT id, status FROM investigations").fetchall())
    assert status == {stale: "failed", fresh: "pending", done: "completed"}
    row = repo.list_audit(db, stale)[0]
    assert (row["action"], row["actor"], row["details"]["reason"]) == ("agent.recover", "system", "interrupted")
    assert proposals.recover_interrupted(db) == []  # idempotent
    assert actions(db, stale) == ["agent.recover"] and actions(db, fresh) == [] and actions(db, done) == []


def test_the_age_threshold_is_conservative_and_adjustable(db, two):  # noqa: F811
    alice, _ = two
    young = pending(db, alice, 0.5)
    assert proposals.recover_interrupted(db) == []
    assert proposals.recover_interrupted(db, timedelta(minutes=10)) == [young]


def test_concurrent_recoveries_fail_each_run_exactly_once(db, two):  # noqa: F811
    alice, _ = two
    ids = {pending(db, alice, 2) for _ in range(20)}
    barrier, results = threading.Barrier(3), []

    def go():
        with psycopg.connect(URL, autocommit=True) as c:
            barrier.wait()
            results.extend(proposals.recover_interrupted(c))

    threads = [threading.Thread(target=go) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(results) == sorted(ids) and len(results) == len(set(results))
    assert db.execute("SELECT count(*) FROM audit_log WHERE action = 'agent.recover'").fetchone()[0] == 20


def test_recover_stale_never_raises_and_reports_the_count(db, two):  # noqa: F811
    alice, _ = two
    pending(db, alice, 4)

    class Broken:
        def connection(self, **_):
            raise psycopg.OperationalError("postgresql://u:hunter2@db/x")

    assert proposals.recover_stale(Broken()) == 0
    assert proposals.recover_stale(OneConnectionPool(db)) == 1


def test_app_startup_recovers_stale_runs_automatically(db, two):  # noqa: F811
    alice, _ = two
    stale, fresh = pending(db, alice, 3), pending(db, alice, 0.01)
    cfg = Settings(_env_file=None, database_path="", postgres_url=URL, rate_limit_per_minute=0,
                   ai_rate_limit_per_minute=0, api_keys="k" * 24)
    with TestClient(create_app(cfg)):
        for _ in range(100):
            if db.execute("SELECT status FROM investigations WHERE id=%s", (stale,)).fetchone() == ("failed",):
                break
            time.sleep(0.1)
    assert db.execute("SELECT status FROM investigations WHERE id=%s", (stale,)).fetchone() == ("failed",)
    assert db.execute("SELECT status FROM investigations WHERE id=%s", (fresh,)).fetchone() == ("pending",)


def test_after_a_restart_stored_proposals_are_still_decidable_without_the_agent(agent_pool):  # noqa: F811
    pool = agent_pool
    r = agent(providers=listed(), pool=pool)[0].start(PHISH, pool.alice)  # the agent object is then discarded
    pid = r.proposals[0].id
    with psycopg.connect(URL, autocommit=True) as fresh_connection:  # a new process would see exactly this
        out = proposals.decide(fresh_connection, pid, pool.alice, "approved", "ok")
    assert out["status"] == "approved" and actions(pool.conn, pid) == ["proposal.create", "proposal.approve"]


def test_a_run_that_died_before_storing_is_recovered_not_resumed(agent_pool, monkeypatch):  # noqa: F811
    pool = agent_pool

    def died(*a, **k):
        raise RuntimeError("died")

    monkeypatch.setattr("app.agents.graph.proposals.create_drafts", died)
    with pytest.raises(RuntimeError):
        agent(providers=listed(), pool=pool)[0].start(PHISH, pool.alice)
    (inv_id,) = [r[0] for r in pool.conn.execute("SELECT id FROM investigations").fetchall()]
    pool.conn.execute("UPDATE investigations SET created_at = now() - interval '2 hours' WHERE id = %s", (inv_id,))
    assert proposals.recover_interrupted(pool.conn) == [inv_id]
    assert pool.conn.execute("SELECT status FROM investigations").fetchone() == ("failed",)


# ---- export --------------------------------------------------------------------------------------------------------
def test_export_has_the_report_decisions_hash_and_only_approved_actions(db, two):  # noqa: F811
    alice, _ = two
    inv = investigation(db, alice)
    p_ok, p_no, p_draft = (proposal(db, alice, inv, f"{n}.example.test") for n in ("ok", "no", "draft"))
    proposals.decide(db, p_ok, alice, "approved")
    proposals.decide(db, p_no, alice, "rejected", "false positive")
    out = proposals.export_investigation(db, inv, alice)
    assert out["export_version"] == 1 and "blocked, sent and changed nothing" in out["notice"]
    assert out["report"]["risk"]["verdict"] == "reported_malicious"
    assert {p["id"]: p["status"] for p in out["proposals"]} == {str(p_ok): "approved", str(p_no): "rejected", str(p_draft): "draft"}
    (act,) = out["approved_actions"]
    assert act["target"] == "ok.example.test" and act["decided_by"] == "alice" and act["id"] == str(p_ok)
    body = {k: v for k, v in out.items() if k != "content_sha256"}
    assert out["content_sha256"] == hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert all(set(a) == {"at", "actor", "action"} for a in out["audit"])
    row = repo.list_audit(db, inv)[0]
    assert row["action"] == "export.create" and row["details"]["content_sha256"] == out["content_sha256"]
    assert row["details"]["approved_actions"] == 1


def test_export_is_owner_only_and_needs_a_completed_investigation(db, two):  # noqa: F811
    alice, bob = two
    done, stuck = investigation(db, alice), pending(db, alice, 0.01)
    for who, inv in ((bob, done), (alice, uuid4()), (alice, stuck)):
        with pytest.raises(proposals.NotFound):
            proposals.export_investigation(db, inv, who)
    assert "export.create" not in actions(db, done) and "export.create" not in actions(db, stuck)


def test_export_is_size_limited_and_an_oversized_export_is_not_recorded(db, two, monkeypatch):  # noqa: F811
    alice, _ = two
    inv = investigation(db, alice)
    monkeypatch.setattr(proposals, "MAX_EXPORT_BYTES", 200)
    with pytest.raises(proposals.ExportTooLarge):
        proposals.export_investigation(db, inv, alice)
    assert "export.create" not in actions(db, inv)


def test_export_of_an_email_investigation_never_contains_the_address(agent_pool):  # noqa: F811
    pool = agent_pool
    r = agent(pool=pool)[0].start("alice.secret@example.test", pool.alice)
    text = json.dumps(proposals.export_investigation(pool.conn, r.run_id, pool.alice))
    assert "alice.secret" not in text and "***@example.test" in text


# ---- HTTP API ------------------------------------------------------------------------------------------------------
STATIC = "s" * 24


class Api:
    def __init__(self, client, conn, tokens, inv, pid):
        self.client, self.db, self.tokens, self.inv, self.pid = client, conn, tokens, inv, pid

    def h(self, who):
        return {"Authorization": f"Bearer {self.tokens[who]}"}


@pytest.fixture
def api(db):  # noqa: F811
    alice, bob = user(db, "alice"), user(db, "bob")
    tokens = {"alice": users.issue_token(db, alice.id, "t"), "bob": users.issue_token(db, bob.id, "t")}
    inv = investigation(db, alice)
    pid = proposal(db, alice, inv)
    cfg = Settings(_env_file=None, database_path="", postgres_url=URL, rate_limit_per_minute=0,
                   ai_rate_limit_per_minute=0, api_keys=STATIC)
    with TestClient(create_app(cfg)) as client:
        yield Api(client, db, tokens, inv, pid)


def test_api_lists_and_gets_own_proposals_only(api):
    c, h = api.client, api.h
    assert [p["id"] for p in c.get("/api/proposals", headers=h("alice")).json()] == [str(api.pid)]
    assert c.get("/api/proposals", headers=h("bob")).json() == []
    assert c.get("/api/proposals?status=approved", headers=h("alice")).json() == []
    assert c.get("/api/proposals?status=bogus", headers=h("alice")).status_code == 422
    assert c.get(f"/api/proposals/{api.pid}", headers=h("bob")).status_code == 404
    assert c.get(f"/api/proposals/{uuid4()}", headers=h("alice")).status_code == 404
    got = c.get(f"/api/proposals/{api.pid}", headers=h("alice")).json()
    assert got["status"] == "draft" and got["risk_verdict"] == "reported_malicious" and "user_id" not in got


def test_api_decision_flow_and_error_codes(api):
    c, h, url = api.client, api.h, f"/api/proposals/{api.pid}/decision"
    assert c.post(url, json={"decision": "approved"}, headers=h("bob")).status_code == 404
    assert c.post(f"/api/proposals/{uuid4()}/decision", json={"decision": "approved"}, headers=h("alice")).status_code == 404
    assert c.post(url, json={"decision": "maybe"}, headers=h("alice")).status_code == 422
    assert c.post(url, json={"note": "no decision"}, headers=h("alice")).status_code == 422
    assert c.post(url, json={"decision": "approved", "note": "x" * 501}, headers=h("alice")).status_code == 422
    assert c.post(url, json={"decision": "approved", "note": "bad\u202enote"}, headers=h("alice")).status_code == 422
    assert c.get(f"/api/proposals/{api.pid}", headers=h("alice")).json()["status"] == "draft"  # nothing above changed it

    ok = c.post(url, json={"decision": "approved", "note": "verified"}, headers=h("alice"))
    assert ok.status_code == 200 and ok.json()["status"] == "approved" and ok.json()["decision_note"] == "verified"
    assert c.post(url, json={"decision": "rejected"}, headers=h("alice")).status_code == 409
    assert c.post(url, json={"decision": "approved"}, headers=h("alice")).status_code == 409


def test_api_ineligible_approval_is_422_and_a_shared_key_has_no_identity(api):
    c, h, url = api.client, api.h, f"/api/proposals/{api.pid}/decision"
    api.db.execute("UPDATE investigations SET report = jsonb_set(report, '{risk,verdict}', '\"suspicious\"')")
    assert c.post(url, json={"decision": "approved"}, headers=h("alice")).status_code == 422
    assert c.get(f"/api/proposals/{api.pid}", headers=h("alice")).json()["status"] == "draft"
    shared = {"Authorization": f"Bearer {STATIC}"}
    assert c.post(url, json={"decision": "rejected"}, headers=shared).status_code == 403
    assert c.get("/api/proposals", headers=shared).status_code == 403
    assert c.post(url, json={"decision": "rejected"}).status_code in (401, 403)
    assert c.post(url, json={"decision": "rejected"}, headers=h("alice")).status_code == 200


def test_api_export_is_an_owner_only_json_attachment_with_a_valid_hash(api):
    c, h = api.client, api.h
    c.post(f"/api/proposals/{api.pid}/decision", json={"decision": "approved"}, headers=h("alice"))
    res = c.get(f"/api/investigations/{api.inv}/export", headers=h("alice"))
    assert res.status_code == 200 and res.headers["content-type"].startswith("application/json")
    assert res.headers["content-disposition"] == f'attachment; filename="aegis-investigation-{api.inv}.json"'
    body = res.json()
    assert [a["id"] for a in body["approved_actions"]] == [str(api.pid)] and len(body["content_sha256"]) == 64
    assert c.get(f"/api/investigations/{api.inv}/export", headers=h("bob")).status_code == 404
    assert c.get(f"/api/investigations/{uuid4()}/export", headers=h("alice")).status_code == 404
