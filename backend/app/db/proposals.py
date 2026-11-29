"""Durable proposals, owner decisions, report export and stale-run recovery (PLAN-v2 phase 10).

Rule 5: a proposal is a *recommendation*. Approving or rejecting one only records who decided and when (plus an audit
row); nothing here, or anywhere in the application, blocks, sends or changes anything. The export is a file for a human.
Decisions are owner-only: the investigation's owner approves or rejects their own proposals. That is NOT four-eyes
approval. Only the authenticated API caller decides; the agent library never calls `decide` (a test pins that).

Functions take a caller-owned connection and leave the transaction to the caller, like app.db.repo. Every state change
and its audit row happen in one transaction, so a failed audit write rolls the decision back. The same rules are
enforced again by PostgreSQL (migration 005): owner linkage, eligibility, one decision, immutable decisions.
"""

import hashlib
import json
import logging
import unicodedata
from datetime import timedelta
from typing import Literal
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.db import repo
from app.db.users import AuthUser

log = logging.getLogger("aegis")

MAX_NOTE = 500
MAX_EXPORT_BYTES = 2_000_000
EXPORT_VERSION = 1
STALE_AFTER = timedelta(hours=1)  # the agent's own time budget is about a minute: an hour never touches a live run
SYSTEM_ACTOR = "system"
Decision = Literal["approved", "rejected"]


class ProposalError(Exception):
    """Base class. Messages are fixed strings: they never contain user input."""


class NotFound(ProposalError):
    """No such proposal or investigation for this user. Identical for 'missing' and 'not yours'."""


class AlreadyDecided(ProposalError):
    """The proposal has already been approved or rejected; decisions are final."""


class NotEligible(ProposalError):
    """The proposal cannot be approved: its stored assessment or evidence references do not support it."""


class InvalidNote(ProposalError):
    pass


class ExportTooLarge(ProposalError):
    pass


def _note(note: str | None) -> str | None:
    if note is None:
        return None
    note = note.strip()
    if len(note) > MAX_NOTE:
        raise InvalidNote(f"note is too long (max {MAX_NOTE} characters)")
    if any(unicodedata.category(c)[0] == "C" for c in note):  # control and format characters (bidi, zero-width, ...)
        raise InvalidNote("note contains forbidden characters")
    return note or None


def create_drafts(
    conn: psycopg.Connection, investigation_id: UUID, user: AuthUser, drafts: list[dict], risk: dict
) -> list[UUID]:
    """Store the agent's draft proposals for one investigation and audit each. `risk` is the stored assessment;
    PostgreSQL refuses a draft whose verdict is not reported_malicious."""
    ids = []
    for d in drafts:
        row = conn.execute(
            "INSERT INTO proposals (investigation_id, user_id, action, target, evidence_ids, risk_verdict, risk_score, "
            "rules_version) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (investigation_id, user.id, d["action"], d["target"], Jsonb(d["evidence_ids"]), risk["verdict"], risk["score"],
             risk["rules_version"]),
        ).fetchone()
        ids.append(row[0])
        repo.append_audit(conn, user.name, "proposal.create", row[0], details={
            "investigation_id": str(investigation_id), "action": d["action"], "target": d["target"],
            "evidence_ids": d["evidence_ids"], "risk_verdict": risk["verdict"], "risk_score": risk["score"],
            "rules_version": risk["rules_version"],
        })
    return ids


_COLUMNS = ("id, investigation_id, action, target, evidence_ids, risk_verdict, risk_score, rules_version, status, "
            "created_at, decided_at, decision_note")


def get(conn: psycopg.Connection, proposal_id: UUID, user_id: UUID) -> dict | None:
    """One of the user's own proposals; someone else's is None, exactly like a missing one."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(f"SELECT {_COLUMNS} FROM proposals WHERE id = %s AND user_id = %s",
                           (proposal_id, user_id)).fetchone()


def list_own(conn: psycopg.Connection, user_id: UUID, status: str | None = None, limit: int = 50) -> list[dict]:
    limit = max(1, min(limit, 100))
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            f"SELECT {_COLUMNS} FROM proposals WHERE user_id = %s AND (%s::text IS NULL OR status = %s) "
            "ORDER BY created_at DESC, id DESC LIMIT %s", (user_id, status, status, limit),
        ).fetchall()


def _eligible(row: dict) -> bool:
    """Application-level mirror of the database trigger, plus the evidence-reference check the database cannot do."""
    report = row["report"] or {}
    risk = report.get("risk") or {}
    have = {c.get("id") for c in report.get("evidence", []) if isinstance(c, dict)}
    return (
        row["inv_status"] == "completed"
        and risk.get("verdict") == "reported_malicious"
        and risk.get("rules_version") == row["rules_version"]
        and row["risk_verdict"] == "reported_malicious"
        and bool(row["evidence_ids"]) and set(row["evidence_ids"]) <= have
    )


def decide(conn: psycopg.Connection, proposal_id: UUID, user: AuthUser, decision: Decision, note: str | None = None) -> dict:
    """Approve or reject the user's own draft proposal, once. Raises NotFound, AlreadyDecided, NotEligible (approval
    only) or InvalidNote. The row is locked first, so two simultaneous decisions cannot both win."""
    if decision not in ("approved", "rejected"):
        raise ProposalError("decision must be approved or rejected")
    note = _note(note)
    try:
        with conn.transaction():  # a savepoint when the caller already has a transaction
            with conn.cursor(row_factory=dict_row) as cur:
                row = cur.execute(
                    "SELECT p.*, i.status AS inv_status, i.report FROM proposals p JOIN investigations i "
                    "ON i.id = p.investigation_id AND i.user_id = p.user_id WHERE p.id = %s AND p.user_id = %s "
                    "FOR UPDATE OF p", (proposal_id, user.id),
                ).fetchone()
            if row is None:
                raise NotFound("proposal not found")
            if row["status"] != "draft":
                raise AlreadyDecided("proposal was already decided")
            if decision == "approved" and not _eligible(row):
                raise NotEligible("proposal is not eligible for approval")
            conn.execute(
                "UPDATE proposals SET status = %s, decided_at = now(), decided_by = %s, decision_note = %s "
                "WHERE id = %s AND status = 'draft'", (decision, user.id, note, proposal_id),
            )
            repo.append_audit(conn, user.name, f"proposal.{'approve' if decision == 'approved' else 'reject'}", proposal_id,
                              details={
                                  "investigation_id": str(row["investigation_id"]), "target": row["target"],
                                  "evidence_ids": row["evidence_ids"], "risk_verdict": row["risk_verdict"],
                                  "risk_score": row["risk_score"], "rules_version": row["rules_version"],
                                  "note_length": len(note or ""),
                                  "note_sha256": hashlib.sha256(note.encode()).hexdigest() if note else None,
                              })
    except psycopg.IntegrityError as e:  # the database refused: same outcome as a failed check
        raise NotEligible("proposal is not eligible for approval") from e
    return get(conn, proposal_id, user.id)


def recover_interrupted(conn: psycopg.Connection, older_than: timedelta = STALE_AFTER) -> list[UUID]:
    """Mark investigations that have been 'pending' for longer than `older_than` as failed and audit each. Idempotent
    and safe to run from several processes: each row changes once, atomically. A live run is minutes old at most, so the
    one-hour default never touches one. No LLM run is resumed (its in-memory state is gone); a rerun is a new run."""
    with conn.transaction():
        rows = conn.execute(
            "UPDATE investigations SET status = 'failed', completed_at = now() "
            "WHERE status = 'pending' AND created_at < now() - %s RETURNING id, workflow", (older_than,),
        ).fetchall()
        for inv_id, workflow in rows:
            repo.append_audit(conn, SYSTEM_ACTOR, "agent.recover", inv_id,
                              details={"reason": "interrupted", "workflow": workflow})
    return [r[0] for r in rows]


def recover_stale(pool, older_than: timedelta = STALE_AFTER) -> int:
    """Startup hook: run recovery on a pooled connection. Never raises; logs the error class only."""
    try:
        with pool.connection(timeout=10) as conn:
            recovered = recover_interrupted(conn, older_than)
    except Exception as e:  # noqa: BLE001 - startup must not fail because the database is not ready yet
        log.warning("stale-run recovery skipped: %s", type(e).__name__)
        return 0
    if recovered:
        log.info("recovered %d interrupted investigation(s)", len(recovered))
    return len(recovered)


def export_investigation(conn: psycopg.Connection, investigation_id: UUID, user: AuthUser) -> dict:
    """A JSON-ready export of one of the user's investigations, with a SHA-256 over its content, and an audit row.

    Redaction: the report already holds the redacted target (an email's local part is never stored); the audit excerpt
    carries only time, actor and action. `approved_actions` lists approved proposals for a HUMAN to apply: AegisGraph
    has applied nothing. Raises NotFound or ExportTooLarge."""
    inv = repo.get_investigation(conn, investigation_id, user.id)
    if inv is None or inv["status"] != "completed":
        raise NotFound("investigation not found")
    with conn.cursor(row_factory=dict_row) as cur:
        props = cur.execute(
            "SELECT p.id, p.action, p.target, p.evidence_ids, p.risk_verdict, p.risk_score, p.rules_version, p.status, "
            "p.created_at, p.decided_at, p.decision_note, u.name AS decided_by FROM proposals p "
            "LEFT JOIN users u ON u.id = p.decided_by WHERE p.investigation_id = %s AND p.user_id = %s "
            "ORDER BY p.created_at, p.id", (investigation_id, user.id),
        ).fetchall()
        audit = cur.execute(
            "SELECT at, actor, action FROM audit_log WHERE subject_id = ANY(%s) ORDER BY id",
            ([investigation_id, *(p["id"] for p in props)],),
        ).fetchall()
    body = {
        "export_version": EXPORT_VERSION,
        "notice": "AegisGraph records recommendations and decisions only. It has blocked, sent and changed nothing.",
        "investigation": {k: inv[k] for k in ("id", "kind", "target", "status", "workflow", "created_at", "completed_at")},
        "report": inv["report"],
        "proposals": props,
        "approved_actions": [
            {k: p[k] for k in ("id", "action", "target", "evidence_ids", "decided_by", "decided_at")}
            for p in props if p["status"] == "approved"
        ],
        "audit": audit,
    }
    body = json.loads(json.dumps(body, default=str))  # one canonical, JSON-safe form (uuids, datetimes as text)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    out = {**body, "content_sha256": digest}
    size = len(json.dumps(out).encode())
    if size > MAX_EXPORT_BYTES:
        raise ExportTooLarge("export is too large")
    repo.append_audit(conn, user.name, "export.create", investigation_id,
                      details={"content_sha256": digest, "bytes": size, "approved_actions": len(body["approved_actions"])})
    return out
