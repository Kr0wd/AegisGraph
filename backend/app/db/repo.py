"""Repository layer: plain parameterized SQL over a caller-owned psycopg connection (the caller decides the
transaction boundary). No ORM, no string-built SQL.

Privacy: an email's local part is never written anywhere. Investigations store '***@<domain>'; audit inputs are
hashed over that same redacted form, because a hash of a full address can be reversed by guessing."""

import hashlib
import json
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.evidence import EvidenceItem
from app.ingest.submission import Submission

MAX_REPORT_BYTES = 1_000_000
MAX_AUDIT_DETAILS_BYTES = 8_192


def target_for(sub: Submission) -> str:
    return f"***@{sub.host}" if sub.kind == "email" else sub.value


def inputs_for(sub: Submission) -> dict:
    """What an audit entry may record about a submission: never the email address."""
    return {"kind": sub.kind, "target": target_for(sub), "flags": list(sub.flags)}


def _bounded_json(obj: object, limit: int, what: str) -> Jsonb:
    if len(json.dumps(obj, default=str).encode()) > limit:
        raise ValueError(f"{what} is too large")
    return Jsonb(obj)


def create_investigation(
    conn: psycopg.Connection, sub: Submission, actor: str | None = None, user_id: UUID | None = None,
    workflow: str | None = None, idempotency_key: str | None = None,
) -> UUID | None:
    """Create a pending investigation. With an `idempotency_key`, None means this user already has a live or finished
    run under that key (nothing is created); a failed run does not hold its key."""
    row = conn.execute(
        "INSERT INTO investigations (kind, host, host_class, target, actor, user_id, workflow, idempotency_key) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (user_id, idempotency_key) WHERE idempotency_key IS NOT NULL AND status <> 'failed' DO NOTHING "
        "RETURNING id",
        (sub.kind, sub.host, sub.host_class, target_for(sub), actor, user_id, workflow, idempotency_key),
    ).fetchone()
    return row[0] if row else None


def find_by_key(conn: psycopg.Connection, user_id: UUID, key: str) -> dict | None:
    """The user's live or finished run under `key`, with its age in seconds, or None."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            "SELECT id, target, status, report, extract(epoch FROM now() - created_at) AS age_s FROM investigations "
            "WHERE user_id = %s AND idempotency_key = %s AND status <> 'failed'", (user_id, key),
        ).fetchone()


def get_run_status(conn: psycopg.Connection, run_id: UUID, user_id: UUID, stale_after_s: float) -> dict | None:
    """Status of one of the user's runs (someone else's looks missing). `stale`: still pending past the timeout."""
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute(
            "SELECT id, status, workflow, target, created_at, completed_at, "
            "(status = 'pending' AND created_at < now() - make_interval(secs => %s)) AS stale "
            "FROM investigations WHERE id = %s AND user_id = %s", (stale_after_s, run_id, user_id),
        ).fetchone()


INDICATOR_KINDS = ("ip", "domain", "hash", "cve", "actor")


def save_report(
    conn: psycopg.Connection, user_id: UUID, actor: str, workflow: str, indicator: str, report: dict
) -> UUID:
    """Store a finished graph-indicator investigation for `user_id` (indicator is 'type:value') and audit it,
    in the caller's transaction. Raises ValueError for an unknown indicator type or an oversized report."""
    kind, _, value = indicator.partition(":")
    if kind not in INDICATOR_KINDS or not value:
        raise ValueError("unsupported indicator")
    row = conn.execute(
        "INSERT INTO investigations (kind, target, status, report, actor, user_id, workflow, completed_at) "
        "VALUES (%s, %s, 'completed', %s, %s, %s, %s, now()) RETURNING id",
        (kind, value, _bounded_json(report, MAX_REPORT_BYTES, "report"), actor, user_id, workflow),
    ).fetchone()
    append_audit(
        conn, actor, "investigation.create", row[0],
        inputs={"kind": kind, "target": value, "workflow": workflow}, details={"kind": kind, "workflow": workflow},
    )
    return row[0]


def list_investigations(conn: psycopg.Connection, user_id: UUID, limit: int = 50) -> list[dict]:
    """Summaries (no report body) of one user's investigations, newest first."""
    limit = max(1, min(limit, 100))
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id, created_at AS at, workflow, kind, target, status, report #>> '{assessment,severity}' AS severity, "
            "report #>> '{risk,verdict}' AS verdict "
            "FROM investigations WHERE user_id = %s ORDER BY created_at DESC, id DESC LIMIT %s",
            (user_id, limit),
        )
        return cur.fetchall()


def add_evidence(conn: psycopg.Connection, investigation_id: UUID, items: list[EvidenceItem]) -> None:
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO evidence (investigation_id, kind, name, value, source, version) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            [(investigation_id, i.kind, i.name, Jsonb(i.value), i.source, i.version) for i in items],
        )


def complete_investigation(conn: psycopg.Connection, investigation_id: UUID, report: dict) -> bool:
    cur = conn.execute(
        "UPDATE investigations SET status = 'completed', report = %s, completed_at = now() "
        "WHERE id = %s AND status = 'pending'",
        (_bounded_json(report, MAX_REPORT_BYTES, "report"), investigation_id),
    )
    return cur.rowcount == 1


def fail_investigation(conn: psycopg.Connection, investigation_id: UUID) -> bool:
    cur = conn.execute(
        "UPDATE investigations SET status = 'failed', completed_at = now() WHERE id = %s AND status = 'pending'",
        (investigation_id,),
    )
    return cur.rowcount == 1


def get_investigation(conn: psycopg.Connection, investigation_id: UUID, user_id: UUID | None = None) -> dict | None:
    """One investigation with its evidence. With `user_id`, only that user's own (someone else's is None, so the
    API cannot tell "not yours" from "does not exist")."""
    with conn.cursor(row_factory=dict_row) as cur:
        inv = cur.execute(
            "SELECT * FROM investigations WHERE id = %s AND (%s::uuid IS NULL OR user_id = %s)",
            (investigation_id, user_id, user_id),
        ).fetchone()
        if inv is None:
            return None
        inv["evidence"] = cur.execute(
            "SELECT kind, name, value, source, version FROM evidence WHERE investigation_id = %s ORDER BY id",
            (investigation_id,),
        ).fetchall()
    return inv


def delete_investigation(conn: psycopg.Connection, investigation_id: UUID, actor: str) -> bool:
    """Erase an investigation and its evidence; the audit trail keeps the fact that it happened."""
    deleted = conn.execute("DELETE FROM investigations WHERE id = %s", (investigation_id,)).rowcount == 1
    if deleted:
        append_audit(conn, actor, "investigation.delete", investigation_id)
    return deleted


def append_audit(
    conn: psycopg.Connection,
    actor: str,
    action: str,
    subject_id: UUID | None = None,
    inputs: dict | None = None,
    details: dict | None = None,
) -> int:
    """Insert one audit row. `inputs` is stored only as a SHA-256 of its canonical JSON."""
    digest = (
        hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
        if inputs is not None
        else None
    )
    row = conn.execute(
        "INSERT INTO audit_log (actor, action, subject_id, inputs_sha256, details) VALUES (%s, %s, %s, %s, %s) "
        "RETURNING id",
        (actor, action, subject_id, digest, _bounded_json(details or {}, MAX_AUDIT_DETAILS_BYTES, "audit details")),
    ).fetchone()
    return row[0]


def list_audit(conn: psycopg.Connection, subject_id: UUID | None = None, limit: int = 100) -> list[dict]:
    limit = max(1, min(limit, 1000))
    with conn.cursor(row_factory=dict_row) as cur:
        if subject_id is None:
            cur.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT %s", (limit,))
        else:
            cur.execute("SELECT * FROM audit_log WHERE subject_id = %s ORDER BY id DESC LIMIT %s", (subject_id, limit))
        return cur.fetchall()
