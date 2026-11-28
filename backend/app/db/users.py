"""Users and per-user API tokens. Only the SHA-256 of a token is stored; the raw token is returned once, at
issue time, and cannot be recovered. Tokens carry 256 bits of randomness, so a fast unsalted hash is
appropriate (it is a lookup key, not a password hash).

CLI (uses AEGIS_POSTGRES_URL):
    python -m app.db.users add alice [--label laptop]   # creates the user if needed, prints a NEW token once
    python -m app.db.users disable alice                # all of alice's tokens stop working
    python -m app.db.users tokens alice                 # token ids, labels and state (never the tokens)
    python -m app.db.users revoke <token-id>            # stop one token; the user's other tokens keep working
    python -m app.db.users list
"""

import argparse
import hashlib
import re
import secrets
import sys
from dataclasses import dataclass
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from app.db import repo

TOKEN_PREFIX = "aeg_"
TOKEN_LENGTH = len(TOKEN_PREFIX) + 43  # token_urlsafe(32) is 43 characters
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")


@dataclass(frozen=True)
class AuthUser:
    id: UUID
    name: str


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_user(conn: psycopg.Connection, name: str) -> UUID:
    """Return the id of `name`, creating the user if needed. Raises ValueError for an invalid name."""
    if not _NAME.match(name):
        raise ValueError("user name must be 2-64 characters of a-z, 0-9, '_', '.', '-' and start with a letter")
    row = conn.execute(
        "INSERT INTO users (name) VALUES (%s) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
        (name,),
    ).fetchone()
    return row[0]


def issue_token(conn: psycopg.Connection, user_id: UUID, label: str = "") -> str:
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO api_tokens (user_id, token_sha256, label) VALUES (%s, %s, %s)", (user_id, hash_token(token), label)
    )
    return token


def well_formed(token: str) -> bool:
    """Shape check only, so junk is rejected without taking a database connection."""
    return len(token) == TOKEN_LENGTH and token.startswith(TOKEN_PREFIX)


def authenticate(conn: psycopg.Connection, token: str) -> AuthUser | None:
    """The user a live token belongs to, or None (unknown, revoked or disabled user). Never raises for bad input."""
    if not well_formed(token):
        return None
    row = conn.execute(
        "SELECT t.id, u.id, u.name FROM api_tokens t JOIN users u ON u.id = t.user_id "
        "WHERE t.token_sha256 = %s AND t.revoked_at IS NULL AND u.disabled_at IS NULL",
        (hash_token(token),),
    ).fetchone()
    if row is None:
        return None
    conn.execute(  # at most once a minute per token: authentication must not turn every request into a write
        "UPDATE api_tokens SET last_used_at = now() "
        "WHERE id = %s AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
        (row[0],),
    )
    return AuthUser(id=row[1], name=row[2])


def disable_user(conn: psycopg.Connection, name: str) -> bool:
    cur = conn.execute("UPDATE users SET disabled_at = now() WHERE name = %s AND disabled_at IS NULL", (name,))
    return cur.rowcount == 1


def list_tokens(conn: psycopg.Connection, user_id: UUID) -> list[dict]:
    """A user's tokens (id, label, timestamps), newest first. The token value is not recoverable."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id, label, created_at, last_used_at, revoked_at FROM api_tokens "
            "WHERE user_id = %s ORDER BY created_at DESC, id DESC",
            (user_id,),
        )
        return cur.fetchall()


def revoke_token(conn: psycopg.Connection, token_id: UUID, user_id: UUID | None = None) -> bool:
    """Revoke one token. With `user_id` only that user's own token is touched (someone else's looks like a missing
    one); None is the operator CLI. False if there is no such live token."""
    cur = conn.execute(
        "UPDATE api_tokens SET revoked_at = now() "
        "WHERE id = %s AND revoked_at IS NULL AND (%s::uuid IS NULL OR user_id = %s)",
        (token_id, user_id, user_id),
    )
    return cur.rowcount == 1


def main(argv: list[str] | None = None) -> int:
    from app.config import Settings

    p = argparse.ArgumentParser(prog="python -m app.db.users")
    sub = p.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add")
    add.add_argument("name")
    add.add_argument("--label", default="", help="free text, max 64 characters (e.g. the device)")
    sub.add_parser("list")
    dis = sub.add_parser("disable")
    dis.add_argument("name")
    tok = sub.add_parser("tokens")
    tok.add_argument("name")
    rev = sub.add_parser("revoke")
    rev.add_argument("token_id", type=UUID)
    args = p.parse_args(argv)

    url = Settings().postgres_url.get_secret_value()
    if not url:
        print("AEGIS_POSTGRES_URL is not set", file=sys.stderr)
        return 2
    try:
        with psycopg.connect(url) as conn:
            if args.cmd == "add":
                if len(args.label) > 64:
                    print("label is too long", file=sys.stderr)
                    return 2
                uid = create_user(conn, args.name)
                token = issue_token(conn, uid, args.label)
                repo.append_audit(conn, "cli", "token.issue", uid, details={"user": args.name, "label": args.label})
                print(f"user {args.name}: token (shown once, store it now):\n{token}")
            elif args.cmd == "disable":
                ok = disable_user(conn, args.name)
                if ok:
                    repo.append_audit(conn, "cli", "user.disable", details={"user": args.name})
                print("disabled" if ok else "no such active user")
                return 0 if ok else 1
            elif args.cmd == "tokens":
                row = conn.execute("SELECT id FROM users WHERE name = %s", (args.name,)).fetchone()
                if row is None:
                    print("no such user")
                    return 1
                for t in list_tokens(conn, row[0]):
                    state = "revoked" if t["revoked_at"] else "live"
                    print(f"{t['id']}	{state}	{t['label']}	used {t['last_used_at'] or 'never'}")
            elif args.cmd == "revoke":
                ok = revoke_token(conn, args.token_id)
                if ok:
                    repo.append_audit(conn, "cli", "token.revoke", args.token_id)
                print("revoked" if ok else "no such live token")
                return 0 if ok else 1
            else:
                for name, disabled, n in conn.execute(
                    "SELECT u.name, u.disabled_at IS NOT NULL, count(t.id) FILTER (WHERE t.revoked_at IS NULL) "
                    "FROM users u LEFT JOIN api_tokens t ON t.user_id = u.id GROUP BY u.id ORDER BY u.name"
                ):
                    print(f"{name}\t{'disabled' if disabled else 'active'}\t{n} live token(s)")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - driver messages can contain the connection string
        print(f"failed: {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
