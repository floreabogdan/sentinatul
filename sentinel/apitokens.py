"""Owner-made API tokens for the laptop agent (plan 10, design D12). Only the sha256 of a token is stored; the
token itself is shown once on the page right after creation and never logged, audited or kept."""
from __future__ import annotations

import collections
import datetime as dt
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time

from . import auth, db
from .loginips import LOCKED_FOREVER      # next6 plan 02: the "This wasn't me" lock = a disabled user

PREFIX = "sa_"
SCOPES = ("links", "fix", "read")
USER_SCOPES = ("read",)        # next6 plan 02: what a user who is not the owner may hold
DEFAULT_DAYS, MAX_DAYS = 90, 400
RATE, WINDOW = 60, 60.0                      # requests per token per WINDOW seconds
RE_TOKEN = re.compile(r"^sa_[A-Za-z0-9_-]{43}$")
RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
REASONS = ("ok", "format", "unknown", "expired", "revoked", "not owner", "no user", "disabled")
TOUCH_EVERY = 60                             # seconds between two last_used_at writes

_hits: dict[str, collections.deque] = {}
_lock = threading.Lock()


def hash_of(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def create(conn: sqlite3.Connection, user_id: int, name: str, scopes, days: int) -> tuple[int, str]:
    name = (name or "").strip()
    if not RE_NAME.match(name):
        raise ValueError("Name: 1 to 40 letters, digits, spaces, dots, dashes or underscores.")
    if conn.execute("SELECT 1 FROM api_tokens WHERE name = ? AND revoked_at IS NULL AND expires_at > ?",
                    (name, db.now())).fetchone():
        raise ValueError("Name is in use.")
    picked = sorted(set(scopes or ()))
    if not picked or any(s not in SCOPES for s in picked):
        raise ValueError("Pick at least one scope.")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS:
        raise ValueError("Expiry is 1 to 400 days.")
    token = PREFIX + secrets.token_urlsafe(32)
    expires = _iso(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days))
    cur = conn.execute("INSERT INTO api_tokens(name, token_hash, user_id, scopes, created_at, expires_at)"
                       " VALUES(?, ?, ?, ?, ?, ?)", (name, hash_of(token), user_id, ",".join(picked), db.now(),
                                                     expires))
    conn.commit()
    return cur.lastrowid, token


def lookup(conn: sqlite3.Connection, token: str) -> tuple[sqlite3.Row | None, str]:
    if not isinstance(token, str) or not RE_TOKEN.match(token):
        return None, "format"
    want = hash_of(token)
    row = conn.execute("SELECT * FROM api_tokens WHERE token_hash = ?", (want,)).fetchone()
    if not row or not hmac.compare_digest(row["token_hash"], want):
        return None, "unknown"
    if row["revoked_at"]:
        return None, "revoked"
    if row["expires_at"] <= db.now():
        return None, "expired"
    user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    if not user:
        return None, "no user"
    if user["locked_until"] == LOCKED_FOREVER:
        return None, "disabled"
    held = {s for s in (row["scopes"] or "").split(",") if s}
    if not held <= set(USER_SCOPES) and not auth.is_superadmin(user):
        return None, "not owner"          # links / fix: only while the maker is the owner
    return row, "ok"


def revoke(conn: sqlite3.Connection, token_id: int) -> bool:
    cur = conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                       (db.now(), token_id))
    conn.commit()
    return cur.rowcount > 0


def listing(conn: sqlite3.Connection) -> list[dict]:
    now = db.now()
    rows = conn.execute("SELECT t.id, t.name, t.scopes, t.created_at, t.last_used_at, t.expires_at, t.revoked_at,"
                        " u.username FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id"
                        " ORDER BY t.id DESC").fetchall()
    return [{"id": r["id"], "name": r["name"], "scopes": [s for s in r["scopes"].split(",") if s],
             "created_at": r["created_at"], "last_used_at": r["last_used_at"], "expires_at": r["expires_at"],
             "revoked_at": r["revoked_at"], "live": not r["revoked_at"] and r["expires_at"] > now,
             "username": r["username"] or ""} for r in rows]


def touch(conn: sqlite3.Connection, token_id: int) -> None:
    cut = _iso(dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=TOUCH_EVERY))
    cur = conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?"
                       " AND (last_used_at IS NULL OR last_used_at < ?)", (db.now(), token_id, cut))
    if cur.rowcount:
        conn.commit()


def rate_ok(key: str, now: float | None = None) -> bool:
    now = time.monotonic() if now is None else now
    with _lock:
        q = _hits.setdefault(key, collections.deque())
        while q and q[0] <= now - WINDOW:
            q.popleft()
        if len(q) >= RATE:
            return False
        q.append(now)
        return True


def has_scope(row, scope: str) -> bool:
    if not row:
        return False
    return scope == "" or scope in (row["scopes"] or "").split(",")


def user_of(conn: sqlite3.Connection, tok) -> sqlite3.Row | None:
    """The user a token row acts for: its maker (next6 plan 02)."""
    return conn.execute("SELECT * FROM users WHERE id = ?", (tok["user_id"],)).fetchone()


def listing_for(conn: sqlite3.Connection, user_id: int) -> list[dict]:
    """listing() of one user: his tokens only, newest first."""
    ids = {r["id"] for r in conn.execute("SELECT id FROM api_tokens WHERE user_id = ?", (user_id,))}
    return [t for t in listing(conn) if t["id"] in ids]


def revoke_own(conn: sqlite3.Connection, token_id: int, user_id: int) -> bool:
    """revoke(), but only a token this user made."""
    cur = conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                       (db.now(), token_id, user_id))
    conn.commit()
    return cur.rowcount > 0


def revoke_user(conn: sqlite3.Connection, user_id: int) -> int:
    """Revoke every live token of a user (he is deleted); the number revoked."""
    cur = conn.execute("UPDATE api_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                       (db.now(), user_id))
    conn.commit()
    return cur.rowcount
