"""Accounts: Argon2 password hashes, TOTP second factor, lockout after failed logins."""
from __future__ import annotations

import datetime as dt
import sqlite3
import time
from contextlib import contextmanager

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import SUPERADMIN_EMAIL
from .db import audit, now

MAX_FAILED = 5
LOCK_MINUTES = 15
ROLES = ("viewer", "admin")


def is_superadmin(user) -> bool:
    return bool(user) and (user["email"] or "").strip().lower() == SUPERADMIN_EMAIL


def ensure_superadmin(conn: sqlite3.Connection) -> None:
    conn.execute("UPDATE users SET role = 'admin' WHERE lower(trim(email)) = ? AND role <> 'admin'", (SUPERADMIN_EMAIL,))
    conn.commit()
_ph = PasswordHasher()
# verifying against a dummy hash keeps the timing equal for unknown usernames
_DUMMY_HASH = _ph.hash("sentinel-dummy-password")


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("password must have at least 12 characters")
    return _ph.hash(password)


def is_staff(user) -> bool:
    """Redwood staff see every person's name next to an IP; external clients only their own. The owner is
    always staff; no user (anonymous page, mail to a stranger) never is."""
    if user is None:
        return False
    if is_superadmin(user):
        return True
    return bool("staff" in user.keys() and user["staff"])


def create_user(conn: sqlite3.Connection, username: str, password: str, role: str = "viewer",
                server_ids=()) -> int:
    """role 'admin' = manager on every existing server; 'viewer' = viewer on server_ids (none by
    default: a manager adds the account where it belongs). The invite passes () and applies its own."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    cur = conn.execute("INSERT INTO users(username, pw_hash, role, created) VALUES(?, ?, ?, ?)",
                       (username.strip().lower(), hash_password(password), role, now()))
    if role == "admin":
        sids = [r[0] for r in conn.execute("SELECT id FROM servers ORDER BY id")]
    else:
        sids = list(server_ids)
    conn.executemany("INSERT OR IGNORE INTO server_members(user_id, server_id, role, added_by, added_at)"
                     " VALUES(?, ?, ?, 'create', ?)",
                     [(cur.lastrowid, sid, "manager" if role == "admin" else "viewer", now()) for sid in sids])
    conn.commit()
    return cur.lastrowid


def set_password(conn: sqlite3.Connection, username: str, password: str) -> bool:
    cur = conn.execute("UPDATE users SET pw_hash = ?, failed = 0, locked_until = NULL WHERE username = ?",
                       (hash_password(password), username.strip().lower()))
    conn.commit()
    return cur.rowcount == 1


def reset_totp(conn: sqlite3.Connection, username: str) -> bool:
    """Also clears the user's wrong-code locks (login and step-up): the counts start after the TOTP_RESET row."""
    username = username.strip().lower()
    cur = conn.execute("UPDATE users SET totp_secret = NULL, totp_last = 0 WHERE username = ?", (username,))
    conn.commit()
    if cur.rowcount != 1:
        return False
    audit(conn, username, None, TOTP_RESET, "wrong 2FA code counts start again")
    return True


def check_password(conn: sqlite3.Connection, username: str, password: str) -> tuple[sqlite3.Row | None, str]:
    """Return (user, "") on success, otherwise (None, reason). Reasons are for the audit log only."""
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
    if user is None:
        try:
            _ph.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return None, "unknown user"
    if user["locked_until"] and user["locked_until"] > now():
        return None, "locked"
    try:
        _ph.verify(user["pw_hash"], password)
    except (VerificationError, InvalidHashError):
        failed = user["failed"] + 1
        locked = None
        if failed >= MAX_FAILED:
            locked = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="seconds")
            failed = 0
        conn.execute("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?", (failed, locked, user["id"]))
        conn.commit()
        return None, "bad password" + (" (locked)" if locked else "")
    if _ph.check_needs_rehash(user["pw_hash"]):
        conn.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (_ph.hash(password), user["id"]))
    conn.execute("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    conn.commit()
    return user, ""


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Sentinel")


def verify_totp(conn: sqlite3.Connection, user_id: int, secret: str, code: str) -> bool:
    """Accept a code from the current or adjacent 30 s window, never the same window twice."""
    return check_totp(conn, user_id, secret, code) == "ok"


def check_totp(conn: sqlite3.Connection, user_id: int, secret: str, code: str) -> str:
    """verify_totp with the reason: "ok" (accepted, window now used), "used" (a right code of a window already
    used, e.g. a refreshed form) or "wrong"."""
    code = "".join(c for c in code if c.isdigit())
    if len(code) != 6:
        return "wrong"
    totp = pyotp.TOTP(secret)
    t = dt.datetime.now(dt.timezone.utc)
    last = conn.execute("SELECT totp_last FROM users WHERE id = ?", (user_id,)).fetchone()[0] or 0
    used = False
    for offset in (0, -1, 1):
        when = t + dt.timedelta(seconds=30 * offset)
        counter = totp.timecode(when)
        if totp.verify(code, for_time=when):
            if counter > last:
                conn.execute("UPDATE users SET totp_last = ? WHERE id = ?", (counter, user_id))
                conn.commit()
                return "ok"
            used = True
    return "used" if used else "wrong"


# step-up 2FA (every action that asks for a fresh code: new probe key, probe Update now, yank, action approval,
# resetting one's own access or 2FA, probe pause / resume / decommission, archiving a server without its probe):
# after STEP_UP_LIMIT wrong codes of one user within STEP_UP_WINDOW, all of that user's 2FA actions are locked
# until the oldest of them is older than the window. Counted from the user's own audit rows, so nobody can lock
# out someone else; the login 2FA (/2fa, "2fa failed") is a separate flow and does not count.
STEP_UP_REFUSED = ("probe key refused", "probe update refused", "probe release refused", "action approval refused",
                   "own reset refused", "probe pause refused", "probe decommission refused",
                   "server archive refused")                                  # the last three: routes/fleet.py
STEP_UP_REFUSED += ("api token refused",)          # plan 10: /admin/tokens
STEP_UP_REFUSED += ("teams link refused",)         # next6 plan 01: /admin/teams
STEP_UP_REFUSED += ("cloudflare token refused", "cloudflare action refused")   # Cloudflare plan
STEP_UP_LOCKED = "2fa actions locked"
STEP_UP_LIMIT, STEP_UP_WINDOW = 5, dt.timedelta(minutes=15)
STEP_UP_TEXT = {"wrong": "Wrong 2FA code.",
                "used": "That 2FA code was already used: wait for the next one in your app.",
                "locked": f"Too many wrong 2FA codes: 2FA actions are locked for up to "
                          f"{int(STEP_UP_WINDOW.total_seconds() // 60)} minutes."}


STEP_UP_FRESH = 300   # seconds: one right code confirms every 2FA step in this session for 5 minutes (batch 14)


def step_up_fresh(session, user) -> bool:
    """A right step-up code was given in this session less than STEP_UP_FRESH seconds ago."""
    if session is None or user is None:
        return False
    try:
        return session.get("stepup_uid") == user["id"] and float(session.get("stepup_until", 0)) > time.time()
    except (TypeError, ValueError):
        return False


def step_up(conn: sqlite3.Connection, user, ip: str, code: str, refused: str, detail: str,
            server_id: int | None = None, session=None) -> str:
    """Check a step-up 2FA code: "ok", "used" (a right code already spent, e.g. a refreshed form: not counted,
    not audited), "wrong" (audited as `refused`, one of STEP_UP_REFUSED) or "locked" (STEP_UP_LIMIT wrong codes
    in STEP_UP_WINDOW: the code is not even checked; audited once per lock, not per attempt)."""
    if step_up_fresh(session, user):
        return "ok"
    with _one_at_a_time(conn):
        if _too_many(conn, user, ip, STEP_UP_REFUSED, STEP_UP_LOCKED, server_id):
            return "locked"
        result = check_totp(conn, user["id"], user["totp_secret"], code) if user["totp_secret"] else "wrong"
        if result == "wrong":
            audit(conn, user["username"], ip, refused, f"{detail}: wrong code", server_id=server_id)
    if result == "ok" and session is not None:
        session["stepup_uid"] = user["id"]
        session["stepup_until"] = time.time() + STEP_UP_FRESH
    return result


@contextmanager
def _one_at_a_time(conn: sqlite3.Connection):
    """Count, check and the refusal row in one write transaction (BEGIN IMMEDIATE, like ai.request_charged):
    parallel tries wait for each other, so they cannot all read a count under the limit. The only writes
    (totp_last, the audit row) come last and commit, which ends the transaction."""
    conn.commit()                      # nothing pending: BEGIN must start a fresh transaction
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.rollback()
        raise
    if conn.in_transaction:            # "used", or already locked and audited: nothing written
        conn.commit()


# the counted rows: this user's `refused` actions within the window, after the user's last 2FA reset.
# Both queries search the audit_user_action index (username, action, ts), not the whole audit table.
TOTP_RESET = "2fa secret cleared"
FAILS_SQL = ("SELECT COUNT(*), MAX(id) FROM audit WHERE username = ? AND action IN ({marks}) AND ts >= ?"
             " AND id > (SELECT COALESCE(MAX(id), 0) FROM audit WHERE username = ? AND action = ?)")
LOCKED_SQL = "SELECT 1 FROM audit WHERE username = ? AND action = ? AND id > ?"


def _too_many(conn: sqlite3.Connection, user, ip: str, refused: tuple[str, ...], locked: str,
              server_id: int | None = None) -> bool:
    """STEP_UP_LIMIT or more `refused` audit rows of this user within STEP_UP_WINDOW. The first refusal of a
    lock is audited as `locked`; later ones are not (one row per lock, not per attempt)."""
    since = (dt.datetime.now(dt.timezone.utc) - STEP_UP_WINDOW).isoformat(timespec="seconds")
    fails = conn.execute(FAILS_SQL.format(marks=",".join("?" * len(refused))),
                         (user["username"], *refused, since, user["username"], TOTP_RESET)).fetchone()
    if fails[0] < STEP_UP_LIMIT:
        return False
    if not conn.execute(LOCKED_SQL, (user["username"], locked, fails[1])).fetchone():
        audit(conn, user["username"], ip, locked,
              f"{fails[0]} wrong 2FA codes in {int(STEP_UP_WINDOW.total_seconds() // 60)} min", server_id=server_id)
    return True


# the login code step (/2fa, after the password): same limit and window, its own count. Counted from the
# account's "2fa failed" audit rows, not users.failed: a right password resets users.failed, so a re-login
# would otherwise give 5 more tries every time.
LOGIN_REFUSED, LOGIN_LOCKED = "2fa failed", "2fa locked"


def login_code(conn: sqlite3.Connection, user, ip: str, code: str) -> str:
    """The login 2FA step: "ok", "wrong" (a wrong or already used code; audited as LOGIN_REFUSED) or "locked"
    (STEP_UP_LIMIT of those in STEP_UP_WINDOW: the code is not even checked)."""
    with _one_at_a_time(conn):
        if _too_many(conn, user, ip, (LOGIN_REFUSED,), LOGIN_LOCKED):
            return "locked"
        if user["totp_secret"] and verify_totp(conn, user["id"], user["totp_secret"], code):
            return "ok"
        audit(conn, user["username"], ip, LOGIN_REFUSED)
        return "wrong"
