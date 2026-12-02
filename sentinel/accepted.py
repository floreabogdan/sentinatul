"""Accepted risks: an admin decides a vulnerability stays on a server (no fix, not reachable,
vendor image) until a date. Accepted findings leave the urgent counts, the dashboard, the mails
and the fix plan totals; the findings list and the vuln page still show them with a badge.

Expiry needs no job: v_findings_due (sentinel/db.py) compares `expires` with today at query time.
"""
import datetime as dt
import sqlite3

from . import stats
from .db import now

DEFAULT_DAYS = 90
MAX_DAYS = 365
REASON_MAX = 300

# An acceptance that still hides findings today.
ACTIVE = "revoked_at IS NULL AND expires >= date('now')"


class AcceptError(ValueError):
    """Bad input (shown to the admin as a 400)."""


def today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def parse_expires(value: str, base: dt.date | None = None) -> str:
    """'' → today + 90 days; otherwise YYYY-MM-DD from today up to today + 365 days."""
    base = base or today()
    value = (value or "").strip()
    if not value:
        return (base + dt.timedelta(days=DEFAULT_DAYS)).isoformat()
    try:
        day = dt.date.fromisoformat(value)
    except ValueError:
        raise AcceptError("Expiry must be a date (YYYY-MM-DD).") from None
    if day < base:
        raise AcceptError("Expiry is in the past.")
    if day > base + dt.timedelta(days=MAX_DAYS):
        raise AcceptError(f"Expiry can be at most {MAX_DAYS} days ahead.")
    return day.isoformat()


def accept(conn: sqlite3.Connection, server_id: int, vuln_id: str, target_id: int | None, reason: str,
           expires: str, username: str) -> int:
    """Store an acceptance (the caller checked access, CSRF and the admin role). Returns its id.

    An active acceptance with the same scope is revoked first, so re-accepting updates reason/expiry."""
    reason = " ".join((reason or "").split())
    if not reason:
        raise AcceptError("A reason is required.")
    if len(reason) > REASON_MAX:
        raise AcceptError(f"Keep the reason under {REASON_MAX} characters.")
    vuln_id = (vuln_id or "").strip()
    if not vuln_id:
        raise AcceptError("Missing vulnerability id.")
    expires = parse_expires(expires)
    if not conn.execute("SELECT 1 FROM findings f JOIN targets t ON t.id = f.target_id"
                        " WHERE f.vuln_id = ? AND t.server_id = ? AND (? IS NULL OR f.target_id = ?) LIMIT 1",
                        (vuln_id, server_id, target_id, target_id)).fetchone():
        raise AcceptError("No such finding on this server" + (" and target." if target_id is not None else "."))
    stamp = now()
    conn.execute(f"UPDATE accepted_risks SET revoked_by = ?, revoked_at = ? WHERE server_id = ? AND vuln_id = ?"
                 f" AND target_id IS ? AND {ACTIVE}", (username, stamp, server_id, vuln_id, target_id))
    cur = conn.execute("INSERT INTO accepted_risks(server_id, vuln_id, target_id, reason, expires, created_by,"
                       " created_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                       (server_id, vuln_id, target_id, reason, expires, username, stamp))
    stats.write_day(conn, server_id)      # today's Fleet numbers without it
    conn.commit()
    return cur.lastrowid


def get(conn: sqlite3.Connection, aid: int) -> sqlite3.Row | None:
    return conn.execute("SELECT a.*, t.name AS target FROM accepted_risks a LEFT JOIN targets t"
                        " ON t.id = a.target_id WHERE a.id = ?", (aid,)).fetchone()


def revoke(conn: sqlite3.Connection, server_id: int, aid: int, username: str) -> None:
    conn.execute("UPDATE accepted_risks SET revoked_by = ?, revoked_at = ? WHERE id = ? AND server_id = ?"
                 " AND revoked_at IS NULL", (username, now(), aid, server_id))
    stats.write_day(conn, server_id)
    conn.commit()


def state(row) -> str:
    """'active' | 'expired' | 'revoked' for one accepted_risks row."""
    if row["revoked_at"]:
        return "revoked"
    return "active" if row["expires"] >= today().isoformat() else "expired"


def in_tids_sql(tids, alias: str = "a") -> str:
    """SQL condition: an acceptance that concerns these targets (None = every acceptance). One for
    every target (NULL) counts when the vulnerability was ever found on one of them."""
    if tids is None:
        return "1"
    ids = ",".join(str(int(t)) for t in sorted(tids)) or "NULL"
    return (f"({alias}.target_id IN ({ids}) OR ({alias}.target_id IS NULL AND EXISTS("
            f"SELECT 1 FROM findings x WHERE x.vuln_id = {alias}.vuln_id AND x.target_id IN ({ids}))))")


def listing(conn: sqlite3.Connection, server_id: int, show_old: bool = False, tids=None) -> list[dict]:
    """Acceptances on a server, active first; with show_old also expired and revoked ones.
    `tids`: only those about these targets, open counts on them only (None = all)."""
    mine = "1" if tids is None else f"f.target_id IN ({','.join(str(int(t)) for t in sorted(tids)) or 'NULL'})"
    rows = conn.execute(
        "SELECT a.*, t.name AS target,"
        " (SELECT COUNT(*) FROM v_findings f WHERE f.server_id = a.server_id AND f.vuln_id = a.vuln_id"
        f"   AND (a.target_id IS NULL OR f.target_id = a.target_id) AND {mine}) AS open"
        " FROM accepted_risks a LEFT JOIN targets t ON t.id = a.target_id"
        f" WHERE a.server_id = ? AND {in_tids_sql(tids)}"
        " ORDER BY a.revoked_at IS NOT NULL, a.expires < date('now'), a.expires, a.id DESC",
        (server_id,)).fetchall()
    out = [dict(r, state=state(r)) for r in rows]
    return out if show_old else [r for r in out if r["state"] == "active"]


def active_for(conn: sqlite3.Connection, server_id: int, vuln_ids, tids=None) -> dict[str, list[dict]]:
    """Active acceptances per vuln id (for badges); `tids` as in listing()."""
    ids = list(dict.fromkeys(vuln_ids))
    out: dict[str, list[dict]] = {}
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        for r in conn.execute(
                f"SELECT a.*, t.name AS target FROM accepted_risks a LEFT JOIN targets t ON t.id = a.target_id"
                f" WHERE a.server_id = ? AND a.vuln_id IN ({','.join('?' * len(chunk))}) AND a.{ACTIVE}"
                f" AND {in_tids_sql(tids)}"
                f" ORDER BY a.expires", (server_id, *chunk)):
            out.setdefault(r["vuln_id"], []).append(dict(r))
    return out


def covers(acc: dict, target_id: int) -> bool:
    return acc["target_id"] is None or acc["target_id"] == target_id


def count_active(conn: sqlite3.Connection, server_id: int) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM accepted_risks WHERE server_id = ? AND {ACTIVE}",
                        (server_id,)).fetchone()[0]


def cache_key(conn: sqlite3.Connection) -> tuple:
    """Changes whenever an acceptance is added, revoked or expires (for cached snapshots)."""
    r = conn.execute(f"SELECT MAX(id), COUNT(revoked_at), SUM({ACTIVE}) FROM accepted_risks").fetchone()
    return (r[0], r[1], r[2], today().isoformat())


def expired_since(conn: sqlite3.Connection, server_id: int, since: str, tids=None) -> list[dict]:
    """Acceptances that lapsed after `since` (ISO timestamp) and still cover open findings, for the digest.

    An acceptance with `expires` = D stops at the end of day D, so it lapsed after `since` when D >= date(since).
    Skipped: revoked ones (a deliberate, audit-logged action) and ones replaced by a newer active acceptance.
    `tids`: only findings on these targets (the recipient's scope); None = all."""
    scope, args = "", [server_id, since]
    if tids is not None:
        if not tids:
            return []
        scope = f" AND f.target_id IN ({','.join('?' * len(tids))})"
        args += sorted(tids)
    rows = conn.execute(
        "SELECT a.*, t.name AS target,"
        " (SELECT COUNT(*) FROM v_findings f WHERE f.server_id = a.server_id AND f.vuln_id = a.vuln_id"
        f"   AND (a.target_id IS NULL OR f.target_id = a.target_id){scope}) AS open"
        " FROM accepted_risks a LEFT JOIN targets t ON t.id = a.target_id"
        " WHERE a.server_id = ? AND a.revoked_at IS NULL AND a.expires < date('now') AND a.expires >= date(?)"
        " AND NOT EXISTS (SELECT 1 FROM accepted_risks n WHERE n.server_id = a.server_id AND n.vuln_id = a.vuln_id"
        f"   AND (n.target_id IS NULL OR n.target_id IS a.target_id) AND n.id <> a.id AND n.{ACTIVE})"
        " ORDER BY a.expires, a.vuln_id", (*args[2:], *args[:2]) if scope else args).fetchall()
    return [dict(r) for r in rows if r["open"]]
