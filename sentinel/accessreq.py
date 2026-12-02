"""Access requests: a developer or manager asks for a role on another server; that server's managers
(the owner when it has none) approve or reject. No web code: the routes check CSRF, write the audit
row and send the mails; every rule about who may ask and who may decide is here (spec §4, §7.5)."""
from __future__ import annotations

import datetime as dt
import sqlite3

from . import access, servers
from .auth import SUPERADMIN_EMAIL, is_superadmin
from .db import LOCAL_SERVER, now

REQUEST_ROLES = ("developer", "viewer")       # a manager is made by a manager or the owner, never asked for
NOTE_MAX = 500
ASK_LIMIT = 3               # new requests per user and server within ASK_WINDOW (cancelled ones count too)
ASK_WINDOW = dt.timedelta(hours=24)
STATUSES = ("pending", "approved", "rejected", "cancelled")

_SELECT = ("SELECT r.*, u.username, u.email, s.name AS server_name, s.slug, s.alias AS server_alias"
           " FROM access_requests r"
           " JOIN users u ON u.id = r.user_id LEFT JOIN servers s ON s.id = r.server_id")


def server_label(req) -> str:
    """The request's server named like everywhere else ("display name · alias"); "server #<id>" once removed."""
    if req["slug"] is None:
        return f"server #{req['server_id']}"
    return servers.label({"name": req["server_name"], "slug": req["slug"], "alias": req["server_alias"]})


class RequestError(ValueError):
    """A request that breaks a rule; the message is shown to the user as is."""


def get(conn: sqlite3.Connection, req_id: int) -> sqlite3.Row | None:
    """The request with username, email, server_name and slug; None when unknown."""
    return conn.execute(f"{_SELECT} WHERE r.id = ?", (req_id,)).fetchone()


def archived(conn: sqlite3.Connection, server_id: int) -> bool:
    row = conn.execute("SELECT archived_at FROM servers WHERE id = ?", (server_id,)).fetchone()
    return bool(row and row[0])


def cancel_for_archive(conn: sqlite3.Connection, server_id: int, by: str | None) -> int:
    """The server is being archived: its pending requests are closed (cancelled), in the caller's transaction
    (servers.archive commits). Returns how many."""
    return conn.execute("UPDATE access_requests SET status = 'cancelled', decided_by = ?, decided_at = ?"
                        " WHERE server_id = ? AND status = 'pending'", (by or "sentinel", now(), server_id)).rowcount


def can_request(conn: sqlite3.Connection, user) -> bool:
    """Only a Redwood developer or manager of a server he can see; never the owner (he has every server), never
    an external client, a viewer or an account without a server (they come by invite only)."""
    if not user or is_superadmin(user):
        return False
    if not ("staff" in user.keys() and user["staff"]):
        return False        # an external client never learns which other servers exist (Alix batch 14)
    roles = access.memberships(conn, user["id"])
    return any(roles.get(s["id"]) in ("developer", "manager") for s in access.visible_servers(conn, user))


def requestable(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """Enabled servers where the user is not a member and has no pending request."""
    if not can_request(conn, user):
        return []
    return conn.execute(
        "SELECT * FROM servers s WHERE s.enabled = 1 AND s.shadow_of IS NULL"
        " AND s.id NOT IN (SELECT server_id FROM server_members WHERE user_id = ?)"
        " AND s.id NOT IN (SELECT server_id FROM access_requests WHERE user_id = ? AND status = 'pending')"
        " ORDER BY s.id", (user["id"], user["id"])).fetchall()


def create(conn: sqlite3.Connection, user, server_id: int, role: str, note: str) -> int:
    if not can_request(conn, user):
        raise RequestError("Only developers and managers can ask for access to another server.")
    if role not in REQUEST_ROLES:
        raise RequestError("Ask for developer or viewer access.")
    if server_id not in {s["id"] for s in requestable(conn, user)}:
        raise RequestError("You cannot ask for that server: you are already on it, a request is waiting,"
                           " or it does not exist.")
    since = (dt.datetime.now(dt.timezone.utc) - ASK_WINDOW).isoformat(timespec="seconds")
    if conn.execute("SELECT COUNT(*) FROM access_requests WHERE user_id = ? AND server_id = ? AND created_at >= ?",
                    (user["id"], server_id, since)).fetchone()[0] >= ASK_LIMIT:
        raise RequestError(f"You already asked for that server {ASK_LIMIT} times in the last 24 hours."
                           " Wait a day, or ask its managers directly.")
    cur = conn.execute("INSERT INTO access_requests(user_id, server_id, role, note, created_at)"
                       " VALUES(?, ?, ?, ?, ?)",
                       (user["id"], server_id, role, (note or "").strip()[:NOTE_MAX] or None, now()))
    conn.commit()
    return cur.lastrowid


def approvers(conn: sqlite3.Connection, server_id: int) -> list[sqlite3.Row]:
    """Who decides a request on that server (and gets its mail): its managers while they can decide it, i.e.
    the server is enabled or this host (as access.managed_servers); else the owner account(s)."""
    rows = conn.execute("SELECT u.* FROM users u JOIN server_members m ON m.user_id = u.id"
                        " JOIN servers s ON s.id = m.server_id"
                        " AND ((s.enabled = 1 AND s.shadow_of IS NULL) OR s.id = ?)"   # rs-shadow: the owner decides
                        " WHERE m.server_id = ? AND m.role = 'manager' ORDER BY u.username",
                        (LOCAL_SERVER, server_id)).fetchall()
    return rows or conn.execute("SELECT * FROM users WHERE lower(trim(email)) = ? ORDER BY username",
                                (SUPERADMIN_EMAIL,)).fetchall()


def may_decide(conn: sqlite3.Connection, user, req) -> bool:
    """The owner: any request; a manager: requests on the servers he manages."""
    if not user or req is None:
        return False
    if is_superadmin(user):
        return True
    return req["server_id"] in {s["id"] for s in access.managed_servers(conn, user)}


def pending_for(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """Pending requests this user may decide, oldest first."""
    if not user:
        return []
    if is_superadmin(user):
        return conn.execute(f"{_SELECT} WHERE r.status = 'pending' ORDER BY r.created_at, r.id").fetchall()
    ids = [s["id"] for s in access.managed_servers(conn, user)]
    if not ids:
        return []
    return conn.execute(f"{_SELECT} WHERE r.status = 'pending' AND r.server_id IN ({','.join('?' * len(ids))})"
                        " ORDER BY r.created_at, r.id", ids).fetchall()


def mine(conn: sqlite3.Connection, user, limit: int = 20) -> list[sqlite3.Row]:
    """The user's own requests, newest first."""
    return conn.execute(f"{_SELECT} WHERE r.user_id = ? ORDER BY r.created_at DESC, r.id DESC LIMIT ?",
                        (user["id"], limit)).fetchall()


def _close(conn: sqlite3.Connection, req_id: int, status: str, by: str, role: str | None) -> None:
    """pending → status, once: a second decision (another tab, another manager) finds nothing to change."""
    cur = conn.execute("UPDATE access_requests SET status = ?, decided_by = ?, decided_at = ?, decided_role = ?"
                       " WHERE id = ? AND status = 'pending'", (status, by, now(), role, req_id))
    if cur.rowcount != 1:
        conn.rollback()
        raise RequestError("That request is already decided.")


def decide(conn: sqlite3.Connection, req_id: int, actor, approve: bool, role: str | None = None,
           projects=()) -> sqlite3.Row:
    """Approve (role and projects, written like an accepted invite: role, projects and the first mail
    list) or reject a pending request. The caller has checked may_decide (404); it is checked again."""
    req = get(conn, req_id)
    if not may_decide(conn, actor, req):
        raise RequestError("You cannot decide that request.")
    if req["status"] != "pending":
        raise RequestError("That request is already decided.")
    if not approve:
        _close(conn, req_id, "rejected", actor["username"], None)
        conn.commit()
        return get(conn, req_id)
    if req["slug"] is None:         # the server was removed meanwhile: nothing to grant, only reject
        raise RequestError("That server no longer exists: reject the request.")
    if archived(conn, req["server_id"]):     # read-only for good (probe fleet, review M-10)
        raise RequestError("The server is archived (read-only): reject the request.")
    if role not in access.ROLES:
        raise RequestError("Pick a role: manager, developer or viewer.")
    from .insights import snapshot
    items = {str(x) for x in projects}
    if items - ({access.ALL, access.HOST} | set(snapshot(conn, req["server_id"]).areas_by_key)):
        raise RequestError("Unknown project.")
    if access.ALL in items:        # all projects (and the host if ticked) replaces a list, as in the invite form
        items = {access.ALL} | (items & {access.HOST})
    requester = conn.execute("SELECT * FROM users WHERE id = ?", (req["user_id"],)).fetchone()
    if not can_request(conn, requester):     # demoted or removed since he asked: viewers come by invite only
        raise RequestError(f"{req['username']} is no longer developer or manager on any server:"
                           " reject this request.")
    if req["server_id"] in access.memberships(conn, req["user_id"]):
        raise RequestError(f"{req['username']} is already on {server_label(req)}: change the role"
                           " on the user page, or reject this request.")
    # one transaction: status, role, projects and the first mail list land together or not at all
    # (access.set_member / set_projects commit on their own, so their two statements are written here)
    uid, sid, by, ts = req["user_id"], req["server_id"], actor["username"], now()
    try:
        _close(conn, req_id, "approved", by, role)
        conn.execute("INSERT INTO server_members(user_id, server_id, role, added_by, added_at) VALUES(?, ?, ?, ?, ?)",
                     (uid, sid, role, by, ts))
        conn.execute("DELETE FROM user_projects WHERE user_id = ? AND server_id = ?", (uid, sid))
        conn.executemany("INSERT INTO user_projects(user_id, server_id, item, assigned_by, assigned_at)"
                         " VALUES(?, ?, ?, ?, ?)", [(uid, sid, it, by, ts) for it in sorted(items)])
        access.set_scopes(conn, uid, sid, items)
    except Exception:
        conn.rollback()
        raise
    conn.commit()
    return get(conn, req_id)


def cancel(conn: sqlite3.Connection, req_id: int, user) -> None:
    """The requester withdraws his own pending request."""
    req = get(conn, req_id)
    if req is None or not user or req["user_id"] != user["id"]:
        raise RequestError("Unknown request.")
    if req["status"] != "pending":
        raise RequestError("That request is already decided.")
    _close(conn, req_id, "cancelled", user["username"], None)
    conn.commit()
