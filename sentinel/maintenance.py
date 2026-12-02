"""Maintenance window per server (research #14): "we are working on it, hold the noise".

- Owner or a manager of the server (host_act) starts it with a required reason, for 1 to 24 hours; anyone who may
  start it may end it early. Start and end are audited and appear in the server's events (low, never mailed).
- It only lowers notifications: medium/high event mails of that server are held (the events stay in the bell,
  Today, the timeline and the digest); critical ones are always mailed; no 30-min reminders. Mails that ask for a
  decision (the 4 h approver mail and the 12 h escalation to Alix, sentinel/nudges.py) are never held. Nothing is hidden,
  muted or skipped otherwise, and it never changes what the probe collects.
"""
from __future__ import annotations

import datetime as dt
import sqlite3

from . import access
from .db import audit

MAX_HOURS = 24


class MaintenanceError(ValueError):
    pass


def _iso(at: dt.datetime) -> str:
    return at.isoformat(timespec="seconds")


def active(conn: sqlite3.Connection, server_id: int, at: dt.datetime | None = None) -> dict | None:
    t = _iso(at or dt.datetime.now(dt.timezone.utc))
    r = conn.execute("SELECT * FROM maintenance WHERE server_id = ? AND ended_at IS NULL AND starts_at <= ?"
                     " AND ends_at > ? ORDER BY id DESC LIMIT 1", (server_id, t, t)).fetchone()
    return dict(r) if r else None


def recent(conn: sqlite3.Connection, server_id: int, n: int = 5) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM maintenance WHERE server_id = ? ORDER BY id DESC LIMIT ?",
                                          (server_id, n))]


def may(conn: sqlite3.Connection, user, srv) -> bool:
    return access.can(conn, user, srv, "host_act")


def start(conn: sqlite3.Connection, user, srv, reason: str, hours: int, ip: str = "",
          at: dt.datetime | None = None) -> dict:
    from .hostaudit import add_event
    if not may(conn, user, srv):
        raise PermissionError("only the owner or a manager of this server")
    reason = " ".join((reason or "").split())[:300]
    if len(reason) < 3:
        raise MaintenanceError("say why: a maintenance window needs a reason")
    if not 1 <= int(hours) <= MAX_HOURS:
        raise MaintenanceError(f"a maintenance window lasts 1 to {MAX_HOURS} hours")
    at = at or dt.datetime.now(dt.timezone.utc)
    if (old := active(conn, srv["id"], at)) is not None:          # a new window replaces the running one
        conn.execute("UPDATE maintenance SET ended_at = ?, ended_by = ? WHERE id = ?",
                     (_iso(at), user["username"], old["id"]))
    ends = at + dt.timedelta(hours=int(hours))
    conn.execute("INSERT INTO maintenance(server_id, reason, starts_at, ends_at, created_by) VALUES(?, ?, ?, ?, ?)",
                 (srv["id"], reason, _iso(at), _iso(ends), user["username"]))
    add_event(conn, "sentinel", "maintenance", "low", f"Maintenance until {_iso(ends)[11:16]} UTC: {reason}",
              f"started by {user['username']}; event mails below critical are held", server_id=srv["id"])
    conn.commit()
    audit(conn, user["username"], ip, "maintenance started", f"{int(hours)} h: {reason}", server_id=srv["id"])
    return active(conn, srv["id"], at)


def end(conn: sqlite3.Connection, user, srv, ip: str = "", at: dt.datetime | None = None) -> bool:
    from .hostaudit import add_event
    if not may(conn, user, srv):
        raise PermissionError("only the owner or a manager of this server")
    at = at or dt.datetime.now(dt.timezone.utc)
    w = active(conn, srv["id"], at)
    if w is None:
        return False
    conn.execute("UPDATE maintenance SET ended_at = ?, ended_by = ? WHERE id = ?", (_iso(at), user["username"], w["id"]))
    add_event(conn, "sentinel", "maintenance", "low", "Maintenance ended", f"ended early by {user['username']}",
              server_id=srv["id"])
    conn.commit()
    audit(conn, user["username"], ip, "maintenance ended", f"early, was: {w['reason']}", server_id=srv["id"])
    return True


def hold(conn: sqlite3.Connection, server_id: int, rows: list[dict], at: dt.datetime | None = None
         ) -> tuple[list[dict], list[dict]]:
    """(mail, held) for the event mail: in a window only critical rows are mailed."""
    if active(conn, server_id, at) is None:
        return rows, []
    return [r for r in rows if r["severity"] == "critical"], [r for r in rows if r["severity"] != "critical"]
