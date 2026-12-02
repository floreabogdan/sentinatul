"""Rescan now (F9 + U16): an owner / manager asks the probe of a server for a fresh scan instead of waiting for the
next timer run.

The request is a row of `rescans`; the probe's next poll (GET /api/probe/v1/actions) gets it in the header
`X-Probe-Rescan: <id>` (picked_at), only when the probe lists `rescan` in its status commands (1.7.0+) and the
upload limit (one bundle per 5 minutes, probeapi.MIN_INTERVAL) would accept it. The probe then collects and
uploads an inventory bundle; the next upload marks it done. One request per server per hour (cooldown), and a
request nobody picked within that hour expires. Not a TOTP action: it changes nothing on the server.
"""
from __future__ import annotations

import datetime as dt
import sqlite3

from . import access, probeapi, servers
from . import jobs
from .db import audit

COOLDOWN = dt.timedelta(hours=1)
FEATURE = "rescan"


class RescanError(ValueError):
    """Refused for a reason the user can act on (a 400 / flash)."""


def _now(now):
    return now or dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="seconds")


def can(conn: sqlite3.Connection, user, srv) -> bool:
    """Owner (superuser) and the server's managers: the same right as other host actions."""
    return access.can(conn, user, srv, "host_act")


def supported(srv) -> bool:
    return servers.uses_probe(srv) and servers.supports(servers.probe_info(srv), FEATURE)


def last(conn: sqlite3.Connection, server_id: int):
    return conn.execute("SELECT * FROM rescans WHERE server_id = ? ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()


def request(conn: sqlite3.Connection, user, srv, ip: str | None = None, now: dt.datetime | None = None) -> int:
    if not can(conn, user, srv):
        raise PermissionError("Only the owner and the server's managers may ask for a rescan.")
    if servers.is_archived(srv):
        raise RescanError("The server is archived.")
    if not supported(srv):
        raise RescanError("This needs probe 1.7.0 or newer on the server.")
    now_ = _now(now)
    prev = last(conn, srv["id"])
    if prev and now_ - servers.parse_time(prev["requested_at"]) < COOLDOWN:
        raise RescanError("A rescan was asked less than an hour ago.")
    cur = conn.execute("INSERT INTO rescans(server_id, requested_by, requested_at) VALUES(?, ?, ?)",
                       (srv["id"], user["username"], _iso(now_)))
    audit(conn, user["username"], ip, "rescan", "asked the probe for a fresh scan", server_id=srv["id"])
    conn.commit()
    jobs.safe(jobs.start, conn, "rescan", srv["id"], total=2, by_user=user["username"], ref=str(cur.lastrowid),
              step="asked", state="queued")
    return cur.lastrowid


def pick(conn: sqlite3.Connection, srv, status: dict | None, now: dt.datetime | None = None) -> int | None:
    """In the poll: the id of the open request to hand out now (marked picked), or None. `status` is what the probe
    reports in this poll (or the last stored report)."""
    if not servers.supports(status, FEATURE) or probeapi.too_soon(srv, _now(now)):
        return None
    now_ = _now(now)
    row = conn.execute("SELECT * FROM rescans WHERE server_id = ? AND picked_at IS NULL AND requested_at >= ?"
                       " ORDER BY id DESC LIMIT 1", (srv["id"], _iso(now_ - COOLDOWN))).fetchone()
    if not row:
        return None
    n = conn.execute("UPDATE rescans SET picked_at = ? WHERE id = ? AND picked_at IS NULL",
                     (_iso(now_), row["id"])).rowcount
    conn.commit()
    if n:
        jobs.safe(jobs.advance_ref, conn, "rescan", row["id"], done=1, step="picked up by the probe")
    return row["id"] if n else None


def on_upload(conn: sqlite3.Connection, server_id: int, now: dt.datetime | None = None) -> None:
    """A bundle arrived: the handed-out rescans of this server are done."""
    ids = [r[0] for r in conn.execute("SELECT id FROM rescans WHERE server_id = ? AND picked_at IS NOT NULL"
                                      " AND done_at IS NULL", (server_id,))]
    conn.execute("UPDATE rescans SET done_at = ? WHERE server_id = ? AND picked_at IS NOT NULL AND done_at IS NULL",
                 (_iso(_now(now)), server_id))
    conn.commit()
    for rid in ids:
        jobs.safe(jobs.finish_ref, conn, "rescan", rid, True, "The fresh inventory is in.", step="results imported")


def state(conn: sqlite3.Connection, server_id: int, now: dt.datetime | None = None) -> dict:
    """{"state": none|requested|running|done|expired|no-answer, "row", "cooldown": bool, "until": iso | None}."""
    now_ = _now(now)
    row = last(conn, server_id)
    if not row:
        return {"state": "none", "row": None, "cooldown": False, "until": None}
    asked = servers.parse_time(row["requested_at"])
    until = asked + COOLDOWN
    if row["done_at"]:
        st = "done"
    elif row["picked_at"]:
        st = "running" if now_ - servers.parse_time(row["picked_at"]) < COOLDOWN else "no-answer"
    else:
        st = "requested" if now_ < until else "expired"
    return {"state": st, "row": dict(row), "cooldown": now_ < until, "until": _iso(until)}
