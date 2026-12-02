"""Triage (F1 + U1): who looks at an event or a CrowdSec alert, how far they got, and the notes they leave.

An object is ("event", events.id) or ("alert", cs_alerts.id), always of one server. No row means `new`. The rights:
- see it: an event its viewer's scope sees (access.sees_event), an alert with host_view;
- set the status / owner: host_act on the server (its managers and the owner); no 2FA (it changes no server);
- add a note: a manager, developer or the owner who sees it; viewers only read.
The owner of an object is one of the people who may see the server (owner_choices). An external client (staff = 0)
is offered, and sees, only non-staff names; a staff owner is shown to him as "Redwood" (DECISIONS: clients see only
their own name).
"""
from __future__ import annotations

import sqlite3

from . import access, auth
from .db import audit, now

STATUSES = ("new", "investigating", "resolved", "false_positive")
LABELS = {"new": "New", "investigating": "Investigating", "resolved": "Resolved", "false_positive": "False positive"}
OPEN = ("new", "investigating")
KINDS = ("event", "alert")
NOTE_MAX = 2000
STAFF_NAME = "Redwood"


class TriageError(ValueError):
    """Bad input (a 400 for the person who sent it)."""


def load(conn: sqlite3.Connection, kind: str, ref, server_id: int) -> sqlite3.Row | None:
    """The event / alert row on this server, or None (also for an unknown kind or a ref of another server)."""
    ref = str(ref)
    if kind not in KINDS or not (ref.isascii() and ref.isdigit()):
        return None
    table = "events" if kind == "event" else "cs_alerts"
    return conn.execute(f"SELECT * FROM {table} WHERE id = ? AND server_id = ?", (int(ref), server_id)).fetchone()


def can_see(conn: sqlite3.Connection, user, srv, kind: str, row) -> bool:
    if row is None:
        return False
    if kind == "alert":
        return access.can(conn, user, srv, "host_view")
    if access.member_role(conn, user, srv["id"]) is None:
        return False
    return access.sees_event(access.view_scope(conn, user, srv), row["scope"])


def can_set(conn: sqlite3.Connection, user, srv) -> bool:
    return access.can(conn, user, srv, "host_act")


def can_note(conn: sqlite3.Connection, user, srv, kind: str, row) -> bool:
    role = access.member_role(conn, user, srv["id"])
    return role in ("manager", "developer", access.SUPERUSER) and can_see(conn, user, srv, kind, row)


def get(conn: sqlite3.Connection, kind: str, ref) -> dict:
    """The triage state of one object; `new` without owner when nobody touched it."""
    r = conn.execute("SELECT * FROM triage WHERE object_kind = ? AND object_ref = ?", (kind, str(ref))).fetchone()
    return dict(r) if r else {"object_kind": kind, "object_ref": str(ref), "status": "new", "owner_id": None,
                              "updated_by": None, "updated_at": None, "resolved_at": None}


def people(conn: sqlite3.Connection, srv) -> list[dict]:
    """Everyone who may see the server: its members and the owner (superadmin), by name."""
    out = {r["id"]: {"id": r["id"], "username": r["username"], "staff": False} for r in access.members(conn, srv["id"])}
    for r in conn.execute("SELECT id, username, email FROM users"):
        if auth.is_superadmin(r):
            out[r["id"]] = {"id": r["id"], "username": r["username"], "staff": True}
    for uid, p in out.items():
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        p["staff"] = auth.is_staff(u)
    return sorted(out.values(), key=lambda p: p["username"].lower())


def owner_choices(conn: sqlite3.Connection, srv, viewer) -> list[dict]:
    """Who the viewer may pick as owner: the server's people; an external client only non-staff ones."""
    every = people(conn, srv)
    if auth.is_staff(viewer):
        return every
    return [p for p in every if not p["staff"] or p["id"] == viewer["id"]]


def owner_name(conn: sqlite3.Connection, owner_id: int | None, viewer) -> str:
    """The owner as this viewer may see it: '' (nobody), the name, or "Redwood" for staff shown to a client."""
    if owner_id is None:
        return ""
    u = conn.execute("SELECT * FROM users WHERE id = ?", (owner_id,)).fetchone()
    if u is None:
        return ""
    if not auth.is_staff(viewer) and auth.is_staff(u) and u["id"] != viewer["id"]:
        return STAFF_NAME
    return u["username"]


def set_state(conn: sqlite3.Connection, user, srv, kind: str, ref, status: str, owner_id: int | None,
              ip: str | None = None) -> dict:
    """Store status + owner (the caller checked CSRF; rights are checked here). Returns the new state.
    Leaving resolved / false_positive clears resolved_at; reaching it stamps it once."""
    row = load(conn, kind, ref, srv["id"])
    if not can_see(conn, user, srv, kind, row) or not can_set(conn, user, srv):
        raise PermissionError("Not allowed on this server.")
    if status not in STATUSES:
        raise TriageError("Unknown status.")
    ref = str(row["id"])                        # '004' and '4' are one object
    old = get(conn, kind, ref)
    # keeping the current owner is not picking one (a client keeps a staff owner, a removed member stays named)
    if owner_id is not None and owner_id != old["owner_id"] \
            and owner_id not in {p["id"] for p in owner_choices(conn, srv, user)}:
        raise TriageError("That person cannot see this server.")
    stamp = now()
    resolved = None if status in OPEN else (old["resolved_at"] if old["status"] not in OPEN else stamp)
    conn.execute("INSERT INTO triage(object_kind, object_ref, server_id, status, owner_id, updated_by, updated_at,"
                 " resolved_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(object_kind, object_ref) DO UPDATE SET"
                 " status = excluded.status, owner_id = excluded.owner_id, updated_by = excluded.updated_by,"
                 " updated_at = excluded.updated_at, resolved_at = excluded.resolved_at",
                 (kind, str(ref), srv["id"], status, owner_id, user["username"], stamp, resolved))
    if old["status"] != status or old["owner_id"] != owner_id:
        who = owner_name(conn, owner_id, user) or "nobody"
        audit(conn, user["username"], ip, "triage", f"{kind} {ref}: {LABELS[status]}, owner {who}",
              server_id=srv["id"])
    conn.commit()
    return get(conn, kind, ref)


def add_note(conn: sqlite3.Connection, user, srv, kind: str, ref, body: str) -> int:
    row = load(conn, kind, ref, srv["id"])
    if not can_note(conn, user, srv, kind, row):
        raise PermissionError("Not allowed on this server.")
    body = (body or "").strip()
    if not body:
        raise TriageError("Write something first.")
    if len(body) > NOTE_MAX:
        raise TriageError(f"Keep a note under {NOTE_MAX} characters.")
    cur = conn.execute("INSERT INTO triage_notes(object_kind, object_ref, server_id, author, at, body)"
                       " VALUES(?, ?, ?, ?, ?, ?)", (kind, str(ref), srv["id"], user["username"], now(), body))
    conn.commit()
    return cur.lastrowid


def notes(conn: sqlite3.Connection, kind: str, ref, viewer) -> list[dict]:
    """The notes, oldest first; a client sees a staff author as "Redwood"."""
    out = []
    for r in conn.execute("SELECT n.*, u.id AS uid FROM triage_notes n LEFT JOIN users u ON u.username = n.author"
                          " WHERE n.object_kind = ? AND n.object_ref = ? ORDER BY n.id", (kind, str(ref))):
        d = dict(r)
        if r["uid"] is not None:
            d["author"] = owner_name(conn, r["uid"], viewer) or r["author"]
        elif not auth.is_staff(viewer):
            d["author"] = STAFF_NAME
        out.append(d)
    return out


def states(conn: sqlite3.Connection, kind: str, refs) -> dict[str, dict]:
    """ref → triage row for the refs that have one (the list pages' status chips)."""
    refs = [str(r) for r in refs]
    out: dict[str, dict] = {}
    for i in range(0, len(refs), 500):
        chunk = refs[i:i + 500]
        for r in conn.execute(f"SELECT * FROM triage WHERE object_kind = ? AND object_ref IN"
                              f" ({','.join('?' * len(chunk))})", (kind, *chunk)):
            out[r["object_ref"]] = dict(r)
    return out


def counts(conn: sqlite3.Connection, kind: str, refs) -> dict[str, int]:
    """The status bar of a list: how many of these objects are in each status (no row = new)."""
    got = states(conn, kind, refs)
    out = {s: 0 for s in STATUSES}
    for ref in {str(r) for r in refs}:
        out[got.get(ref, {}).get("status", "new")] += 1
    return out
