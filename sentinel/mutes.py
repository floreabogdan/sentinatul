"""Mute / accept with expiry (F5): a host check (`check:<key>`) or an event kind (`event:<kind>`) of one server is
known and accepted until a date, with a reason — the same rules as accepted risks (sentinel/accepted.py: default
90 days, at most 365, inclusive expiry, revoke instead of delete).

A muted check stays on the Hardening page with a "Muted" badge but leaves the counts (menu badge, Fleet, Today);
a muted event kind stays on the Activity page with a badge but is not mailed and leaves Today. Expiry needs no job:
every read compares `expires` with today. One item at a time (no bulk mute), by the server's managers and the owner
(host_act).
"""
from __future__ import annotations

import datetime as dt
import re
import sqlite3

from .accepted import AcceptError, parse_expires, today
from .db import now

REASON_MAX = 300
SOON_DAYS = 14
RE_TARGET = re.compile(r"(check|event):[A-Za-z0-9._:/-]{1,120}")
ACTIVE = "revoked_at IS NULL AND expires >= date('now')"


class MuteError(AcceptError):
    """Bad input (a 400)."""


def valid_target(target: str) -> bool:
    return bool(RE_TARGET.fullmatch(target or ""))


def label(target: str) -> str:
    kind, _, what = target.partition(":")
    return f"Host check {what}" if kind == "check" else f"Event kind {what}"


def mute(conn: sqlite3.Connection, server_id: int, target: str, reason: str, expires: str, username: str) -> int:
    """Store a mute (the caller checked CSRF and host_act). An active mute of the same target is revoked first, so
    muting again updates reason / expiry. Returns its id."""
    if not valid_target(target):
        raise MuteError("Unknown check or event kind.")
    reason = " ".join((reason or "").split())
    if not reason:
        raise MuteError("A reason is required.")
    if len(reason) > REASON_MAX:
        raise MuteError(f"Keep the reason under {REASON_MAX} characters.")
    expires = parse_expires(expires)
    stamp = now()
    conn.execute(f"UPDATE mutes SET revoked_by = ?, revoked_at = ? WHERE server_id = ? AND target = ? AND {ACTIVE}",
                 (username, stamp, server_id, target))
    cur = conn.execute("INSERT INTO mutes(server_id, target, reason, expires, created_by, created_at)"
                       " VALUES(?, ?, ?, ?, ?, ?)", (server_id, target, reason, expires, username, stamp))
    conn.commit()
    return cur.lastrowid


def get(conn: sqlite3.Connection, mid: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM mutes WHERE id = ?", (mid,)).fetchone()


def revoke(conn: sqlite3.Connection, server_id: int, mid: int, username: str) -> bool:
    n = conn.execute("UPDATE mutes SET revoked_by = ?, revoked_at = ? WHERE id = ? AND server_id = ?"
                     " AND revoked_at IS NULL", (username, now(), mid, server_id)).rowcount
    conn.commit()
    return bool(n)


def active(conn: sqlite3.Connection, server_id: int) -> dict[str, dict]:
    """target → the active mute of a server."""
    return {r["target"]: dict(r) for r in conn.execute(
        f"SELECT * FROM mutes WHERE server_id = ? AND {ACTIVE} ORDER BY id", (server_id,))}


def state(row) -> str:
    if row["revoked_at"]:
        return "revoked"
    return "active" if row["expires"] >= today().isoformat() else "expired"


def listing(conn: sqlite3.Connection, server_ids, base: dt.date | None = None) -> list[dict]:
    """Active mutes of these servers, those expiring within 14 days first (then by expiry), with `soon`."""
    ids = sorted({int(i) for i in server_ids})
    if not ids:
        return []
    limit = ((base or today()) + dt.timedelta(days=SOON_DAYS)).isoformat()
    rows = conn.execute(f"SELECT m.*, s.slug, s.name AS server_name FROM mutes m JOIN servers s ON s.id = m.server_id"
                        f" WHERE m.server_id IN ({','.join('?' * len(ids))}) AND m.{ACTIVE}"
                        f" ORDER BY m.expires > ?, m.expires, m.id DESC", (*ids, limit)).fetchall()
    return [dict(r, soon=r["expires"] <= limit, label=label(r["target"])) for r in rows]


def mark_checks(settings, server_id: int, checks: list[dict]) -> list[dict]:
    """Host checks with an active mute get `muted` (the mute row); read-only, never fails the page (an old or
    missing database just mutes nothing)."""
    keys = {c["key"] for c in checks if c.get("key")}
    if not keys:
        return checks
    try:
        c = sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True, timeout=5)
        try:
            c.row_factory = sqlite3.Row
            got = active(c, server_id)
        finally:
            c.close()
    except sqlite3.Error:
        return checks
    for ch in checks:
        if ch.get("key") and (m := got.get(f"check:{ch['key']}")):
            ch["muted"] = m
    return checks


def muted_kinds(conn: sqlite3.Connection, server_id: int) -> set[str]:
    return {t[len("event:"):] for t in active(conn, server_id) if t.startswith("event:")}


def split_events(conn: sqlite3.Connection, rows: list) -> tuple[list, list]:
    """(kept, muted): the events whose kind is muted on their server go to the second list."""
    cache: dict[int, set[str]] = {}
    kept, muted = [], []
    for r in rows:
        sid = r["server_id"] or 1
        if sid not in cache:
            cache[sid] = muted_kinds(conn, sid)
        (muted if r["kind"] in cache[sid] else kept).append(r)
    return kept, muted
