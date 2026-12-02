"""Which kinds of mail a person gets from one server (Alix, batch 14).

The mail list (user_scopes: everything / server / projects) says WHAT a person hears about; the kinds say HOW:
urgent alerts (high events: exploited or P1 vulnerabilities, attacks), other alerts (medium events), and the
digest (daily, weekly or off). No row = today's behaviour (all alerts + daily digest), so existing users keep
what they had; a NEW developer on a server starts with urgent alerts + the weekly digest.
"""
from __future__ import annotations

import sqlite3

from .db import now

KINDS: dict[str, tuple[str, str, tuple[str, ...], str]] = {
    "high": ("Urgent alerts", "exploited or P1 vulnerabilities, attacks, risky changes on the host",
             ("on", "off"), "on"),
    "medium": ("Other alerts", "medium events: new P2, warnings from the host audit; at most one mail a day per "
               "server; they also come with the next urgent alert", ("on", "off"), "on"),
    "digest": ("Digest", "what changed, with the top fixes", ("daily", "weekly", "off"), "daily"),
    # automations R3: a proposal waits 4 h for an approver (at most one mail an hour); off by default for developers
    "approvals": ("Waiting approvals", "an action still waits for an approval after 4 hours", ("on", "off"), "on"),
    # probe 2.0 plan 08: Monday mail of the per-project weekly reports (sentinel/projreports.py)
    "weekly_projects": ("Weekly project report", "Monday 08:00: the projects you follow whose numbers changed "
                        "last week, one line each", ("on", "off"), "on"),
}
NEW_DEVELOPER = {"high": "on", "medium": "off", "digest": "weekly", "approvals": "off"}
WEEK_DAYS = 7


def defaults() -> dict[str, str]:
    return {k: v[3] for k, v in KINDS.items()}


def get(conn: sqlite3.Connection, user_id: int | None, server_id: int) -> dict[str, str]:
    out = defaults()
    if user_id is not None:
        role = conn.execute("SELECT role FROM server_members WHERE user_id = ? AND server_id = ?",
                            (user_id, server_id)).fetchone()
        if role and role[0] == "developer":     # approvals: on for the owner and managers, off for developers
            out["approvals"] = "off"
        for r in conn.execute("SELECT kind, value FROM user_mail_kinds WHERE user_id = ? AND server_id = ?",
                              (user_id, server_id)):
            if r["kind"] in KINDS and r["value"] in KINDS[r["kind"]][2]:
                out[r["kind"]] = r["value"]
    return out


def put(conn: sqlite3.Connection, user_id: int, server_id: int, values: dict[str, str], commit: bool = True) -> None:
    for kind, value in values.items():
        if kind in KINDS and value in KINDS[kind][2]:
            conn.execute("INSERT INTO user_mail_kinds(user_id, server_id, kind, value, set_at) VALUES(?, ?, ?, ?, ?)"
                         " ON CONFLICT(user_id, server_id, kind) DO UPDATE SET value = excluded.value,"
                         " set_at = excluded.set_at", (user_id, server_id, kind, value, now()))
    if commit:
        conn.commit()


def from_form(form) -> dict[str, str]:
    """The k_<kind> fields of a mail form."""
    return {k: form.get(f"k_{k}") for k in KINDS if form.get(f"k_{k}")}


def new_member(conn: sqlite3.Connection, user_id: int, server_id: int, role: str) -> None:
    """A developer who joins a server with no choice made yet starts quiet: urgent alerts + weekly digest."""
    if role != "developer":
        return
    if conn.execute("SELECT 1 FROM user_mail_kinds WHERE user_id = ? AND server_id = ?",
                    (user_id, server_id)).fetchone():
        return
    put(conn, user_id, server_id, NEW_DEVELOPER, commit=False)


def for_address(conn: sqlite3.Connection, addr: str, server_id: int) -> dict[str, str]:
    """Kinds for a mail address (a user's e-mail; SENTINEL_MAIL_TO addresses get the defaults)."""
    u = conn.execute("SELECT id FROM users WHERE lower(trim(email)) = lower(trim(?))", (addr,)).fetchone()
    return get(conn, u["id"] if u else None, server_id)


def wants(kinds: dict[str, str], severity: str | None) -> bool:
    return kinds.get("high" if severity in ("critical", "high") else "medium") == "on"
