"""Reminders for what waits on a person (plans/automations-ideas.md R3, research #14). Mail only; nothing acts.

- A proposal still waiting after 4 h: one mail to each person who may approve it and keeps the `approvals` mail
  kind on (all due proposals in one mail; at most one such mail per address and hour).
- Any proposal still waiting after 12 h, whoever made it (a rule, the AI or a person): one mail to Alix (all due
  proposals in one mail; each proposal once; at most one such mail per hour).
- Both approval mails go out during a maintenance window too: they ask for a decision, they are not alerts.
- A critical event nobody acknowledged (triage still "new", kind not muted) 30 min after it happened: one
  reminder to the people its first mail went to, with a link to the event in the triage queue. Not during a
  maintenance window. Only events of the last 6 h, so a restarted watcher never mails a backlog.

Every mail is one row in `mail_log` per (address, ref) (msg = 0, a marker); that row is also what makes each
reminder one-time. The mail itself is one more row (msg = 1, mailer.post), the one that is counted.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import sqlite3

from . import access, links, mailer, mailkinds, mutes, nav, servers
from .config import SUPERADMIN_EMAIL, Settings
from .db import now

log = logging.getLogger(__name__)

APPROVAL_H = 4
OWNER_H = 12
REMIND_MIN = 30
REMIND_MAX_H = 6


def _iso(at: dt.datetime, **delta) -> str:
    return (at - dt.timedelta(**delta)).isoformat(timespec="seconds")


def logged(conn: sqlite3.Connection, kind: str, ref: str, addr: str | None = None) -> bool:
    sql, args = "SELECT 1 FROM mail_log WHERE kind = ? AND ref = ?", [kind, ref]
    if addr is not None:
        sql, args = sql + " AND lower(addr) = lower(?)", args + [addr]
    return conn.execute(sql, args).fetchone() is not None


def _recent(conn: sqlite3.Connection, kind: str, addr: str, at: dt.datetime) -> bool:
    return conn.execute("SELECT 1 FROM mail_log WHERE kind = ? AND lower(addr) = lower(?) AND ts >= ? AND ok = 1",
                        (kind, addr, _iso(at, hours=1))).fetchone() is not None


def log_mail(conn: sqlite3.Connection, kind: str, addr: str, server_id: int | None, ref: str, subject: str,
             ok: bool) -> None:
    conn.execute("INSERT INTO mail_log(ts, kind, addr, server_id, ref, subject, ok) VALUES(?, ?, ?, ?, ?, ?, ?)",
                 (now(), kind, addr, server_id, ref, subject[:200], int(ok)))


def _send(conn, settings, kind, addr, server_id, refs, subject, body, link, button) -> bool:
    html = mailer.render("message.html", title=subject, body=body, link=link, button=button,
                         base_url=settings.base_url)
    try:
        mailer.post(conn, settings, kind, addr, subject, f"{body}\n\n{link}\n", html, server_id)
        ok = True
    except Exception as e:  # noqa: BLE001 - logged; the next round tries again
        log.warning("%s mail to %s failed: %s", kind, addr, e)
        ok = False
    for ref in refs:
        log_mail(conn, kind, addr, server_id, ref, subject, ok)
    conn.commit()
    return ok


def approvers(conn: sqlite3.Connection, srv, a: dict) -> list[str]:
    """E-mails of the people who may approve `a` and want the `approvals` mail there."""
    out = []
    for u in conn.execute("SELECT * FROM users WHERE email IS NOT NULL AND email <> '' ORDER BY id"):
        if access.may_act(conn, u, srv, a["kind"], a["params"]) \
                and mailkinds.get(conn, u["id"], srv["id"]).get("approvals") == "on":
            out.append(u["email"])
    return out


def approvals(conn: sqlite3.Connection, settings: Settings, at: dt.datetime) -> int:
    """Stage 1 (4 h, approvers) and stage 2 (12 h, every proposal, Alix). Returns mails sent."""
    rows = [{**dict(r), "params": json.loads(r["params"])} for r in conn.execute(
        "SELECT * FROM actions WHERE status = 'proposed' AND proposed_at <= ? ORDER BY proposed_at",
        (_iso(at, hours=APPROVAL_H),))]
    due: dict[str, list] = {}
    for a in rows:
        srv = servers.get(conn, a["server_id"])
        if srv is None or servers.is_archived(srv):
            continue
        for addr in approvers(conn, srv, a):
            if not logged(conn, "approvals", a["id"], addr):
                due.setdefault(addr, []).append((a, srv))
    sent = 0
    for addr, items in due.items():
        if _recent(conn, "approvals", addr, at):           # one mail per address and hour; the rest next hour
            continue
        a, srv = items[0]
        n = len(items)
        subject = (f"{mailer.subject_prefix(srv)} {a['summary']} waits for approval" if n == 1
                   else f"[Sentinel] {n} proposals wait for approval")
        body = "Waiting for more than 4 hours: " + "; ".join(
            f"{x['summary']} on {servers.label(s)} (proposed by {x['proposed_by']})" for x, s in items[:10]) + \
            f". Proposals expire after {settings.action_hours} hours."
        link = settings.base_url + (links.action(srv["slug"], a["id"]) if n == 1 else nav.server_path(srv["slug"], "/actions"))
        sent += _send(conn, settings, "approvals", addr, srv["id"] if n == 1 else None, [x["id"] for x, _ in items],
                      subject, body, link, "Open the proposal" if n == 1 else "Open Actions")
    sent += _owner(conn, settings, rows, at)
    return sent


def proposer(a: dict) -> str:
    """Who proposed `a`, in plain words: a rule, the AI or a person."""
    by = a.get("proposed_by") or ""
    if a.get("rule") or by.startswith("rule:"):
        return f"the rule {a.get('rule') or by[5:]}"
    return "the AI" if by == "ai" else by or "someone"


def _owner(conn: sqlite3.Connection, settings: Settings, rows: list[dict], at: dt.datetime) -> int:
    """Stage 2: every proposal (rule, AI or person) still waiting after 12 h, in one mail to Alix. Each proposal
    once (mail_log ref), at most one such mail per hour; what is left goes the next hour."""
    items = []
    for a in rows:
        if a["proposed_at"] > _iso(at, hours=OWNER_H) or logged(conn, "approvals-owner", a["id"]):
            continue
        srv = servers.get(conn, a["server_id"])
        if srv is None or servers.is_archived(srv):
            continue
        items.append((a, srv))
    if not items or _recent(conn, "approvals-owner", SUPERADMIN_EMAIL, at):
        return 0
    a, srv = items[0]
    n = len(items)
    if n == 1:
        subject = f"{mailer.subject_prefix(srv)} Nobody approved: {a['summary']}"
        body = (f"Proposed by {proposer(a)} {OWNER_H} hours ago and nobody decided yet. {a['reason'] or ''}"
                f" It expires after {settings.action_hours} hours.")
    else:
        subject = f"[Sentinel] Nobody approved {n} proposals"
        body = (f"Waiting for more than {OWNER_H} hours: " + "; ".join(
            f"{x['summary']} on {servers.label(s)} (proposed by {proposer(x)})" for x, s in items[:10])
            + (f"; and {n - 10} more" if n > 10 else "")
            + f". Proposals expire after {settings.action_hours} hours.")
    link = settings.base_url + (links.action(srv["slug"], a["id"]) if n == 1 else nav.server_path(srv["slug"], "/actions"))
    return int(_send(conn, settings, "approvals-owner", SUPERADMIN_EMAIL, srv["id"] if n == 1 else None,
                     [x["id"] for x, _ in items], subject, body, link,
                     "Open the proposal" if n == 1 else "Open Actions"))


def _unacknowledged(conn: sqlite3.Connection, at: dt.datetime) -> list[dict]:
    rows = [dict(r) for r in conn.execute(
        "SELECT e.* FROM events e LEFT JOIN triage t ON t.object_kind = 'event' AND t.object_ref = CAST(e.id AS TEXT)"
        " WHERE e.severity = 'critical' AND e.notified_at IS NOT NULL AND e.ts <= ? AND e.ts >= ?"
        " AND COALESCE(t.status, 'new') = 'new' ORDER BY e.id",
        (_iso(at, minutes=REMIND_MIN), _iso(at, hours=REMIND_MAX_H)))]
    kept, _ = mutes.split_events(conn, rows)
    from . import maintenance        # an event of a maintenance window was not mailed: no reminder for it either
    return [r for r in kept if not logged(conn, "reminder", str(r["id"]))
            and maintenance.active(conn, r["server_id"] or servers.LOCAL_SERVER,
                                   dt.datetime.fromisoformat(r["ts"])) is None]


def reminders(conn: sqlite3.Connection, settings: Settings, at: dt.datetime) -> int:
    """One reminder per unacknowledged critical event, to the people its event mail went to."""
    by_server: dict[int, list] = {}
    for r in _unacknowledged(conn, at):
        by_server.setdefault(r["server_id"] or servers.LOCAL_SERVER, []).append(r)
    sent = 0
    for sid, rows in by_server.items():
        srv = servers.get(conn, sid)
        if srv is None or mailer._quiet(srv) or held(conn, sid, at):
            for r in rows:      # never later: a reminder after the window would be noise
                log_mail(conn, "reminder", "", sid, str(r["id"]), "held", False)
            conn.commit()
            continue
        for addr, scopes in mailer.recipients(conn, settings, srv):
            kinds = mailkinds.for_address(conn, addr, sid)
            mine = [r for r in rows if mailkinds.wants(kinds, r["severity"])
                    and mailer.in_scope(scopes, r.get("scope"))]
            if not mine:
                continue
            n = len(mine)
            subject = (f"{mailer.subject_prefix(srv)} Still not looked at: {mine[0]['title']}" if n == 1
                       else f"{mailer.subject_prefix(srv)} Still not looked at: {n} critical events")
            body = (f"Nobody set a status on {'this critical event' if n == 1 else 'these critical events'} in "
                    f"{REMIND_MIN} minutes: " + "; ".join(f"{r['title']} ({r['ts'][11:16]} UTC)" for r in mine[:10])
                    + ". Open it and choose Investigating, Resolved or False positive. There is no second reminder.")
            link = settings.base_url + (links.event(srv["slug"], mine[0]) if n == 1
                                        else nav.server_path(srv["slug"], "/triage?triage=new"))
            sent += _send(conn, settings, "reminder", addr, sid, [str(r["id"]) for r in mine], subject, body, link,
                          "Open the event" if n == 1 else "Open the triage queue")
        for r in rows:       # one reminder per event, also when nobody wanted it
            if not logged(conn, "reminder", str(r["id"])):
                log_mail(conn, "reminder", "", sid, str(r["id"]), "no recipient", False)
        conn.commit()
    return sent


def held(conn: sqlite3.Connection, server_id: int, at: dt.datetime) -> bool:
    """A maintenance window holds the reminders of that server (sentinel/maintenance.py)."""
    from . import maintenance
    return maintenance.active(conn, server_id, at) is not None


def run(conn: sqlite3.Connection, settings: Settings, at: dt.datetime | None = None) -> dict:
    at = at or dt.datetime.now(dt.timezone.utc)
    return {"approvals": approvals(conn, settings, at), "reminders": reminders(conn, settings, at)}
