"""Alerts to Microsoft Teams: cards posted to Workflows webhook links (design 2026-11-30, section 2).

A link is a secret: it is stored as it is, shown only as mask(url), and never written to audit, logs or errors.
"""
import datetime as dt
import hashlib
import json
import logging
import re
import sqlite3
import time
from urllib.parse import parse_qsl, urlsplit

import httpx

from . import links, mailer, maintenance, mutes, nav
from . import servers as servers_mod
from .config import SUPERADMIN_EMAIL
from .db import LOCAL_SERVER
from .db import now as db_now

log = logging.getLogger("sentinel.teams")

HOSTS = (".powerplatform.com", ".logic.azure.com")      # the only hosts a Workflows link can have
URL_MAX = 2000
BAD_URL = ("That is not a Teams Workflows link. It must start with https:// and its host must end with "
           ".powerplatform.com or .logic.azure.com.")
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?")
_URL_CHARS = re.compile(r"[\x21-\x7e]+")                 # printable ASCII, no space
CARD_MAX = 20_000                                        # bytes of one card as JSON (Teams allows 28 KB a message)
_COLOR = {"critical": "Attention", "high": "Attention", "medium": "Warning"}
TIMEOUT = 10.0                                           # seconds for one post
OK = (200, 202)                                          # Workflows answers 202
SEVERITIES = ("high", "medium")                          # teams_hooks.min_severity
NAME_MAX = 60
WINDOW_H = 24                                            # older events are never sent
_RANK = {"critical": 0, "high": 1, "medium": 2}
MAX_CARDS = 10                                           # cards to one link in one round
PAUSE = 0.3                                              # seconds between two posts (Teams refuses above 4 a second)
STOP = (0, 429)                                          # no answer / too many requests: leave the link this round
MORE_NOTE = "Sentinel sends at most 10 cards to one link in one round. Open Sentinel to see the others."
FAIL_MAIL = 5                                            # the owner is mailed when fails reaches this


class TeamsError(ValueError):
    """A sentence the page shows as it is. It never holds the link."""


def valid_url(url) -> bool:
    """True only for an https link to a Power Automate host, default port, no user-info (the SSRF guard)."""
    if not isinstance(url, str) or not 0 < len(url) <= URL_MAX or not _URL_CHARS.fullmatch(url) or "\\" in url:
        return False
    try:
        parts = urlsplit(url)
        port, host = parts.port, (parts.hostname or "")
    except ValueError:
        return False
    if parts.scheme != "https" or "@" in parts.netloc or port not in (None, 443):
        return False
    return bool(_HOST.fullmatch(host)) and host.endswith(HOSTS)


def mask(url: str) -> str:
    """What a page may show of a link: its host, an ellipsis, its last 4 characters."""
    url = url or ""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        host = ""
    return f"{host}…{url[-4:]}"


def _plain(text, limit: int) -> str:
    """One line, no Markdown link, at most `limit` characters."""
    t = " ".join(str(text if text is not None else "").split()).replace("](", "] (")
    return t if len(t) <= limit else t[:limit - 1] + "…"


def card(title, severity, facts, note, link, button="Open in Sentinel") -> dict:
    """An Adaptive Card 1.4: a bold title, a list of facts, a note, one button that opens `link`.
    Texts are cut (300 characters, then half as long again and again) until the JSON is at most CARD_MAX bytes."""
    cut = 300
    while True:
        body = [{"type": "TextBlock", "text": _plain(title, cut) or "Sentinel alert", "weight": "Bolder",
                 "size": "Medium", "wrap": True, "color": _COLOR.get(severity, "Default")}]
        rows = [{"title": _plain(k, 40), "value": _plain(v, cut)} for k, v in list(facts or [])[:8]
                if _plain(v, cut)]
        if rows:
            body.append({"type": "FactSet", "facts": rows})
        if _plain(note, cut):
            body.append({"type": "TextBlock", "text": _plain(note, cut), "wrap": True, "isSubtle": True})
        out = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
               "version": "1.4", "body": body}
        if link:
            out["actions"] = [{"type": "Action.OpenUrl", "title": _plain(button, 40) or "Open in Sentinel",
                               "url": str(link)[:2000]}]
        if len(json.dumps(out).encode()) <= CARD_MAX or cut <= 20:
            return out
        cut //= 2


def message(card: dict) -> dict:
    """The JSON body a Workflows webhook expects: one message with one Adaptive Card."""
    return {"type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


def _safe(text, url: str, limit: int = 120) -> str:
    """One short line that holds no part of the link (the whole link, its path, its query, a query value)."""
    t = " ".join(str(text or "").split())
    try:
        parts = urlsplit(url or "")
        secrets = [url, parts.path, parts.query, *[v for _, v in parse_qsl(parts.query)]]
    except ValueError:
        secrets = [url]
    for s in sorted({s for s in secrets if s and len(s) >= 6}, key=len, reverse=True):
        t = t.replace(s, "[link]")
    return t[:limit]


def post(url, card, client=None) -> tuple[int, str]:
    """POST one card to a Workflows link. Returns (status, error): (202, "") when Teams took it, (0, reason) when
    there was no HTTP answer. Never raises, never follows a redirect, and the error never holds the link."""
    if not valid_url(url):
        return 0, "link refused"
    try:
        if client is not None:
            r = client.post(url, json=message(card), timeout=TIMEOUT, follow_redirects=False)
        else:
            with httpx.Client(timeout=TIMEOUT, follow_redirects=False) as c:
                r = c.post(url, json=message(card))
    except Exception as e:  # noqa: BLE001 - the round must go on; an httpx message can hold the link
        return 0, type(e).__name__
    if r.status_code in OK:
        return r.status_code, ""
    return r.status_code, _safe(r.text, url)


def _name(name) -> str:
    name = " ".join(str(name or "").split())
    if not name:
        raise TeamsError("Give the link a name.")
    if "://" in name or "sig=" in name:
        raise TeamsError("The name must not hold a link: paste the link in the Link field.")
    if len(name) > NAME_MAX:
        raise TeamsError(f"Keep the name under {NAME_MAX} characters.")
    return name


def add(conn: sqlite3.Connection, name, url, min_severity, approvals, all_servers, by: str) -> int:
    """Store a new link (enabled, no routes yet). Returns its id. Raises TeamsError with the sentence to show."""
    name = _name(name)
    if min_severity not in SEVERITIES:
        raise TeamsError("Choose which alerts the link gets.")
    url = str(url or "").strip()
    if not valid_url(url):
        raise TeamsError(BAD_URL)
    cur = conn.execute("INSERT INTO teams_hooks(name, url, min_severity, approvals, all_servers, created_by,"
                       " created_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                       (name, url, min_severity, int(bool(approvals)), int(bool(all_servers)), by, db_now()))
    conn.commit()
    return cur.lastrowid


def update(conn: sqlite3.Connection, hid: int, name, min_severity, approvals, all_servers, enabled,
           url: str = "") -> bool:
    """Change a link; an empty `url` keeps the stored one. The fail count starts again from 0."""
    name = _name(name)
    if min_severity not in SEVERITIES:
        raise TeamsError("Choose which alerts the link gets.")
    url = str(url or "").strip()
    if url and not valid_url(url):
        raise TeamsError(BAD_URL)
    sql = ("UPDATE teams_hooks SET name = ?, min_severity = ?, approvals = ?, all_servers = ?, enabled = ?,"
           " fails = 0, last_error = ''")
    args = [name, min_severity, int(bool(approvals)), int(bool(all_servers)), int(bool(enabled))]
    if url:
        sql, args = sql + ", url = ?", [*args, url]
    n = conn.execute(sql + " WHERE id = ?", (*args, hid)).rowcount
    conn.commit()
    return bool(n)


def set_routes(conn: sqlite3.Connection, hid: int, server_id: int, whole, keys) -> None:
    """Replace what the link gets from ONE server: the whole server, or the given project keys, or nothing."""
    conn.execute("DELETE FROM teams_routes WHERE hook_id = ? AND server_id = ?", (hid, server_id))
    rows = [""] if whole else sorted({str(k) for k in keys if k})
    conn.executemany("INSERT INTO teams_routes(hook_id, server_id, project_key) VALUES(?, ?, ?)",
                     [(hid, server_id, k) for k in rows])
    conn.commit()


def delete(conn: sqlite3.Connection, hid: int) -> bool:
    """Remove a link with its routes and its log (a later link may get the same id: nothing of this one stays)."""
    n = conn.execute("DELETE FROM teams_hooks WHERE id = ?", (hid,)).rowcount
    conn.execute("DELETE FROM teams_routes WHERE hook_id = ?", (hid,))
    conn.execute("DELETE FROM teams_log WHERE hook_id = ?", (hid,))
    conn.commit()
    return bool(n)


def get(conn: sqlite3.Connection, hid: int) -> sqlite3.Row | None:
    """The stored row WITH the link: only for code that posts. Pages use public() or listing()."""
    return conn.execute("SELECT * FROM teams_hooks WHERE id = ?", (hid,)).fetchone()


def _routes(conn: sqlite3.Connection, hid: int) -> set[tuple[int, str]]:
    return {(r[0], r[1]) for r in conn.execute(
        "SELECT server_id, project_key FROM teams_routes WHERE hook_id = ?", (hid,))}


def public(conn: sqlite3.Connection, row) -> dict:
    """A link for a page: every column but `url`, plus `masked` and `routes` (one dict per server:
    server_id, server = its label, whole, keys)."""
    out = {k: row[k] for k in row.keys() if k != "url"}
    out["masked"] = mask(row["url"])
    by_sid: dict[int, list[str]] = {}
    for sid, key in sorted(_routes(conn, row["id"])):
        by_sid.setdefault(sid, []).append(key)
    out["routes"] = []
    for sid, keys in by_sid.items():
        srv = servers_mod.get(conn, sid)
        out["routes"].append({"server_id": sid, "whole": "" in keys, "keys": [k for k in keys if k],
                              "server": servers_mod.label(srv) if srv is not None else f"server {sid} (gone)"})
    return out


def listing(conn: sqlite3.Connection) -> list[dict]:
    return [public(conn, r) for r in conn.execute(
        "SELECT * FROM teams_hooks ORDER BY name COLLATE NOCASE, id").fetchall()]


def _scope_keys(scope, kind: str = "") -> set[str]:
    """The keys of an event scope; {"server"} for a host event (no scope, 'server', or a staff-only kind)."""
    if kind in mailer.STAFF_ONLY_KINDS:
        return {"server"}
    return {k.strip() for k in str(scope or "").split(",") if k.strip()} or {"server"}


def _whole(h, routes: set, sid: int) -> bool:
    """Does the link get the whole server (host events, every project, approval cards)?"""
    return bool(h["all_servers"]) or (sid, "") in routes


def _routed(h, routes: set, sid: int, keys: set[str]) -> bool:
    if _whole(h, routes, sid):
        return True
    return "server" not in keys and any((sid, k) in routes for k in keys)


def hooks_for(conn: sqlite3.Connection, server_id: int, scope) -> list[sqlite3.Row]:
    """The enabled links that get an event of this server and scope. A caller with an event kind in
    mailer.STAFF_ONLY_KINDS passes scope "server"."""
    keys = _scope_keys(scope)
    return [h for h in conn.execute("SELECT * FROM teams_hooks WHERE enabled = 1 ORDER BY id").fetchall()
            if _routed(h, _routes(conn, h["id"]), server_id, keys)]


def _log(conn: sqlite3.Connection, hid: int, kind: str, refs, status: int, stamp: str) -> None:
    conn.executemany("INSERT OR IGNORE INTO teams_log(hook_id, kind, ref_id, ts, status) VALUES(?, ?, ?, ?, ?)",
                     [(hid, kind, int(r), stamp, status) for r in refs])
    conn.commit()


def _gate(conn: sqlite3.Connection, at: dt.datetime) -> tuple[list[dict], set[int], dict]:
    """(the events of the last 24 hours worth a card, the ids the mail would hold back, server rows by id)."""
    since = (at - dt.timedelta(hours=WINDOW_H)).isoformat(timespec="seconds")
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE severity IN ('critical', 'high', 'medium') AND ts >= ? ORDER BY id", (since,))]
    kept, muted = mutes.split_events(conn, events)
    drop = {e["id"] for e in muted}
    srvs: dict = {}
    by_sid: dict[int, list[dict]] = {}
    for e in kept:
        by_sid.setdefault(e["server_id"] or LOCAL_SERVER, []).append(e)
    for sid, rows in by_sid.items():
        srvs[sid] = servers_mod.get(conn, sid)
        if srvs[sid] is None or mailer._quiet(srvs[sid]):      # the mail's own rule: paused, archived, shadow
            drop |= {e["id"] for e in rows}
            continue
        drop |= {e["id"] for e in maintenance.hold(conn, sid, rows, at)[1]}
    return events, drop, srvs


def _todo(conn: sqlite3.Connection, h, routes: set, events: list[dict], drop: set[int], stamp: str) -> list[dict]:
    """The link's unsent events, most severe first. What the mail holds back is logged (status 0) and left out."""
    seen = {r[0] for r in conn.execute(
        "SELECT ref_id FROM teams_log WHERE hook_id = ? AND kind = 'event'", (h["id"],))}
    todo, gone = [], []
    for e in events:
        if e["id"] in seen or (e["severity"] == "medium" and h["min_severity"] != "medium"):
            continue
        if not _routed(h, routes, e["server_id"] or LOCAL_SERVER, _scope_keys(e["scope"], e["kind"])):
            continue
        (gone if e["id"] in drop else todo).append(e)
    _log(conn, h["id"], "event", [e["id"] for e in gone], 0, stamp)
    return sorted(todo, key=lambda e: (_RANK[e["severity"]], e["id"]))


def _event_card(settings, srv, e: dict) -> dict:
    keys = _scope_keys(e["scope"], e["kind"])
    facts = [("Severity", e["severity"].capitalize()), ("Server", servers_mod.label(srv))]
    if "server" not in keys:
        facts.append(("Project", ", ".join(sorted(keys))))
    facts.append(("Time", f"{e['ts'][:16].replace('T', ' ')} UTC"))
    return card(e["title"], e["severity"], facts, (e["detail"] or "")[:300],
                settings.base_url + links.event(srv["slug"], e))


def _more_card(settings, rest: list[dict], srvs: dict) -> dict:
    """The one card that stands for the events that did not fit in the round."""
    sids = sorted({e["server_id"] or LOCAL_SERVER for e in rest})
    word = "alert" if len(rest) == 1 else "alerts"
    if len(sids) == 1:
        srv = srvs[sids[0]]
        return card(f"{len(rest)} more {word} on {servers_mod.label(srv)}", rest[0]["severity"], [], MORE_NOTE,
                    settings.base_url + nav.server_path(srv["slug"], "/triage"))
    return card(f"{len(rest)} more {word} on {len(sids)} servers", rest[0]["severity"], [], MORE_NOTE,
                settings.base_url + "/urgent")


def record(conn: sqlite3.Connection, hid: int, status: int, error: str, count: bool = True,
           at: str | None = None) -> int:
    """Store the outcome of one post on the link's row; returns the link's `fails` after it.
    count=False (the test card) stores the error but does not count a fail."""
    if status in OK:
        conn.execute("UPDATE teams_hooks SET fails = 0, last_error = '', last_ok_at = ? WHERE id = ?",
                     (at or db_now(), hid))
    else:
        row = get(conn, hid)
        why = _safe(error, row["url"] if row is not None else "")
        text = f"HTTP {status}: {why}" if status else f"No answer: {why}"
        conn.execute("UPDATE teams_hooks SET fails = fails + ?, last_error = ? WHERE id = ?",
                     (1 if count else 0, text.rstrip(": "), hid))
    conn.commit()
    row = conn.execute("SELECT fails FROM teams_hooks WHERE id = ?", (hid,)).fetchone()
    return row[0] if row is not None else 0


def _tell_owner(conn: sqlite3.Connection, settings, h) -> None:
    """One mail to the owner: the link failed FAIL_MAIL times in a row. The mail never holds the link."""
    subject = "[Sentinel] A Teams link stopped working"
    body = (f'The Teams link "{h["name"]}" failed {FAIL_MAIL} times in a row. Sentinel keeps trying at every '
            "round. Open the page, read the last error and send a test card. When the workflow is gone, make a "
            "new one in Teams and paste its link.")
    try:
        mailer.send_owner_alert(settings, subject, body, f"{settings.base_url}/admin/teams")
        mailer.record(conn, "owner", SUPERADMIN_EMAIL, None, subject)
        conn.commit()
    except Exception as e:  # noqa: BLE001 - a missing mail server never stops the round
        log.warning("teams: the owner mail failed: %s", type(e).__name__)


def action_ref(aid) -> int:
    """A stable number for an action id (action ids are text, teams_log.ref_id is a number)."""
    return int(hashlib.sha256(str(aid).encode()).hexdigest()[:15], 16)


def _send_actions(conn: sqlite3.Connection, settings, h, routes: set, budget: int, send, stamp: str) -> None:
    """One card per proposed action on a server the link has whole. What does not fit waits for the next round."""
    done = {r[0] for r in conn.execute(
        "SELECT ref_id FROM teams_log WHERE hook_id = ? AND kind = 'action'", (h["id"],))}
    rows = conn.execute("SELECT * FROM actions WHERE status = 'proposed' ORDER BY proposed_at, id").fetchall()
    for a in rows:
        sid = a["server_id"] or LOCAL_SERVER
        if budget <= 0:
            return
        if action_ref(a["id"]) in done or not _whole(h, routes, sid):
            continue
        srv = servers_mod.get(conn, sid)
        if srv is None or mailer._quiet(srv):
            continue
        facts = [("Server", servers_mod.label(srv)), ("Proposed by", a["proposed_by"]),
                 ("Time", f"{a['proposed_at'][:16].replace('T', ' ')} UTC")]
        budget -= 1
        status = send(h, card(f"Approval needed: {a['summary']}", "medium", facts, (a["reason"] or "")[:300],
                              settings.base_url + links.action(srv["slug"], a["id"])))
        if status in OK:
            _log(conn, h["id"], "action", [action_ref(a["id"])], status, stamp)
        elif status in STOP:
            return


def send_pending(conn: sqlite3.Connection, settings, post=post, sleep=time.sleep, now=None) -> dict:
    """One round: post what every enabled link still has to get. Returns {"sent", "failed", "skipped"}."""
    out = {"sent": 0, "failed": 0, "skipped": 0}
    hooks = conn.execute("SELECT * FROM teams_hooks WHERE enabled = 1 ORDER BY id").fetchall()
    if not hooks:
        return out
    at = now or dt.datetime.now(dt.timezone.utc)
    stamp = at.isoformat(timespec="seconds")
    events, drop, srvs = _gate(conn, at)
    posted = [0]

    def send(h, c: dict) -> int:
        """One paced post; the outcome is stored on the link's row. Returns the HTTP status."""
        if posted[0]:
            sleep(PAUSE)
        posted[0] += 1
        status, err = post(h["url"], c)
        fails = record(conn, h["id"], status, err, at=stamp)
        if status in OK:
            out["sent"] += 1
        else:
            out["failed"] += 1
            if fails == FAIL_MAIL:
                _tell_owner(conn, settings, h)
        return status

    for h in hooks:
        routes = _routes(conn, h["id"])
        todo = _todo(conn, h, routes, events, drop, stamp)
        batch, rest = todo[:MAX_CARDS], todo[MAX_CARDS:]
        alive = True
        for e in batch:
            status = send(h, _event_card(settings, srvs[e["server_id"] or LOCAL_SERVER], e))
            if status in OK:
                _log(conn, h["id"], "event", [e["id"]], status, stamp)
            elif status in STOP:
                alive = False
                break
        if alive and rest:
            status = send(h, _more_card(settings, rest, srvs))
            if status in OK:
                _log(conn, h["id"], "more", [max(e["id"] for e in rest)], status, stamp)
                _log(conn, h["id"], "event", [e["id"] for e in rest], 0, stamp)
                out["skipped"] += len(rest)
            alive = status not in STOP
        if alive and h["approvals"]:
            _send_actions(conn, settings, h, routes, MAX_CARDS - len(batch), send, stamp)
    return out
