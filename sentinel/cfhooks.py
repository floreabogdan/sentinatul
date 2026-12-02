"""Cloudflare notification webhooks (Cloudflare plan Task 13, spec R10): validate, store, turn into events.
The route (sentinel/routes/cfhooks.py) does the HTTP part; nothing here logs or stores the raw body."""
from __future__ import annotations

import collections
import hashlib
import hmac
import json
import re
import threading
import time

from . import cloudflare, hostaudit
from .db import now as db_now

RATE, MAX_BODY = 60, 65536
WINDOW = 60.0                                     # seconds: the rate window and the refused-audit spacing
SEEN: dict[int, collections.deque] = {}           # connection id → authenticated deliveries of the last minute
FAILED: dict[int, collections.deque] = {}         # connection id → refused (bad/missing secret) requests, ditto
REFUSED_AT: dict[int, float] = {}                 # connection id → when its last refusal was audited
_lock = threading.Lock()
_clock = time.monotonic
TOKEN = re.compile(r"[^\s<>()\[\]{}\"',;:]+")     # a run without separators: one token, matched once (linear)


class HookError(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(str(status))


def throttle(cid: int, counts: dict[int, collections.deque] | None = None) -> bool:
    """True when this request is over RATE in the last minute for the connection. Deliveries that passed the
    secret count in SEEN, refused ones in FAILED: someone with only the URL cannot get Cloudflare's real deliveries
    a 429. The deque keeps only the last RATE + 1 times: enough to know, bounded under a flood."""
    counts = SEEN if counts is None else counts
    with _lock:
        q = counts.get(cid)
        if q is None or q.maxlen != RATE + 1:
            q = counts[cid] = collections.deque(q or (), maxlen=RATE + 1)
        t = _clock()
        while q and t - q[0] > WINDOW:
            q.popleft()
        q.append(t)
        return len(q) > RATE


def audit_refusal_due(cid: int) -> bool:
    """At most one 'cloudflare webhook refused' audit row a minute per connection."""
    with _lock:
        t = _clock()
        if t - REFUSED_AT.get(cid, t - 2 * WINDOW) <= WINDOW:
            return False
        REFUSED_AT[cid] = t
        return True


def secret_ok(row, header: str) -> bool:
    if not header or not row["hook_hash"]:
        return False
    return hmac.compare_digest(hashlib.sha256(header.encode()).hexdigest(), row["hook_hash"])


def _no_constant(name: str):
    raise ValueError(name)                        # NaN and Infinity are not JSON


def parse(raw: bytes, account_id: str) -> dict:
    """The notification as a dict, else HookError(400): a JSON object, `data` an object, `ts` an integer and
    `account_id` this connection's when present (spec R10, lead ruling F13)."""
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise HookError(400) from None
    if not isinstance(body, dict) or not isinstance(body.get("data", {}), dict):
        raise HookError(400)
    ts = body.get("ts", 0)
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise HookError(400)
    if "account_id" in body:
        acc = body["account_id"]
        if not isinstance(acc, str) or acc.strip().lower() != account_id:
            raise HookError(400)
    return body


def _clean(v) -> str:
    """A payload value as text: strings and numbers only, printable (newlines kept). Never None: the cf_hooks_once
    index skips empty correlations, so those are not deduplicated (intended)."""
    if isinstance(v, bool) or not isinstance(v, (str, int, float)):
        return ""
    return "".join(ch for ch in str(v) if ch.isprintable() or ch == "\n").strip()


def _cut(v, n: int) -> str:
    """A payload value as stored text, at most n characters."""
    return _clean(v)[:n]


def _no_email(text: str) -> str:
    """Events reach viewers and developers by page and mail: account names and other Cloudflare text may hold a
    staff e-mail address (lead ruling F27), so events never carry one: every token with an '@' goes (partial
    addresses too). cf_hooks keeps the text (admin page only)."""
    return TOKEN.sub(lambda m: "[e-mail]" if "@" in m.group() else m.group(), text)


def _event_text(v, n: int) -> str:
    """Event text: addresses removed from the whole value first, then cut, so no address survives half-cut."""
    return _no_email(_clean(v))[:n]


def severity(alert_type: str, alert_event: str) -> str:
    t = alert_type.lower()
    if alert_event.endswith("_END"):
        return "low"
    if "ddos" in t:
        return "high"
    if any(k in t for k in ("security_insights", "security_events", "ssl", "certificate")):
        return "medium"
    return "low"


SITES = ("SELECT s.server_id, s.site FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
         " JOIN servers v ON v.id = s.server_id WHERE z.conn_id = ? AND ")


def _targets(conn, cid: int, target: str, zone: str) -> list:
    """The mapped sites the alert names: the target itself, else every mapped site of its zone (this account's)."""
    rows = conn.execute(SITES + "s.site = ? ORDER BY s.server_id, s.site", (cid, target)).fetchall() if target else []
    if rows or not zone:
        return rows
    return conn.execute(SITES + "z.name = ? ORDER BY s.server_id, s.site", (cid, zone)).fetchall()


def _first_host(hosts) -> str:
    """data.hostnames: a list, or one string (comma or space separated) in some alert types."""
    if isinstance(hosts, str):
        hosts = re.split(r"[\s,]+", hosts.strip())
    if isinstance(hosts, list):
        for h in hosts:
            if isinstance(h, str) and h.strip():
                return h
    return ""


def receive(conn, row, body: dict) -> int:
    """Store one notification (row: the connection, needs id); returns the number of events made."""
    data = body.get("data") or {}
    zone = _cut(data.get("zone_name"), 253).lower()
    if not zone and isinstance(data.get("zone_tag"), str):
        z = conn.execute("SELECT name FROM cf_zones WHERE zone_id = ? AND conn_id = ?",
                         (data["zone_tag"][:64].lower(), row["id"])).fetchone()
        zone = z[0] if z else ""
    host = data.get("target_hostname") if isinstance(data.get("target_hostname"), str) else ""
    target = _cut(host or _first_host(data.get("hostnames")) or zone, 253).lower()
    alert_type, correlation = _cut(body.get("alert_type"), 80), _cut(body.get("alert_correlation_id"), 80)
    alert_event = _cut(body.get("alert_event"), 40)
    name, text = _cut(body.get("name"), 120), _cut(body.get("text"), 500)
    # Cloudflare's test message (sent when a destination is saved) has only a text; a real alert may lack
    # alert_type (schema note), so it takes all four missing to call it a test
    is_test = not (alert_type or correlation or name or data)
    cur = conn.execute("INSERT OR IGNORE INTO cf_hooks(conn_id, received_at, alert_type, alert_event, correlation,"
                       " name, text, zone, target, mapped) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                       (row["id"], db_now(), "test" if is_test else alert_type, alert_event, correlation,
                        name, text, zone, target))
    if not cur.rowcount or is_test:
        return 0
    sev = severity(alert_type, alert_event)
    label = _event_text(body.get("name"), 120) or alert_type or "alert"
    title = _no_email(f"Cloudflare: {label}{' on ' + target if target else ''}")
    title += " — ended" if alert_event.endswith("_END") else ""
    sites = _targets(conn, row["id"], target, zone)
    made: dict[tuple[int, str], str] = {}
    scopes: dict[int, dict] = {}
    for s in sites:
        if s["server_id"] not in scopes:
            scopes[s["server_id"]] = hostaudit.vhost_scope(conn, s["server_id"])
        scope = scopes[s["server_id"]].get(s["site"]) or "server"
        made.setdefault((s["server_id"], scope), f"/site/{s['site']}")
    if not made:                                  # unmapped: staff of the account's servers only (scope server)
        for sid in sorted(cloudflare.servers_of(conn, row["id"])):
            made[(sid, "server")] = f"/admin/cloudflare/{row['id']}"
    stamp = db_now()
    for (sid, scope), ref in made.items():
        hostaudit.add_event(conn, "cloudflare", "cf_alert", sev, title, _event_text(body.get("text"), 500), ref, stamp,
                            scope, sid)
    conn.execute("UPDATE cf_hooks SET mapped = ? WHERE id = ?", (int(bool(sites)), cur.lastrowid))
    return len(made)


def recent(conn, cid: int, limit: int = 10) -> list:
    """The last webhooks of a connection, for its admin page (the page filters them for a non-owner)."""
    return conn.execute("SELECT received_at, alert_type, alert_event, name, text, target, zone, mapped FROM cf_hooks"
                        " WHERE conn_id = ? ORDER BY id DESC LIMIT ?", (cid, limit)).fetchall()
