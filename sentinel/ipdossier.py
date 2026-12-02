"""IP dossier: everything Sentinel already knows about one address on one server. Read only, no network."""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3

from . import access, actions, agentscan, hostaudit, servers, threats
from .config import Settings

LIMIT = 100


def parse(raw: str) -> str | None:
    """The canonical form of a single IP address, or None (networks and garbage are not dossiers)."""
    raw = str(raw or "").strip()
    if "%" in raw or len(raw) > 45:    # no IPv6 zone ids: pointless here and attacker-chosen text
        return None
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None
    return str(getattr(addr, "ipv4_mapped", None) or addr)    # ::ffff:1.2.3.4 is 1.2.3.4


def _contains(net: str, ip) -> bool:
    try:
        return ip in ipaddress.ip_network(str(net or "").strip(), strict=False)
    except ValueError:
        return False


def _word(ip: str, version: int) -> re.Pattern:
    """The IP as a whole token: a following ":port" or sentence full stop is fine, 1.2.3.45 / fe80::1:5 is not."""
    if version == 4:
        return re.compile(rf"(?<![\w.]){re.escape(ip)}(?![\w]|\.\d)")
    return re.compile(rf"(?<![\w:.]){re.escape(ip)}(?![\w:]|\.\d)", re.I)


def build(conn: sqlite3.Connection, settings: Settings, srv, ip: str, scope=None) -> dict:
    """`scope` (access.Scope): events of projects outside it are left out; None = everything."""
    addr = ipaddress.ip_address(ip)
    local = servers.is_local(srv)
    n_alerts = threats.count_recent(conn, ip=ip, server_id=srv["id"])        # alerts of this server only
    alerts = threats.recent(conn, ip=ip, limit=LIMIT, server_id=srv["id"])
    word = _word(ip, addr.version)
    events = [dict(r) for r in conn.execute(
        "SELECT id, ts, source, kind, severity, title, detail, ref, scope FROM events WHERE server_id = ?"
        " AND (instr(title, ?) > 0 OR instr(detail, ?) > 0) ORDER BY ts DESC, id DESC LIMIT ?",
        (srv["id"], ip, ip, LIMIT * 5))
        if word.search(f"{r['title'] or ''} {r['detail'] or ''}")
        and (scope is None or access.sees_event(scope, r["scope"]))][:LIMIT]
    acts = []
    for r in conn.execute("SELECT id, kind, params, summary, status, proposed_by, proposed_at, decided_by,"
                          " decided_at, done_at, result FROM actions WHERE server_id = ?"
                          " AND kind IN ('ban_ip', 'unban_ip') ORDER BY proposed_at DESC", (srv["id"],)):
        try:
            net = (json.loads(r["params"] or "{}") or {}).get("ip")
        except ValueError:
            continue
        if _contains(net, addr):
            acts.append({**dict(r), "net": net})
    data = hostaudit.load(settings, srv) or {}
    blocked = next((b for b in ((data.get("blocklist") or {}).get("entries") or [])
                    if _contains(b.get("net"), addr)), None)
    open_ban = next((a for a in acts if a["kind"] == "ban_ip" and a["status"] in ("proposed", "queued")), None)
    lg = data.get("logins") or {}
    failed_7d = sum(n for i, n in ((lg.get("failed") or {}).get("top_ips_7d") or []) if i == ip)
    logins = [a for a in (lg.get("accepted") or []) if a.get("ip") == ip][::-1]
    return {"ip": ip, "version": addr.version, "local": local, "alerts": alerts, "n_alerts": n_alerts,
            "events": events, "actions": acts[:LIMIT], "blocked": blocked, "open_ban": open_ban,
            "audit": bool(data), "failed_7d": failed_7d, "failed_listed": bool((lg.get("failed") or {}).get("top_ips_7d")),
            "logins": logins, "scans": agentscan.recent(conn, srv["id"], 30, ip),   # automated scans, 30 days
            "protected": actions.protected(settings, ipaddress.ip_network(ip), srv, conn)}


def spread_source(conn: sqlite3.Connection, d: dict) -> dict | None:
    """The approved block of exactly this IP on this server that "Block on my other servers too" copies: the
    latest ban (queued or done) unless a later unblock was approved. None: nothing to copy from this page."""
    for a in d["actions"]:                      # newest first
        if a["status"] not in ("queued", "done") or a["net"] != d["ip"]:
            continue
        if a["kind"] != "ban_ip":
            return None
        return actions.get(conn, a["id"])
    return None
