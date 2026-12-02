"""Who is banned on a server, by whom and why (the Access → Bans tab).

Two sources on the server itself: fail2ban (its jails ban by themselves after failed logins) and
Sentinel's own block list (bans approved in Sentinel, each with its action). For every address we add
what else we know: the same address blocked on another server, failed SSH logins, CrowdSec alerts
and the recommendation line of the AI review of the address when one was written."""
from __future__ import annotations

import sqlite3

from . import actions, ai, hostaudit, links
from .config import Settings


def blocklist(data: dict | None) -> list[dict]:
    return list(((data or {}).get("blocklist") or {}).get("entries") or [])


def jails(data: dict | None) -> list[dict]:
    return list(((data or {}).get("fail2ban") or {}).get("jails") or [])


def rows(conn: sqlite3.Connection, settings: Settings, srv, data: dict | None, others=()) -> list[dict]:
    """One row per banned address: {ip, sources[{kind, label, detail, url}], failed_7d, alerts, last_alert,
    label, elsewhere[server names], ai}. `others`: the other servers the reader sees."""
    by_ip: dict[str, dict] = {}

    def row(ip: str) -> dict:
        return by_ip.setdefault(ip, {"ip": ip, "sources": [], "elsewhere": []})

    for j in jails(data):
        for ip in j.get("banned_ips") or []:
            row(ip)["sources"].append({"kind": "fail2ban", "label": f"fail2ban · {j['jail']}", "url": None,
                                       "detail": "banned by the server itself after repeated failed logins"})
    for b in blocklist(data):
        a = actions.get(conn, b["id"]) if b.get("id") else None
        until = (b.get("until") or "")[:16].replace("T", " ")
        row(b["net"])["sources"].append({
            "kind": "sentinel", "label": "Sentinel" + (f" · approved by {b['by']}" if b.get("by") else ""),
            "detail": (f"until {until} UTC" if until else "until unblocked by hand")
            + (f" · {a['reason']}" if a and a.get("reason") else ""),
            "url": links.action(srv["slug"], b["id"]) if a else None})
    if not by_ip:
        return []
    for o in others:
        if o["id"] == srv["id"]:
            continue
        nets = {b["net"] for b in blocklist(hostaudit.load(settings, o))}
        for j in jails(hostaudit.load(settings, o)):
            nets |= set(j.get("banned_ips") or [])
        for ip in nets & set(by_ip):
            by_ip[ip]["elsewhere"].append(o["name"])
    failed = dict(((data or {}).get("logins") or {}).get("failed", {}).get("top_ips_7d") or [])
    for ip, r in by_ip.items():
        r["failed_7d"] = failed.get(ip, 0)
        x = conn.execute("SELECT COUNT(*) n, MAX(created_at) last FROM cs_alerts WHERE ip = ? AND server_id = ?",
                         (ip, srv["id"])).fetchone()
        r["alerts"], r["last_alert"] = x[0], x[1]
        lab = conn.execute("SELECT label FROM cs_alerts WHERE ip = ? AND server_id = ? ORDER BY created_at DESC"
                           " LIMIT 1", (ip, srv["id"])).fetchone()
        r["label"] = lab[0] if lab else ""
        n = ai.note(conn, f"threat:{ip}")
        r["ai"] = ai.short_reason(n["text"], 220) if n and n.get("status") == "done" and n.get("text") else ""
    return sorted(by_ip.values(), key=lambda r: (-(r["alerts"] + r["failed_7d"]), r["ip"]))
