"""Today: the landing page for everyone (UI v2). What waits for the user on the servers he sees, his
projects, the week in numbers, the latest events and the servers that need work.

Every query is limited by the user's scope on each server (access.Scope): a project-only member never
counts a finding, an event or a server he cannot open."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3

from . import access, coverage, inbox, insights, links, mutes, nav, probeupdates

WEEK = 7
SOURCE_ICON = {"crowdsec": "threats", "host": "host", "ssh": "key", "scan": "vulns", "probe": "server",
               "intel": "threats"}


def _iso(days: float, now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(dt.timezone.utc)
    return (now - dt.timedelta(days=days)).isoformat(timespec="seconds")


def _srv(s) -> str:
    return s["name"] or s["slug"]


def greeting(now: dt.datetime | None = None) -> str:
    h = (now or dt.datetime.now().astimezone()).hour
    return "Good morning" if 5 <= h < 12 else "Good afternoon" if h < 18 else "Good evening"


def _projects(text: str | None, n: int = 2) -> str:
    names = sorted({p for p in (text or "").split(",") if p})
    return ", ".join(names[:n]) + (f" +{len(names) - n}" if len(names) > n else "")


def queue(conn: sqlite3.Connection, settings, visible: list, scopes: dict, bell: list,
          now: dt.datetime | None = None, staff: bool = True) -> list[dict]:
    """The "Waiting for you" list, most urgent first. rank 0 = act now, 1 = decide, 2 = look at it."""
    items: list[dict] = []
    today = (now or dt.datetime.now(dt.timezone.utc)).date().isoformat()
    for s in visible:
        sc = scopes[s["id"]]
        if sc.tids is not None and not sc.tids:
            continue
        mine, name = access.tid_sql(sc), _srv(s)
        kev = conn.execute(
            "SELECT vuln_id, MIN(pkg) pkg, MIN(kev_due) due, GROUP_CONCAT(DISTINCT project) projects,"
            " COUNT(DISTINCT target_id) n FROM v_findings_due"
            " WHERE server_id = ? AND kev = 1 AND fixed <> '' AND COALESCE(status, '') NOT LIKE '%probable:%'"
            f" AND {mine} GROUP BY vuln_id ORDER BY n DESC, vuln_id",
            (s["id"],)).fetchall()
        if kev:
            pkgs = list(dict.fromkeys(r["pkg"] for r in kev))
            late = sum(1 for r in kev if r["due"] and r["due"] < today)
            what = ", ".join(pkgs[:3]) + (f" and {len(pkgs) - 3} more" if len(pkgs) > 3 else "")
            bits = [b for b in (_projects(",".join(r["projects"] or "" for r in kev)), name) if b]
            if late:
                bits.append(f"{late} past the CISA deadline")
            if len(kev) == 1:
                url = links.cve(s["slug"], kev[0]["vuln_id"])
                title = f"Update {what} — {kev[0]['vuln_id']}"
            else:
                url = links.findings(s["slug"], kev=1, fix=1, p=4)
                title = f"Update {what} — {len(kev)} CVEs exploited in the wild"
            items.append({"key": f"kev:{s['id']}:" + inbox.short_hash(*sorted(r["vuln_id"] for r in kev)),
                          "rank": 0, "tone": "red", "icon": "vulns", "why": "exploited in the wild", "why_c": "c-p1",
                          "title": title, "bits": bits, "act": "Open", "url": url})
        p1 = conn.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings_due"
                          f" WHERE server_id = ? AND priority = 1 AND kev = 0 AND {mine}", (s["id"],)).fetchone()[0]
        if p1:
            items.append({"key": f"p1:{s['id']}:{p1}", "rank": 0, "tone": "red", "icon": "fix", "why": "act now",
                          "why_c": "c-p1",
                          "title": f"{p1} more P1 vulnerabilit{'y' if p1 == 1 else 'ies'} on {name}",
                          "bits": ["critical, likely to be exploited", "the fix plan orders them"], "act": "Fix plan",
                          "url": nav.server_path(s["slug"], "/fixplan")})
        # became more dangerous (sentinel/escalate.py): urgent escalations of the last 7 days, still open in scope
        for r in conn.execute("SELECT e.id, e.vuln_id, e.title, e.reasons FROM escalations e WHERE e.server_id = ?"
                              " AND e.urgent = 1 AND e.at >= ? AND e.id = (SELECT MAX(id) FROM escalations x WHERE"
                              " x.server_id = e.server_id AND x.vuln_id = e.vuln_id) AND EXISTS (SELECT 1 FROM"
                              f" v_findings_due f WHERE f.server_id = e.server_id AND f.vuln_id = e.vuln_id AND {mine})"
                              " ORDER BY e.at DESC LIMIT 3", (s["id"], _iso(7, now))):
            items.append({"key": f"esc:{r['id']}", "rank": 0, "tone": "red", "icon": "up",
                          "why": "became more dangerous", "why_c": "c-p1", "title": r["title"],
                          "bits": [x["text"] for x in json.loads(r["reasons"])][:3], "act": "Open",
                          "url": links.cve(s["slug"], r["vuln_id"])})
        if sc.host:
            for r in conn.execute("SELECT ip, MIN(label) label, MAX(country) country, COUNT(*) n, MAX(created_at) last"
                                  " FROM cs_alerts WHERE created_at >= ? AND severity = 'high' AND server_id = ?"
                                  " GROUP BY ip ORDER BY n DESC LIMIT 2", (_iso(1, now), s["id"])):
                items.append({"key": f"attack:{s['id']}:{r['ip']}:{(r['last'] or '')[:10]}",
                              "rank": 0, "tone": "red", "icon": "threats", "why": "attack in the last 24 h",
                              "why_c": "c-p1", "title": f"{r['label'] or 'Attack'} from {r['ip']}",
                              "bits": [b for b in (r["country"], name, f"{r['n']} alert{'' if r['n'] == 1 else 's'}")
                                       if b], "act": "Review",
                              "url": links.ip(s["slug"], r["ip"])})
            items += intel_items(conn, s, name, now, staff)
    items += decisions(bell)
    for a in coverage.attention(conn, settings, visible, scopes):
        for s in a["servers"]:
            items.append({"key": f"cover:{s['id']}:{a['label']}", "rank": 2, "tone": "org", "icon": "server",
                          "why": a["label"].lower(), "why_c": "c-p2",
                          "title": f"{_srv(s)}: {a['why']}", "bits": [s["slug"]], "act": "Look",
                          "url": nav.server_path(s["slug"], "/")})
    items.sort(key=lambda i: i["rank"])
    return items


def _why(r) -> str:
    if r["kind"] == "agent_scan":       # sentinel/agentscan.py
        return "scan + exploit" if r["severity"] == "critical" else "automated scan"
    return "web shell" if r["severity"] == "critical" else "threat intel"


def intel_items(conn: sqlite3.Connection, s, name: str, now: dt.datetime | None = None,
                staff: bool = True) -> list[dict]:
    """Threat intel events of the last 7 days (a login from Tor, a C2 connection, a web shell answering), not
    triaged as resolved or false positive and not muted: up to 3 per server, the worst first. Automated scans
    (sentinel/agentscan.py) only for Redwood staff, and not during their first quiet week (Alix, 2026-11-26)."""
    from . import agentscan, triage
    rows = conn.execute("SELECT id, ts, kind, severity, title, ref FROM events WHERE source = 'intel'"
                        " AND server_id = ? AND ts >= ? AND severity IN ('critical', 'high')"
                        " ORDER BY severity = 'critical' DESC, ts DESC LIMIT 20", (s["id"], _iso(WEEK, now))).fetchall()
    done = {k for k, t in triage.states(conn, "event", [r["id"] for r in rows]).items()
            if t["status"] not in triage.OPEN}
    quiet = set(mutes.muted_kinds(conn, s["id"]))
    if not staff or agentscan.quiet(conn, now):
        quiet.add("agent_scan")
    return [{"key": f"intel:{r['id']}", "rank": 0, "tone": "red", "icon": "threats",
             "why": _why(r), "why_c": "c-p1",
             "title": r["title"], "bits": [name, r["ts"][:10]], "act": "Review",
             "url": nav.server_path(s["slug"], r["ref"] or "/threats")}
            for r in rows if str(r["id"]) not in done and r["kind"] not in quiet][:3]


def decisions(bell: list) -> list[dict]:
    """The bell's own items (requests, actions, a sign-in from a new IP) in the queue's shape."""
    return [{"key": b.get("key"), "rank": 1, "tone": b.get("tone") or "org", "icon": b["icon"],
             "why": b.get("why") or "needs your decision", "why_c": "c-p2", "title": b["title"],
             "bits": [b.get("sub") or "", b.get("when") or ""], "act": "Decide", "url": b["url"]} for b in bell]


def projects(conn: sqlite3.Connection, user, visible: list, scopes: dict, owner: bool, n: int = 4) -> tuple[list, bool]:
    """(projects, assigned): the user's assigned projects, worst first; owner/manager without assignments
    get the most exposed projects of the servers they answer for."""
    out, assigned = [], False
    for s in visible:
        mine = access.projects(conn, user["id"], s["id"])
        full = owner or access.member_role(conn, user, s["id"]) == "manager"
        if not mine and not full:
            continue
        assigned = assigned or bool(mine)
        snap = insights.snapshot(conn, s["id"]).restrict(scopes[s["id"]])
        for a in snap.areas:
            if a["workloads"] and (not mine or "*" in mine or a["key"] in mine):
                out.append({"a": a, "s": s, "assigned": bool(mine)})
    if assigned:
        out = [p for p in out if p["assigned"]]
    out.sort(key=lambda p: -p["a"]["score"])
    return out[:n], assigned


def week(conn: sqlite3.Connection, visible: list, scopes: dict, now: dt.datetime | None = None) -> dict:
    """Fixed and new urgent CVEs over the last 7 days (distinct per server), with a daily series each."""
    since = _iso(WEEK, now)
    day0 = (now or dt.datetime.now(dt.timezone.utc)).date()
    days = [(day0 - dt.timedelta(days=i)).isoformat() for i in range(WEEK - 1, -1, -1)]
    fixed = {d: set() for d in days}
    new = {d: set() for d in days}
    for s in visible:
        sc = scopes[s["id"]]
        mine = access.tid_sql(sc)
        for r in conn.execute("SELECT DISTINCT substr(resolved_at, 1, 10) d, vuln_id FROM v_findings_all"
                              f" WHERE server_id = ? AND resolved_at >= ? AND {mine}", (s["id"], since)):
            if r["d"] in fixed:
                fixed[r["d"]].add((s["id"], r["vuln_id"]))
        for r in conn.execute("SELECT DISTINCT substr(first_seen, 1, 10) d, vuln_id FROM v_findings"
                              f" WHERE server_id = ? AND priority <= 2 AND first_seen >= ? AND {mine}", (s["id"], since)):
            if r["d"] in new:
                new[r["d"]].add((s["id"], r["vuln_id"]))
    return {"fixed": len(set().union(*fixed.values())), "new": len(set().union(*new.values())),
            "fixed_days": [len(fixed[d]) for d in days], "new_days": [len(new[d]) for d in days]}


def activity(conn: sqlite3.Connection, visible: list, scopes: dict, n: int = 7) -> list[dict]:
    """Latest events of every visible server the user may see (events of his projects, the host's with the
    host in his scope), newest first."""
    out = []
    for s in visible:
        sc = scopes[s["id"]]
        quiet = mutes.muted_kinds(conn, s["id"])        # a muted event kind leaves Today (still on Activity)
        for r in conn.execute("SELECT * FROM events WHERE server_id = ? ORDER BY ts DESC, id DESC LIMIT 40", (s["id"],)):
            if r["kind"] in quiet or (sc.limited and not access.sees_event(sc, r["scope"])):
                continue
            e = dict(r)
            e["server"], e["slug"] = _srv(s), s["slug"]
            e["icon"] = SOURCE_ICON.get(e["source"], "activity")
            e["url"] = links.event(s["slug"], e)        # an event opens its triage page (it shows the ref)
            out.append(e)
            if sum(1 for x in out if x["slug"] == s["slug"]) >= n:
                break
    out.sort(key=lambda e: e["ts"], reverse=True)
    return out[:n]


def server_rows(conn: sqlite3.Connection, settings, visible: list, scopes: dict) -> list[dict]:
    """One line per visible server, worst first: P1/P2 counts in the user's scope, last scan, probe reasons."""
    latest = None
    rows = []
    for s in visible:
        sc = scopes[s["id"]]
        snap = insights.snapshot(conn, s["id"]).restrict(sc)
        c = snap.total.counts
        why = []
        if sc.host:
            latest = latest if latest is not None else probeupdates.latest_seq(conn)
            why = [k for k in coverage.reasons_of(conn, settings, s, None, latest)]
        tone = "bad" if c.get(1) else "warn" if (c.get(2) or why) else "ok"
        bits = []
        if c.get(1):
            bits.append(f"{c[1]} P1")
        if c.get(2):
            bits.append(f"{c[2]} P2")
        bits += [dict((k, lbl) for k, lbl, _ in coverage.REASONS).get(k, k).lower() for k in why]
        run = snap.run
        rows.append({"s": s, "tone": tone, "bits": bits or ["backlog only" if run else "no scan yet"],
                     "scanned": (run or {}).get("collected_at"),
                     "rank": (0 if tone == "bad" else 1 if tone == "warn" else 2, -(c.get(1) or 0), -(c.get(2) or 0))})
    rows.sort(key=lambda r: r["rank"])
    return rows
