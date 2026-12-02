"""Became more dangerous overnight: after every feed / enrichment update (and when CrowdSec alerts start aiming at a
CVE) compare each open, not accepted (server, CVE) with the state seen last time (vuln_state) and record one
escalation per change that matters:

  kev          added to CISA KEV                         urgent
  ransomware   KEV knownRansomwareCampaignUse = Known     urgent
  attacked     this server's CrowdSec alerts aim at it    urgent (sentinel/cshub.py)
  ssvc_active  CISA SSVC Exploitation = active            urgent (sentinel/ssvc.py)
  exploit      a new public exploit source (Metasploit, Nuclei, Exploit-DB, PoC on GitHub)
  ssvc_poc     CISA SSVC Exploitation = poc and Automatable = yes
  epss         EPSS up by 0.2 or more, or crossing 50 %
  priority     the priority went up (P3 -> P2 ...)

Urgent escalations become a high event (urgent mail by mail kinds, the bell / Today), the rest a low event (no
alert mail) and a line in the digest. Kept quiet: a pair seen for the first time (new findings have their own
mail), a non-urgent change that leaves the CVE at P3/P4, and the same reason for the same pair within 30 days
(a feed that drops a CVE for a day and brings it back does not alert twice).
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3

EPSS_JUMP = 0.2
EPSS_HIGH = 0.5
ONCE = dt.timedelta(days=30)
RECENT_DAYS = 7
URGENT = ("kev", "ransomware", "attacked", "ssvc_active")
ORDER = ("kev", "ransomware", "attacked", "ssvc_active", "exploit", "ssvc_poc", "epss", "priority")
SOURCE_NAMES = {"msf": "Metasploit", "nuclei": "Nuclei", "edb": "Exploit-DB", "poc": "PoC on GitHub"}

STATE_SQL = (
    "SELECT server_id, vuln_id, MIN(priority) priority, MAX(kev) kev, MAX(COALESCE(kev_ransomware, '') = 'Known')"
    " ransomware, MAX(COALESCE(exploit, '')) sources, MAX(epss) epss,"
    " MAX(COALESCE(ssvc_exploitation, '') || CASE WHEN ssvc_automatable = 'yes' THEN '/auto' ELSE '' END) ssvc,"
    " MAX(attacked) attacked FROM v_findings_due WHERE vuln_id LIKE 'CVE-%'"
    " AND COALESCE(status, '') NOT LIKE '%probable:%' GROUP BY server_id, vuln_id")
COLS = ("priority", "kev", "ransomware", "sources", "epss", "ssvc", "attacked")


def current(conn: sqlite3.Connection) -> dict[tuple[int, str], dict]:
    return {(r["server_id"], r["vuln_id"]): {k: r[k] for k in COLS} for r in conn.execute(STATE_SQL)}


def _srcs(v) -> set[str]:
    return {s for s in (v or "").split(",") if s}


def _pct(v) -> str:
    return f"{(v or 0) * 100:.0f}%"


def reasons(prev: dict, cur: dict) -> list[tuple[str, str]]:
    """[(code, text)] of what made the CVE more dangerous between two states (pure)."""
    out = []
    if cur["kev"] and not prev["kev"]:
        out.append(("kev", "added to CISA KEV today"))
    if cur["ransomware"] and not prev["ransomware"]:
        out.append(("ransomware", "used in ransomware campaigns (CISA KEV)"))
    if cur["attacked"] and not prev["attacked"]:
        out.append(("attacked", "being attacked now (CrowdSec or Cloudflare)"))
    c_ssvc, p_ssvc = cur["ssvc"] or "", prev["ssvc"] or ""
    if c_ssvc.startswith("active") and not p_ssvc.startswith("active"):
        out.append(("ssvc_active", "CISA saw it exploited (SSVC: active)"))
    new = _srcs(cur["sources"]) - _srcs(prev["sources"])
    if new:
        names = [SOURCE_NAMES.get(s, s) for s in SOURCE_NAMES if s in new] + sorted(new - SOURCE_NAMES.keys())
        out.append(("exploit", "new public exploit: " + ", ".join(names)))
    if c_ssvc == "poc/auto" and p_ssvc not in ("poc/auto",) and not p_ssvc.startswith("active"):
        out.append(("ssvc_poc", "CISA SSVC: proof of concept, automatable"))
    c, p = cur["epss"] or 0, prev["epss"] or 0
    if c - p >= EPSS_JUMP or p < EPSS_HIGH <= c:
        out.append(("epss", f"EPSS {_pct(p)} → {_pct(c)}"))
    if cur["priority"] is not None and prev["priority"] is not None and cur["priority"] < prev["priority"]:
        out.append(("priority", f"was P{prev['priority']}"))
    return out


def worth(found: list[tuple[str, str]], prev: dict, cur: dict) -> bool:
    """An escalation is recorded when it is urgent, raised the priority, or leaves the CVE at P1/P2."""
    codes = {c for c, _ in found}
    return bool(codes) and (bool(codes & set(URGENT)) or "priority" in codes or (cur["priority"] or 9) <= 2)


def title(vid: str, server_name: str, prev: dict, cur: dict, found: list[tuple[str, str]]) -> str:
    texts = [t for c, t in found if c != "priority"] or ["priority up"]
    if "priority" in {c for c, _ in found}:
        return f"{vid} on {server_name} is now P{cur['priority']}: {'; '.join(texts)}"
    return f"{vid} on {server_name} (P{cur['priority']}): {'; '.join(texts)}"


def _scope(conn: sqlite3.Connection, sid: int, vid: str, cache: dict) -> str:
    """The event's scope: the projects of the targets that hold the CVE, 'server' for host/kernel/no project."""
    from .insights import snapshot      # heavy; only when there is an escalation
    if sid not in cache:
        snap = snapshot(conn, sid)
        cache[sid] = {t: a["key"] for a in snap.areas for t in a["tids"]}
    in_area = cache[sid]
    keys = set()
    for r in conn.execute("SELECT DISTINCT target_id, kind FROM v_findings_due WHERE server_id = ? AND vuln_id = ?",
                          (sid, vid)):
        keys.add("server" if r["kind"] in ("kernel", "host") or r["target_id"] not in in_area
                 else in_area[r["target_id"]])
    return ",".join(sorted(keys)) or "server"


def _detail(conn: sqlite3.Connection, sid: int, vid: str, cur: dict, found: list) -> str:
    lines = [t[0].upper() + t[1:] for code, t in found if code != "priority"]
    if cur["ransomware"]:
        lines.append("Known ransomware campaign use (CISA KEV): fix this before anything else.")
    rows = conn.execute("SELECT DISTINCT pkg, installed, fixed, target FROM v_findings_due WHERE server_id = ?"
                        " AND vuln_id = ? ORDER BY target LIMIT 6", (sid, vid)).fetchall()
    lines += [f"{r['pkg']} {r['installed']} on {r['target']}" + (f" (fixed in {r['fixed']})" if r["fixed"] else
                                                                   " (no fix yet)") for r in rows]
    if cur["attacked"]:
        # Cloudflare plan: say where it was seen. Only the path for Cloudflare: the site may belong to a project
        # other than the event's scope (the CVE's targets), so its name stays out of the event.
        seen = conn.execute("SELECT scenario FROM cve_attacks WHERE server_id = ? AND vuln_id = ?",
                            (sid, vid)).fetchone()
        if seen and (seen[0] or "").startswith("cloudflare: "):
            lines.append("Seen at Cloudflare (blocked or challenged at the edge): "
                         + seen[0][len("cloudflare: "):].partition(" ")[2])
        elif seen and seen[0]:
            lines.append("Seen by CrowdSec: " + seen[0])
        from .cshub import vpatches
        lines += [f"Free virtual patch: cscli appsec-rules install {v}" for v in vpatches(conn, vid)[:1]]
    return "\n".join(lines)


def _recent_codes(conn: sqlite3.Connection, since: str) -> dict[tuple[int, str], set[str]]:
    out: dict[tuple[int, str], set[str]] = {}
    for r in conn.execute("SELECT server_id, vuln_id, reasons FROM escalations WHERE at >= ?", (since,)):
        out.setdefault((r[0], r[1]), set()).update(x["code"] for x in json.loads(r[2]))
    return out


def run(conn: sqlite3.Connection, at: dt.datetime | None = None) -> int:
    """Diff the current state against vuln_state, record escalations + events, save the new state.
    Returns the number of escalations. One transaction (BEGIN IMMEDIATE): two runs never both see a change."""
    from .hostaudit import add_event
    at = at or dt.datetime.now(dt.timezone.utc)
    ts = at.isoformat(timespec="seconds")
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = current(conn)
        prev = {(r["server_id"], r["vuln_id"]): {k: r[k] for k in COLS} for r in conn.execute("SELECT * FROM vuln_state")}
        done = _recent_codes(conn, (at - ONCE).isoformat(timespec="seconds"))
        names = {r["id"]: r["name"] or r["slug"] for r in conn.execute("SELECT id, name, slug FROM servers")}
        cache: dict = {}
        n = 0
        for key in sorted(cur.keys() & prev.keys()):
            c, p = cur[key], prev[key]
            found = [(code, text) for code, text in reasons(p, c) if code not in done.get(key, set())]
            if not worth(found, p, c):
                continue
            sid, vid = key
            urgent = any(code in URGENT for code, _ in found)
            t = title(vid, names.get(sid, f"server {sid}"), p, c, found)
            conn.execute("INSERT INTO escalations(server_id, vuln_id, at, prev_priority, priority, reasons, title,"
                         " urgent) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                         (sid, vid, ts, p["priority"], c["priority"],
                          json.dumps([{"code": code, "text": text} for code, text in found]), t, int(urgent)))
            add_event(conn, "intel", "vuln_escalated", "high" if urgent else "low", t, _detail(conn, sid, vid, c, found),
                      f"/vuln/{vid}", ts, _scope(conn, sid, vid, cache), sid)
            n += 1
        for key in prev.keys() - cur.keys():
            conn.execute("DELETE FROM vuln_state WHERE server_id = ? AND vuln_id = ?", key)
        conn.executemany("INSERT INTO vuln_state(server_id, vuln_id, priority, kev, ransomware, sources, epss, ssvc,"
                         " attacked, seen_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, vuln_id)"
                         " DO UPDATE SET priority = excluded.priority, kev = excluded.kev, ransomware = excluded.ransomware,"
                         " sources = excluded.sources, epss = excluded.epss, ssvc = excluded.ssvc,"
                         " attacked = excluded.attacked, seen_at = excluded.seen_at",
                         [(*key, *(v[k] for k in COLS), ts) for key, v in cur.items() if v != prev.get(key)])
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return n


def recent(conn: sqlite3.Connection, server_ids, days: int = RECENT_DAYS,
           at: dt.datetime | None = None) -> dict[tuple[int, str], dict]:
    """(server_id, vuln_id) -> the latest escalation of the last `days` days: {title, reasons: [text], urgent, at}.
    Callers only ask for servers and CVEs the user sees."""
    ids = [int(s) for s in server_ids]
    if not ids:
        return {}
    since = ((at or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    out: dict[tuple[int, str], dict] = {}
    for r in conn.execute(f"SELECT * FROM escalations WHERE server_id IN ({','.join('?' * len(ids))}) AND at >= ?"
                          " ORDER BY at, id", (*ids, since)):
        out[(r["server_id"], r["vuln_id"])] = {
            "id": r["id"], "title": r["title"], "urgent": bool(r["urgent"]), "at": r["at"],
            "prev": r["prev_priority"], "priority": r["priority"],
            "reasons": [x["text"] for x in json.loads(r["reasons"])]}
    return out


def by_vuln(esc: dict, server_id: int) -> dict[str, dict]:
    """The escalations of one server keyed by CVE (for a single-server list)."""
    return {v: e for (s, v), e in esc.items() if s == server_id}

