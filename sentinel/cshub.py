"""CrowdSec Hub index (MIT): which CVEs and MITRE ATT&CK techniques a scenario or AppSec rule is about.

Only the index metadata is kept (name, type, label, the `cve.` / `attack.` classification labels) — never a rule.
With it Sentinel can say "attacked AND vulnerable": a server's CrowdSec alerts that aim at CVE-Y while the server
has an open CVE-Y finding make that finding P1 ("being attacked now", sentinel/db.py v_findings_all reads
cve_attacks); the same alerts on a server without the finding are "probed, not vulnerable" on Threats. And the
vuln page names the free virtual patch (crowdsecurity/vpatch-CVE-…) when the hub has one.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path

from . import access
from .feeds import Feed

CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
TYPES = ("scenarios", "appsec-rules")
WINDOW = dt.timedelta(days=7)          # alerts this recent count as "being attacked now"
# names for the ATT&CK chips (https://attack.mitre.org/techniques/<id>/); unknown ids show the id only
ATTACK = {
    "T1190": "Exploit public-facing application", "T1595": "Active scanning", "T1110": "Brute force",
    "T1078": "Valid accounts", "T1059": "Command and scripting interpreter", "T1083": "File and directory discovery",
    "T1046": "Network service discovery", "T1210": "Exploitation of remote services", "T1133": "External remote services",
    "T1498": "Network denial of service", "T1499": "Endpoint denial of service", "T1105": "Ingress tool transfer",
    "T1552": "Unsecured credentials", "T1592": "Gather victim host information", "T1589": "Gather victim identity information",
    "T1068": "Exploitation for privilege escalation", "T1203": "Exploitation for client execution",
    "T1505": "Server software component", "T1071": "Application layer protocol", "T1212": "Exploitation for credential access",
    "T1578": "Modify cloud compute infrastructure", "T1018": "Remote system discovery", "T1610": "Deploy container",
    "T1189": "Drive-by compromise", "T1006": "Direct volume access", "T1548": "Abuse elevation control mechanism",
    "T1087": "Account discovery", "T1070": "Indicator removal",
}


def _labels(item: dict) -> tuple[str, list[str], list[str]]:
    labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
    cls = [c for c in labels.get("classification") or [] if isinstance(c, str)]
    cves = sorted({c[4:].upper() for c in cls if c.lower().startswith("cve.") and CVE.fullmatch(c[4:])})
    techs = sorted({c[7:] for c in cls if c.startswith("attack.") and TECHNIQUE.fullmatch(c[7:])})
    return str(labels.get("label") or "")[:200], cves, techs


def parse_hub(conn: sqlite3.Connection, path: Path) -> int:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for typ in TYPES:
        for name, item in (data.get(typ) or {}).items():
            if not isinstance(item, dict):
                continue
            label, cves, techs = _labels(item)
            if cves or techs:
                rows.append((str(name)[:200], typ, label, ",".join(cves), ",".join(techs)))
    if len(rows) < 20:          # a truncated or changed index: keep the previous one
        raise ValueError(f"only {len(rows)} classified hub items")
    conn.execute("DELETE FROM cs_hub")
    conn.executemany("INSERT OR REPLACE INTO cs_hub(name, type, label, cves, attacks) VALUES(?, ?, ?, ?, ?)", rows)
    return len(rows)


FEEDS = [Feed("crowdsec-hub", "https://raw.githubusercontent.com/crowdsecurity/hub/master/.index.json",
              "crowdsec-hub-index.json", parse_hub,
              lambda conn: conn.execute("SELECT 1 FROM cs_hub LIMIT 1").fetchone() is not None)]


def index(conn: sqlite3.Connection) -> dict[str, tuple[list[str], list[str]]]:
    """name -> (CVEs, ATT&CK techniques)."""
    return {r["name"]: ([c for c in r["cves"].split(",") if c], [t for t in r["attacks"].split(",") if t])
            for r in conn.execute("SELECT name, cves, attacks FROM cs_hub")}


def cves_of(scenario: str | None, hub: dict) -> list[str]:
    """The CVEs an alert's scenario (or AppSec rule) aims at: the hub's labels, else a CVE id in its name
    (crowdsecurity/http-cve-2021-41773, a local vpatch rule)."""
    scenario = scenario or ""
    known = hub.get(scenario)
    if known and known[0]:
        return known[0]
    return sorted({c.upper() for c in CVE.findall(scenario)})


def attacks_of(scenario: str | None, hub: dict) -> list[dict]:
    known = hub.get(scenario or "")
    return [{"id": t, "name": ATTACK.get(t.split(".")[0], "")} for t in (known[1] if known else [])]


def vpatches(conn: sqlite3.Connection, cve: str) -> list[str]:
    """AppSec rules of the hub for this CVE (crowdsecurity/vpatch-CVE-…): a free virtual patch."""
    return [r[0] for r in conn.execute("SELECT name FROM cs_hub WHERE type = 'appsec-rules'"
                                       " AND ',' || cves || ',' LIKE ? ORDER BY name", (f"%,{cve.upper()},%",))]


def refresh_attacks(conn: sqlite3.Connection, at: dt.datetime | None = None) -> bool:
    """Rebuild cve_attacks from the alerts of the last 7 days; writes only when something changed (returns
    whether it did: then priorities moved and sentinel/escalate.py has something to look at)."""
    since = ((at or dt.datetime.now(dt.timezone.utc)) - WINDOW).isoformat(timespec="seconds")
    hub = index(conn)
    want: dict[tuple[int, str], list] = {}      # (server, cve) -> [first, last, n, scenario, {sources}]
    for r in conn.execute("SELECT server_id, scenario, MIN(created_at) f, MAX(created_at) l, COUNT(*) n FROM cs_alerts"
                          " WHERE created_at >= ? AND server_id IS NOT NULL GROUP BY server_id, scenario", (since,)):
        for cve in cves_of(r["scenario"], hub):
            w = want.setdefault((r["server_id"], cve), [r["f"], r["l"], 0, r["scenario"], set()])
            w[0], w[1], w[2] = min(w[0], r["f"]), max(w[1], r["l"]), w[2] + r["n"]
            w[4].add("crowdsec")
            if r["l"] >= w[1]:
                w[3] = r["scenario"]
    from . import cfedge      # Cloudflare plan: CVE paths hit at the edge count too (late import: no cycle)
    for r in cfedge.cve_hits(conn, since):
        w = want.setdefault((r["server_id"], r["cve"]), [r["f"], r["l"], 0, r["scenario"], set()])
        w[0], w[1], w[2] = min(w[0], r["f"]), max(w[1], r["l"]), w[2] + r["n"]
        w[4].add("cloudflare")
        if r["l"] >= w[1]:
            w[3] = r["scenario"]
    for w in want.values():
        w[4] = ",".join(sorted(w[4]))
    have = {(r[0], r[1]): list(r[2:]) for r in conn.execute(
        "SELECT server_id, vuln_id, first_at, last_at, n, scenario, sources FROM cve_attacks")}
    if have != want:
        conn.execute("DELETE FROM cve_attacks")
        conn.executemany("INSERT INTO cve_attacks(server_id, vuln_id, first_at, last_at, n, scenario, sources)"
                         " VALUES(?, ?, ?, ?, ?, ?, ?)", [(s, v, *w) for (s, v), w in want.items()])
        conn.commit()
    return have != want


def annotate(conn: sqlite3.Connection, server_id: int, scope: access.Scope, rows: list[dict]) -> list[dict]:
    """Threats rows (dicts with 'scenario') get 'cves' [{id, vulnerable}] and 'attacks' [{id, name}].
    vulnerable: the server has an open finding of that CVE among the targets the scope sees."""
    hub = index(conn)
    for r in rows:
        r["cves"] = [{"id": c} for c in cves_of(r.get("scenario"), hub)]
        r["attacks"] = attacks_of(r.get("scenario"), hub)
    ids = sorted({c["id"] for r in rows for c in r["cves"]})
    open_ = set()
    if ids:
        open_ = {x[0] for x in conn.execute(
            f"SELECT DISTINCT vuln_id FROM v_findings WHERE server_id = ? AND {access.tid_sql(scope)}"
            f" AND vuln_id IN ({','.join('?' * len(ids))})", (server_id, *ids))}
    for r in rows:
        for c in r["cves"]:
            c["vulnerable"] = c["id"] in open_
    return rows
