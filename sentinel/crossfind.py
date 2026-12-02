"""Urgent vulnerabilities across servers (UI v2 /urgent): the lists behind Fleet's P1, P2 and KEV numbers.

One row per CVE (counted once even when it sits on several servers), with the servers it sits on and how
many targets; or one row per server. Everything limited by the user's scope on each server."""
from __future__ import annotations

import sqlite3

from . import access, insights

KINDS = {"urgent": ("P1 + P2", "priority <= 2"), "p1": ("P1 · act now", "priority = 1"),
         "p2": ("P2 · this week", "priority = 2"), "kev": ("Exploited in the wild", "kev = 1")}


def kind_of(p: str | None, kev: str | None) -> str:
    if kev == "1":
        return "kev"
    return {"1": "p1", "2": "p2"}.get(p or "", "urgent")


def rows(conn: sqlite3.Connection, visible: list, scopes: dict, kind: str = "urgent", fix: bool = False,
         q: str = "", pkg: str = "", xpkg: list[str] | None = None) -> list[dict]:
    """[{vuln_id, priority, kev, epss, cvss, severity, pkgs, targets, first_seen, fix, exposure, servers: [{s, n}]}],
    worst first (priority, internet-facing, KEV, servers, targets). pkg: only that package; xpkg: never these packages."""
    cond = KINDS.get(kind, KINDS["urgent"])[1]
    if fix:
        cond += " AND fixed <> ''"
    args: list = []
    if q:
        cond += " AND (vuln_id LIKE ? OR pkg LIKE ?)"
        args = [f"%{q}%", f"%{q}%"]
    if pkg:
        cond += " AND pkg = ?"
        args.append(pkg)
    if xpkg:
        cond += f" AND pkg NOT IN ({','.join('?' * len(xpkg))})"
        args.extend(xpkg)
    out: dict[str, dict] = {}
    for s in visible:
        mine = access.tid_sql(scopes[s["id"]])
        ex = insights.exposure_sql(insights.snapshot(conn, s["id"]).exposure)     # per run, cached
        for r in conn.execute(
                f"SELECT vuln_id, {ex} ex, MIN(priority) p, MAX(kev) kev, MAX(COALESCE(kev_ransomware, '') = 'Known') rw, MAX(epss) epss, MAX(cvss) cvss, MIN(severity) sev,"
                " GROUP_CONCAT(DISTINCT pkg) pkgs, COUNT(DISTINCT target_id) n, MIN(first_seen) fs,"
                " MAX(fixed <> '') fix FROM v_findings_due"
                f" WHERE server_id = ? AND {cond} AND {mine} GROUP BY vuln_id", (s["id"], *args)):
            o = out.get(r["vuln_id"])
            if o is None:
                o = out[r["vuln_id"]] = {"vuln_id": r["vuln_id"], "priority": r["p"], "kev": r["kev"], "epss": r["epss"],
                                         "ransomware": r["rw"],
                                         "cvss": r["cvss"], "severity": r["sev"], "pkgs": set(), "targets": 0,
                                         "first_seen": r["fs"], "fix": r["fix"], "servers": [], "ex": r["ex"]}
            o["priority"] = min(o["priority"], r["p"])
            o["kev"] = max(o["kev"], r["kev"])
            o["ransomware"] = max(o["ransomware"], r["rw"])
            o["fix"] = max(o["fix"], r["fix"])
            o["ex"] = max(o["ex"], r["ex"])
            if r["epss"] is not None and (o["epss"] is None or r["epss"] > o["epss"]):
                o["epss"] = r["epss"]
            if r["fs"] and (not o["first_seen"] or r["fs"] < o["first_seen"]):
                o["first_seen"] = r["fs"]
            o["pkgs"].update((r["pkgs"] or "").split(","))
            o["targets"] += r["n"]
            o["servers"].append({"s": s, "n": r["n"]})
    res = list(out.values())
    for o in res:
        o["pkgs"] = sorted(p for p in o["pkgs"] if p)
        o["servers"].sort(key=lambda x: -x["n"])
        o["exposure"] = {2: "internet", 0: "internal"}.get(o["ex"])
    # within a priority, internet-facing first (research #8: a sort key, never a demotion)
    res.sort(key=lambda o: (o["priority"], -o["ex"], -o["ransomware"], -o["kev"], -len(o["servers"]), -o["targets"],
                            o["vuln_id"]))
    return res


def by_server(items: list[dict], visible: list) -> list[dict]:
    """Per server: how many of the listed CVEs sit there, how many are P1 / KEV."""
    agg = {s["id"]: {"s": s, "cves": 0, "p1": 0, "kev": 0, "targets": 0} for s in visible}
    for o in items:
        for x in o["servers"]:
            a = agg[x["s"]["id"]]
            a["cves"] += 1
            a["targets"] += x["n"]
            a["p1"] += o["priority"] == 1
            a["kev"] += bool(o["kev"])
    return sorted((a for a in agg.values() if a["cves"]), key=lambda a: (-a["p1"], -a["kev"], -a["cves"]))


def counts(conn: sqlite3.Connection, visible: list, scopes: dict) -> dict:
    """Distinct CVEs per list, for the tabs."""
    return {k: len(rows(conn, visible, scopes, k)) for k in ("p1", "p2", "kev")}
