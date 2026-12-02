"""Vulnerabilities grouped by package (U3, findings ?group=pkg): one row per package with its installed versions,
CVEs per priority, targets, the version that clears them and the fix plan item of its worst target.

Uses the same WHERE as the CVE list (so the scope and every filter apply)."""
from __future__ import annotations

import sqlite3

from . import fixplan

LIMIT = 500


def rows(conn: sqlite3.Connection, server_id: int, where: str, args, view: str = "v_findings_due") -> list[dict]:
    """[{pkg, versions, cves, by_prio {1..4}, kev, targets, to, options, rid, worst_target, worst_tid}], worst first."""
    pk: dict[str, dict] = {}
    for r in conn.execute(f"SELECT pkg, installed, fixed, vuln_id, priority, kev, target_id, kind, target"
                          f" FROM {view} WHERE {where}", args):
        name = r["pkg"] or "?"
        d = pk.get(name)
        if d is None:
            d = pk[name] = {"pkg": name, "versions": set(), "counts": fixplan.Counts(), "tids": set(), "need": set(),
                            "nofix": False, "worst": {}}
        d["versions"].add(r["installed"] or "?")
        d["counts"].add(r["vuln_id"], r["priority"], r["kev"], None)
        d["tids"].add(r["target_id"])
        need = fixplan.needed_fix(r["installed"] or "", r["fixed"] or "")
        if need:
            d["need"].add(need)
        else:
            d["nofix"] = True
        # per target: its worst priority, to pick the fix plan item to link
        t = d["worst"].get(r["target_id"])
        if t is None or r["priority"] < t[0]:
            d["worst"][r["target_id"]] = (r["priority"], r["kind"], r["target"], r["target_id"])
    out = []
    for d in pk.values():
        s = d["counts"].summary()
        to, options = fixplan.smallest_clearing(d["need"]) if d["need"] else ("", [])
        worst = min(d["worst"].values(), key=lambda x: (x[0], x[2] or "")) if d["worst"] else None
        out.append({"pkg": d["pkg"], "versions": sorted(d["versions"]), "cves": s["cves"], "by_prio": s["by_prio"],
                    "kev": s["kev"], "targets": len(d["tids"]), "to": to, "options": options,
                    "partial_fix": d["nofix"] and bool(d["need"]), "has_fix": bool(d["need"]),
                    "rid": fixplan.rid(server_id, worst[1], worst[2]) if worst and d["need"] else "",
                    "worst_target": worst[2] if worst else "", "worst_tid": worst[3] if worst else None})
    out.sort(key=lambda o: (-o["by_prio"][1], -o["by_prio"][2], -o["kev"], -o["cves"], o["pkg"]))
    return out[:LIMIT]
