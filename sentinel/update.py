"""Pending-update page: everything Sentinel knows about one package on one server, grouped per install
(target + installed version): the version that clears its fixable CVEs (same rules as the fix plan),
the CVEs, and the project each install belongs to. Accepted risks are counted apart, never mixed in.

The AI note on a package ('update:<pkg>') is one text for every server, like a 'vuln:' note: its facts
(ai_data) cover every server and name no server, target or project.

Read only, one query over the package's open findings."""
from __future__ import annotations

import re
import sqlite3
from pathlib import PurePosixPath

from . import fixplan, projfix
from .db import LOCAL_SERVER

# Package names that may go into an AI note key (npm @scope/name, composer vendor/name, Go module paths,
# Debian names with + and ~). No ':' (old notes used 'update:<slug>:<pkg>') and no spaces.
RE_PKG = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._/+~-]{0,119}$")
PKG_MAX = 200          # longest ?pkg= accepted at all
CVES_MAX = 60          # rows in the CVE table / the prompt
AI_CVES = 15

# lockfile name -> ecosystem
LOCK_ECO = {"composer.lock": "composer (PHP)", "package-lock.json": "npm", "yarn.lock": "npm",
            "pnpm-lock.yaml": "npm", "gemfile.lock": "rubygems", "poetry.lock": "pypi", "pipfile.lock": "pypi",
            "requirements.txt": "pypi", "cargo.lock": "cargo", "go.sum": "go", "go.mod": "go"}
KIND_LABEL = {"host": "host OS package", "kernel": "kernel", "image": "container image", "lockfile": "lockfile"}

SQL = ("SELECT target_id, kind, target, installed, fixed, vuln_id, priority, kev, epss, exploit, severity, title,"
       " EXISTS (SELECT 1 FROM accepted_risks a WHERE a.server_id = f.server_id AND a.vuln_id = f.vuln_id"
       " AND (a.target_id IS NULL OR a.target_id = f.target_id)"
       " AND a.revoked_at IS NULL AND a.expires >= date('now')) AS acc"
       " FROM v_findings f WHERE pkg = ?")


def ecosystem(kind: str, target: str) -> str:
    if kind == "lockfile":
        return LOCK_ECO.get(PurePosixPath(target or "").name.lower(), "lockfile")
    return {"host": "OS package", "kernel": "kernel", "image": "OS or library in image"}.get(kind, kind or "")


def _bump(installed: str, to: str) -> str:
    """'major' / 'minor' / 'patch' / '' (unknown) from the first numbers of the two versions."""
    a, b = fixplan.version_key(installed), fixplan.version_key(to)
    if a is None or b is None:
        return ""
    na = [x[1] for x in a[1:] if x[0] == fixplan._NUM][:3]
    nb = [x[1] for x in b[1:] if x[0] == fixplan._NUM][:3]
    if a[0] != b[0] or (na[:1] != nb[:1]):
        return "major"
    if na[1:2] != nb[1:2]:
        return "minor"
    return "patch" if na != nb else "release"


def gather(conn: sqlite3.Connection, srv, snap, pkg: str, tids=None) -> dict | None:
    """None when the server has no open finding for `pkg` (accepted ones included) on `tids`
    (the user's scope; None = every target). srv None (and snap None): every enabled server at once,
    without projects (the shared AI note; a disabled server is no longer part of the fleet)."""
    area_of: dict[int, dict] = {}
    for a in snap.areas if snap is not None else ():
        for tid in a["tids"]:
            area_of.setdefault(tid, a)
    installs: dict[tuple, dict] = {}
    cves: dict[str, dict] = {}
    acc_cves: set[str] = set()
    acc_findings = 0
    needs: dict[tuple, str] = {}
    seen = False
    cur = conn.cursor()
    cur.row_factory = None
    if srv is None:
        sql, args = SQL + " AND server_id IN (SELECT id FROM servers WHERE (enabled = 1 AND shadow_of IS NULL) OR id = ?)", (pkg, LOCAL_SERVER)
    else:
        sql, args = SQL + " AND server_id = ?", (pkg, srv["id"])
    if tids is not None:
        sql += f" AND target_id IN ({','.join(str(int(t)) for t in sorted(tids)) or 'NULL'})"
    for tid, kind, target, installed, fixed, vid, prio, kev, epss, expl, sev, title, acc in cur.execute(sql, args):
        seen = True
        if acc:
            acc_findings += 1
            acc_cves.add(vid)
            continue
        need = needs.get((installed, fixed))
        if need is None:
            need = needs[(installed, fixed)] = fixplan.needed_fix(installed, fixed)
        i = installs.get((tid, installed))
        if i is None:
            a = area_of.get(tid)
            i = installs[(tid, installed)] = {"tid": tid, "kind": kind, "target": target, "installed": installed,
                                              "eco": ecosystem(kind, target), "area": a, "need": set(),
                                              "nofix": 0, "c": fixplan.Counts(), "exploit": False}
        i["c"].add(vid, prio, kev, epss)
        i["exploit"] = i["exploit"] or bool(expl)
        if need:
            i["need"].add(need)
        else:
            i["nofix"] += 1
        c = cves.get(vid)
        if c is None:
            c = cves[vid] = {"vuln_id": vid, "priority": prio, "kev": bool(kev), "epss": epss, "exploit": expl or "",
                             "severity": sev or "", "title": title or "", "fixed": set(), "where": set()}
        c["priority"] = min(c["priority"], prio)
        c["kev"] = c["kev"] or bool(kev)
        if epss is not None and (c["epss"] is None or epss > c["epss"]):
            c["epss"] = epss
        if need:
            c["fixed"].add(need)
        c["where"].add(tid)
    if not seen:
        return None
    rows = []
    for i in installs.values():
        to, options = fixplan.smallest_clearing(i["need"]) if i["need"] else ("", [])
        rows.append({k: v for k, v in i.items() if k not in ("c", "need")} | i["c"].summary()
                    | {"to": to, "options": options, "bump": _bump(i["installed"], to) if to else ""})
    rows.sort(key=lambda d: (-d["by_prio"][1], -d["kev"], -d["cves"], d["target"], d["installed"]))
    cv = sorted(cves.values(), key=lambda c: (c["priority"], not c["kev"], not c["exploit"], -(c["epss"] or 0),
                                               c["vuln_id"]))
    for c in cv:
        c["fixed"] = ", ".join(sorted(c["fixed"], key=lambda v: fixplan.version_key(v) or ()))
        c["n_where"] = len(c.pop("where"))
    total = fixplan.Counts()
    for c in cv:
        total.add(c["vuln_id"], c["priority"], c["kev"], c["epss"])
    projects = sorted({r["area"]["key"]: r["area"] for r in rows if r["area"]}.values(), key=lambda a: a["name"])
    return {"pkg": pkg, "server": srv, "installs": rows, "cves": cv[:CVES_MAX], "n_cves": len(cv),
            "total": total.summary(), "exploit": sum(1 for c in cv if c["exploit"]),
            "ecosystems": sorted({r["eco"] for r in rows}), "projects": projects,
            "fixable": sum(1 for r in rows if r["to"] or r["options"]),
            "accepted_findings": acc_findings, "accepted_cves": len(acc_cves)}


def ai_data(d: dict) -> dict:
    """The facts for the shared AI note, from gather(conn, None, None, pkg). Server-neutral: installs are
    grouped by type, ecosystem and versions with a count of places, never a server, target or project
    name (the note is read on every server that has the package). Every scanned value is flattened by
    projfix._clean (names, versions and CVE titles come from scanners and lockfiles third parties write)."""
    c = projfix._clean
    groups: dict[tuple, dict] = {}
    for r in d["installs"]:
        g = {"type": KIND_LABEL.get(r["kind"], c(r["kind"])), "ecosystem": c(r["eco"]),
             "installed": c(r["installed"]),
             "update_to": c(r["to"] or " or ".join(r["options"])) or "no fixed version yet", "bump": r["bump"]}
        g = groups.setdefault(tuple(g.values()), g | {"places": 0, "cves": 0, "p1": 0, "kev": 0})
        g["places"] += 1
        g["cves"], g["p1"], g["kev"] = max(g["cves"], r["cves"]), max(g["p1"], r["by_prio"][1]), max(g["kev"], r["kev"])
    installs = sorted(groups.values(), key=lambda g: (-g["p1"], -g["kev"], -g["cves"], g["type"], g["ecosystem"],
                                                      g["installed"], g["update_to"]))
    return {"package": c(d["pkg"]), "ecosystems": [c(e) for e in d["ecosystems"]],
            "installs": installs[:20], "install_kinds_total": len(installs), "places_total": len(d["installs"]),
            "top_cves": [{"id": c(v["vuln_id"]), "severity": c(v["severity"]), "priority": f"P{v['priority']}",
                          "kev": v["kev"], "public_exploit": bool(v["exploit"]),
                          "epss": round(v["epss"], 3) if v["epss"] is not None else None,
                          "fixed_in": c(v["fixed"]), "title": c(v["title"])} for v in d["cves"][:AI_CVES]],
            "cves_total": d["n_cves"]}
