"""Fix planner: the open findings of one server grouped by remedy instead of by CVE.

One query reads the open findings; Python groups them per target and package into the smallest
version that clears every fixable CVE of that package, then rolls the packages up per target
("update image nginx:1.2", "composer update vendor/pkg in /var/www/foo/composer.lock").
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import PurePosixPath

SQL = ("SELECT target_id, kind, target, project, pkg, installed, fixed, vuln_id, priority,"
       " kev + (COALESCE(kev_ransomware, '') = 'Known') kev, epss FROM v_findings_due WHERE server_id = ?")     # accepted risks are counted apart (ACCEPTED_SQL)
ACCEPTED_SQL = ("SELECT COUNT(*), COUNT(DISTINCT f.vuln_id) FROM v_findings f WHERE f.server_id = :s AND EXISTS ("
                " SELECT 1 FROM accepted_risks a WHERE a.server_id = :s AND a.vuln_id = f.vuln_id"
                " AND (a.target_id IS NULL OR a.target_id = f.target_id)"
                " AND a.revoked_at IS NULL AND a.expires >= date('now'))")
# lockfile name -> the command that updates one package in it
LOCK_TOOLS = {"composer.lock": "composer update", "package-lock.json": "npm update", "yarn.lock": "yarn upgrade",
              "pnpm-lock.yaml": "pnpm update", "gemfile.lock": "bundle update", "poetry.lock": "poetry update",
              "pipfile.lock": "pipenv update", "cargo.lock": "cargo update -p", "go.sum": "go get",
              "go.mod": "go get", "requirements.txt": "pip install -U"}
_TOKEN = re.compile(r"(~?)(\d+|[A-Za-z]+)")
PRE_RELEASE = {"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "milestone"}
# ranks inside a version key: "~x" (dpkg) < pre-release word < end of version < other letters < numbers
_TILDE, _PRE, _END, _ALPHA, _NUM = -2, -1, 0, 1, 2


def _short_pre(v: str, start: int, end: int, t: str) -> bool:
    """PEP 440 '1.0a1' / '1.0b2' / '1.0c1' (the letter between two digits) and Maven '3.0-M1'
    ('m' after a digit, '-' or '.' and before a digit). A letter at the end stays a later release
    (openssl 1.1.1a > 1.1.1) and so does Debian's binNMU '+b1'."""
    before = v[start - 1] if start else ""
    after = v[end:end + 1]
    if not after.isdigit():
        return False
    if t in ("a", "b", "c"):
        return before.isdigit()
    return t == "m" and (before.isdigit() or before in ("-", "."))


def version_key(v: str) -> tuple | None:
    """A sortable key for a package version (semver, Debian/RPM 'epoch:upstream-release', PEP 440-ish),
    or None when it does not look like a version. Numbers compare as numbers; pre-releases sort below
    the release (1.0~rc1 < 1.0, 4.0.0-beta.2 < 4.0.0, 1.0rc1 < 1.0.0, 1.0a1 < 1.0, 3.0-M1 < 3.0); other letters sort above the end
    (openssl 1.1.1w > 1.1.1, 1.2-3ubuntu1 > 1.2-3) and below a number (1.2-3ubuntu1 < 1.2-4)."""
    v = (v or "").strip().lstrip("vV")
    epoch = 0
    if re.match(r"^\d+:", v):
        e, v = v.split(":", 1)
        epoch = int(e)
    if not v[:1].isdigit():
        return None
    key: list = [epoch]
    for m in _TOKEN.finditer(v):
        tilde, t = m.groups()
        if tilde:
            key.append((_TILDE, 1, int(t)) if t.isdigit() else (_TILDE, 0, t.lower()))
        elif t.isdigit():
            key.append((_NUM, int(t)))
        elif t.lower() in PRE_RELEASE or _short_pre(v, m.start(), m.end(), t.lower()):
            key.append((_PRE, t.lower()))
        else:
            key.append((_ALPHA, t.lower()))
    key.append((_END,))
    return tuple(key)


def fix_candidates(fixed: str) -> list[str]:
    """Trivy's FixedVersion may list several branches: "1.1.1w, 3.0.12"."""
    return [x.strip() for x in (fixed or "").split(",") if x.strip()]


def needed_fix(installed: str, fixed: str) -> str:
    """The fixed version for one finding: the lowest listed one above the installed version (the same
    branch); the only one when there is one; '' when there is none."""
    cands = fix_candidates(fixed)
    if len(cands) <= 1:
        return cands[0] if cands else ""
    keyed = [(version_key(c), c) for c in cands]
    if any(k is None for k, _ in keyed):
        return min(cands)
    inst = version_key(installed)
    above = [x for x in keyed if inst is None or x[0] > inst]
    return min(above or keyed)[1]


def smallest_clearing(versions: set[str]) -> tuple[str, list[str]]:
    """(the highest of the needed versions, []) when they all compare, else ('', every distinct version)."""
    keyed = [(version_key(v), v) for v in versions]
    if keyed and all(k is not None for k, _ in keyed):
        return max(keyed)[1], []
    return "", sorted(versions)


class Counts:
    """CVEs (each with its lowest priority), KEV CVEs, max EPSS and finding rows of one group."""
    __slots__ = ("prio", "kev", "rw", "epss", "findings")

    def __init__(self) -> None:
        self.prio: dict[str, int] = {}
        self.kev: set[str] = set()
        self.rw: set[str] = set()       # KEV with known ransomware campaign use
        self.epss: float | None = None
        self.findings = 0

    def add(self, vid: str, prio: int, kev, epss) -> None:
        self.findings += 1
        old = self.prio.get(vid)
        if old is None or prio < old:
            self.prio[vid] = prio
        if kev:     # 1 = KEV, 2 = KEV used by ransomware (SQL)
            self.kev.add(vid)
            if kev > 1:
                self.rw.add(vid)
        if epss is not None and (self.epss is None or epss > self.epss):
            self.epss = epss

    def summary(self) -> dict:
        by = {1: 0, 2: 0, 3: 0, 4: 0}
        for p in self.prio.values():
            by[p] = by.get(p, 0) + 1
        return {"cves": len(self.prio), "by_prio": by, "kev": len(self.kev), "ransomware": len(self.rw), "epss": self.epss,
                "findings": self.findings}


def _sort_key(d: dict) -> tuple:
    return (-d["by_prio"][1], -d["ransomware"], -d["kev"], -d["cves"], -(d["epss"] or 0))


def action(kind: str, target: str, pkgs: list[dict]) -> str:
    """The one-line remedy of a target."""
    one = pkgs[0] if len(pkgs) == 1 else None
    to = (f" to ≥ {one['to']}" if one and one["to"] else "") if one else ""
    names = {p["pkg"] for p in pkgs}
    # one package installed at several versions in the target (two copies of a library): name it once
    many = f"{pkgs[0]['pkg']} ({len(pkgs)} installs)" if len(pkgs) > 1 and len(names) == 1 else None
    if kind == "image":
        return f"Update image {target}" + (f" ({one['pkg']}{to})" if one else f" ({many or f'{len(pkgs)} packages'})")
    if kind == "lockfile":
        tool = LOCK_TOOLS.get(PurePosixPath(target).name.lower(), "Update")
        what = f"{one['pkg']}{to}" if one else many or f"{len(pkgs)} packages"
        return f"{tool} {what} in {target}"
    if kind == "kernel":
        return f"Upgrade the kernel ({one['pkg']}{to})" if one else f"Upgrade the kernel ({many or f'{len(pkgs)} packages'})"
    if one:
        return f"Upgrade {one['pkg']}{to} on the host"
    return f"Upgrade {many} on the host" if many else f"Upgrade {len(pkgs)} host packages"


def rid(server_id: int, kind: str, target: str) -> str:
    """A remedy's id for links: the same server, kind and target name give the same id after a rescan."""
    return hashlib.sha1(f"{server_id}|{kind}|{target}".encode()).hexdigest()[:12]


EFFORTS = ("", "patch", "minor", "major")


def _bump(installed: str, to: str) -> str:
    """How big one package's update is: a new epoch or first number = major, second = minor, else patch;
    '' when either version does not compare."""
    a, b = version_key(installed), version_key(to)
    if a is None or b is None:
        return ""
    if a[0] != b[0]:
        return "major"
    na = [t[1] for t in a[1:] if t[0] == _NUM]
    nb = [t[1] for t in b[1:] if t[0] == _NUM]
    if na[:1] != nb[:1]:
        return "major"
    return "minor" if na[1:2] != nb[1:2] else "patch"


def effort(pkgs: list[dict]) -> str:
    """The biggest update among the packages of a remedy (a hint for planning: "major" may break things)."""
    return max((_bump(p["installed"], p["to"]) for p in pkgs if p.get("to")), key=EFFORTS.index, default="")


def build(conn: sqlite3.Connection, server_id: int, tids=None, exposure: dict[int, str] | None = None) -> dict:
    """`tids` (optional) limits the plan to those targets (one project). {'remedies': [...], 'nofix': [...], 'total': findings, 'p1_total': P1 findings,
    'cleared': fixable findings, 'p1_cleared': fixable P1 findings, 'accepted_findings'/'accepted_cves':
    open findings left out because their risk is accepted}; both lists ordered by impact. exposure (insights
    Snapshot.exposure): each item gets 'exposure' and internet-facing ones go first among equal P1 counts."""
    targets: dict[int, dict] = {}
    nofix: dict[tuple, dict] = {}
    total = p1_total = cleared = p1_cleared = 0
    needs: dict[tuple, str] = {}
    cur = conn.cursor()
    cur.row_factory = None          # plain tuples: much faster than sqlite3.Row over 50k rows
    sql, params = SQL, (server_id,)
    if tids is not None:
        tids = sorted({int(t) for t in tids}) or [-1]
        sql, params = SQL + f" AND target_id IN ({','.join('?' * len(tids))})", (server_id, *tids)
    for tid, kind, target, project, pkg, installed, fixed, vid, prio, kev, epss in cur.execute(sql, params):
        total += 1
        p1 = prio == 1
        p1_total += p1
        need = needs.get((installed, fixed))
        if need is None:
            need = needs[(installed, fixed)] = needed_fix(installed, fixed)
        if not need:
            g = nofix.get((tid, pkg, installed))
            if g is None:
                g = nofix[(tid, pkg, installed)] = {"tid": tid, "kind": kind, "target": target, "project": project,
                                                    "pkg": pkg, "installed": installed, "c": Counts()}
            g["c"].add(vid, prio, kev, epss)
            continue
        cleared += 1
        p1_cleared += p1
        t = targets.get(tid)
        if t is None:
            t = targets[tid] = {"tid": tid, "kind": kind, "target": target, "project": project, "pkgs": {},
                                "c": Counts()}
        t["c"].add(vid, prio, kev, epss)
        pk = t["pkgs"].get((pkg, installed))
        if pk is None:
            pk = t["pkgs"][(pkg, installed)] = {"pkg": pkg, "installed": installed, "need": set(), "c": Counts()}
        pk["need"].add(need)
        pk["c"].add(vid, prio, kev, epss)
    remedies = []
    for t in targets.values():
        pkgs = []
        for pk in t["pkgs"].values():
            to, options = smallest_clearing(pk["need"])
            pkgs.append({"pkg": pk["pkg"], "installed": pk["installed"], "to": to, "options": options,
                         **pk["c"].summary()})
        pkgs.sort(key=_sort_key)
        remedies.append({"tid": t["tid"], "kind": t["kind"], "target": t["target"], "project": t["project"],
                         "pkgs": pkgs, "action": action(t["kind"], t["target"], pkgs), **t["c"].summary(),
                         "rid": rid(server_id, t["kind"], t["target"]), "effort": effort(pkgs),
                         "vids": dict(t["c"].prio), "kevs": set(t["c"].kev)})
    nf = [{k: v for k, v in g.items() if k != "c"} | g["c"].summary() | {"vids": dict(g["c"].prio)}
          for g in nofix.values()]
    ex = exposure or {}
    rank = {"internet": 2, "internal": 0}
    for d in (*remedies, *nf):
        d["exposure"] = ex.get(d["tid"])

    def key(d):     # research #8: internet-facing first within the same P1 count, never a demotion
        k = _sort_key(d)
        return (k[0], -rank.get(d["exposure"], 1), *k[1:])
    remedies.sort(key=lambda d: (*key(d), d["target"]))
    nf.sort(key=lambda d: (*key(d), d["target"], d["pkg"]))
    acc_sql = ACCEPTED_SQL if tids is None else \
        ACCEPTED_SQL + f" AND f.target_id IN ({','.join(str(t) for t in tids)})"
    acc_findings, acc_cves = conn.execute(acc_sql, {"s": server_id}).fetchone()
    return {"remedies": remedies, "nofix": nf, "total": total, "p1_total": p1_total, "cleared": cleared,
            "p1_cleared": p1_cleared, "nofix_findings": total - cleared,
            "accepted_findings": acc_findings, "accepted_cves": acc_cves}


WEIGHT = {1: 10.0, 2: 3.0, 3: 0.5, 4: 0.0}


def burn(plan: dict, n: int = 12) -> list[float]:
    """Risk score left after doing the first n remedies of the plan, in order: [now, after 1, ...].
    A CVE stops counting when no target holds it any more (fixed everywhere, nothing left without a fix)."""
    holders: dict[str, int] = {}
    best: dict[str, int] = {}
    for r in plan["remedies"] + plan["nofix"]:
        for v, p in r["vids"].items():
            holders[v] = holders.get(v, 0) + 1
            best[v] = min(best.get(v, 9), p)
    score = sum(WEIGHT.get(p, 0.0) for p in best.values())
    out = [score]
    for r in plan["remedies"][:n]:
        for v in r["vids"]:
            holders[v] -= 1
            if not holders[v]:
                score -= WEIGHT.get(best[v], 0.0)
        out.append(max(score, 0.0))
    return out


def get(conn: sqlite3.Connection, server_id: int, rid_: str, tids=None) -> dict | None:
    """One remedy of the server's plan (as build() gives it, `tids` = the user's scope) plus "cves": each fixable
    CVE it clears with its package, P1 first ("n_cves" keeps the distinct count); None when no remedy in scope has that id."""
    if tids is not None:
        tids = sorted({int(t) for t in tids})
        if not tids:
            return None
    t = conn.execute("SELECT id, kind, name FROM targets WHERE server_id = ? AND active = 1", (server_id,)).fetchall()
    mine = [x["id"] for x in t if rid(server_id, x["kind"], x["name"]) == rid_ and (tids is None or x["id"] in tids)]
    if not mine:
        return None
    rem = next((r for r in build(conn, server_id, mine)["remedies"] if r["rid"] == rid_), None)
    if rem is None:
        return None
    want = {(p["pkg"], p["installed"]): p["to"] for p in rem["pkgs"]}
    cves: dict[tuple, dict] = {}
    for f in conn.execute("SELECT vuln_id, pkg, installed, fixed, priority, kev, epss,"
                          " COALESCE(kev_ransomware, '') = 'Known' ransomware FROM v_findings_due"
                          " WHERE server_id = ? AND target_id = ?", (server_id, rem["tid"])):
        if (f["pkg"], f["installed"]) not in want or not needed_fix(f["installed"], f["fixed"]):
            continue
        key = (f["vuln_id"], f["pkg"], f["installed"])
        old = cves.get(key)
        if old is None or f["priority"] < old["priority"]:
            cves[key] = {"vuln_id": f["vuln_id"], "priority": f["priority"], "kev": f["kev"], "epss": f["epss"],
                         "ransomware": f["ransomware"],
                         "pkg": f["pkg"], "installed": f["installed"], "to": want[(f["pkg"], f["installed"])]}
    rem["n_cves"] = rem["cves"]                  # the distinct count; "cves" becomes the list
    rem["cves"] = sorted(cves.values(), key=lambda x: (x["priority"], -x["ransomware"], -x["kev"], -(x["epss"] or 0), x["vuln_id"]))
    return rem


def top_line(plan: dict, n: int = 3) -> str:
    """'Top fixes: Update image nginx:1 (3 CVEs, 1 P1); ...' for the digest mail, '' when nothing is fixable."""
    parts = [f"{r['action']} ({r['cves']} CVEs" + (f", {r['by_prio'][1]} P1" if r["by_prio"][1] else "") + ")"
             for r in plan["remedies"][:n]]
    return ("Top fixes: " + "; ".join(parts)) if parts else ""
