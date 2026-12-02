"""Software search: packages with findings, running container images and lifecycle (EOL) rows that match a
name, on one or more servers. Read only; searches what Sentinel already stores (no full package inventory:
only packages that ever had a finding are in the database)."""
from __future__ import annotations

import re
import sqlite3

from . import access, eol, fixplan, insights

MIN_LEN = 2
LIMIT = 200


def like(q: str) -> str:
    """A LIKE pattern for `q` as a plain substring (use with ESCAPE '\\')."""
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _vulns_of(conn: sqlite3.Connection, rows: list[dict]) -> None:
    """Set "vulns" (open CVEs of the target; 0 is an answer too) on every row with a "tid": one grouped query
    per server, not one per row."""
    by_srv: dict[int, set[int]] = {}
    for r in rows:
        if r.get("tid"):
            by_srv.setdefault(r["srv"]["id"], set()).add(int(r["tid"]))
    n: dict[tuple[int, int], int] = {}
    for sid, tids in by_srv.items():
        for t, k in conn.execute("SELECT target_id, COUNT(DISTINCT vuln_id) FROM v_findings WHERE server_id = ?"
                                 f" AND target_id IN ({','.join('?' * len(tids))}) GROUP BY target_id",
                                 (sid, *tids)):
            n[(sid, t)] = k
    for r in rows:
        if r.get("tid"):
            r["vulns"] = n.get((r["srv"]["id"], int(r["tid"])), 0)


def _area_of(snap) -> dict[int, dict]:
    out: dict[int, dict] = {}
    for a in snap.areas:
        for tid in a["tids"]:
            out.setdefault(tid, a)
    return out


def search(conn: sqlite3.Connection, srvs: list, q: str, scopes: dict, limit: int = LIMIT) -> dict:
    """Rows for every server in `srvs` (already checked visible to the user), each limited to its
    access.Scope in `scopes` (server id -> Scope; a missing server shows nothing). `more` is True when cut at `limit`."""
    q = (q or "").strip()[:100]
    rows: list[dict] = []
    if len(q) < MIN_LEN or not srvs:
        return {"rows": rows, "more": False, "q": q}
    pat, needle = like(q), q.lower()
    by_id = {s["id"]: s for s in srvs}
    marks = ",".join("?" * len(by_id))
    scope_of = {sid: scopes.get(sid, access.NOTHING) for sid in by_id}
    snaps = {sid: insights.snapshot(conn, sid).restrict(scope_of[sid]) for sid in by_id}
    areas = {sid: _area_of(snap) for sid, snap in snaps.items()}
    # running containers (the latest inventory) whose image or name matches
    for sid, snap in snaps.items():
        for a in snap.areas:
            for c in a["containers"]:
                image = c.get("image") or ""
                if needle in image.lower() or needle in (c.get("name") or "").lower():
                    name, _, tag = image.rpartition(":") if ":" in image.split("/")[-1] else (image, "", "")
                    rows.append({"type": "image", "name": name or image, "versions": [tag] if tag else [],
                                 "srv": by_id[sid], "where": c.get("name") or "", "kind": "container",
                                 "tid": c.get("tid"), "area": a, "vulns": None, "pkg": None,
                                 "status": c.get("status") or c.get("state") or ""})
        # lifecycle rows (endoflife.date matched to the host OS, images and Magento)
        for e in eol.items(conn, snap):
            if needle in (e["item"] or "").lower() or needle in (e["where"] or "").lower():
                rows.append({"type": "lifecycle", "name": e["item"], "versions": [e["version"]] if e["version"] else [],
                             "srv": by_id[sid], "where": e["where"], "kind": e["kind"], "tid": None,
                             "area": next((a for a in snap.areas if a["name"] == e["project"]), None) if e["project"] else None,
                             "vulns": None, "pkg": None, "eol": e})
    # packages: open findings on active targets (accepted risks included: the link shows them too, acc=1)
    n_other = len(rows)
    mine = " OR ".join(f"(server_id = {int(sid)} AND {access.tid_sql(sc)})" for sid, sc in scope_of.items())
    for r in conn.execute(
            "SELECT pkg, server_id, target_id AS tid, target, kind, GROUP_CONCAT(DISTINCT installed) AS versions,"
            " COUNT(DISTINCT vuln_id) AS vulns, GROUP_CONCAT(DISTINCT path) AS paths FROM v_findings"
            f" WHERE server_id IN ({marks}) AND pkg LIKE ? ESCAPE '\\' AND ({mine})"
            " GROUP BY pkg, target_id ORDER BY vulns DESC, pkg, target LIMIT ?", (*by_id, pat, limit + 1)):
        rows.append({"type": "package", "name": r["pkg"], "versions": sorted(set((r["versions"] or "").split(","))),
                     "srv": by_id[r["server_id"]], "where": r["target"], "kind": r["kind"], "tid": r["tid"],
                     "area": areas[r["server_id"]].get(r["tid"]), "vulns": r["vulns"], "pkg": r["pkg"],
                     "paths": sorted(set(filter(None, (r["paths"] or "").split(","))))})   # inside an image (1.6)
    more = len(rows) - n_other > limit
    rows[n_other:] = group_by_name(rows[n_other:n_other + limit])    # only the package query is cut; images/lifecycle rows are all listed
    _vulns_of(conn, [r for r in rows[:n_other] if r["type"] == "image"])     # a running image that was scanned
    return {"rows": rows[:n_other + limit], "more": more, "q": q}


def group_by_name(rows: list[dict]) -> list[dict]:
    """Package rows of the same name side by side (a project's lockfile asks for it, its image runs it: two
    targets, one package), the names with the most open vulns first."""
    worst: dict[str, int] = {}
    for r in rows:
        worst[r["name"]] = max(worst.get(r["name"], 0), r["vulns"] or 0)
    return sorted(rows, key=lambda r: (-worst[r["name"]], r["name"], -(r["vulns"] or 0)))


# ---------- catalogue: "Where do we run X?" ----------

GROUPS = ["Operating systems", "Kernels", "Runtimes", "Web servers", "Databases", "Applications",
          "Other container images"]
# (group, product, pattern on the image's repository name without registry and namespace), first match wins
CATEGORIES: list[tuple[str, str, re.Pattern]] = [(g, p, re.compile(rx)) for g, p, rx in [
    ("Runtimes", "PHP", r"^php$"), ("Runtimes", "Node.js", r"^node$"), ("Runtimes", "Python", r"^python$"),
    ("Runtimes", "Ruby", r"^ruby$"), ("Runtimes", "Go", r"^golang$"),
    ("Runtimes", "Java", r"^(openjdk|eclipse-temurin|amazoncorretto)$"),
    ("Web servers", "nginx", r"^(nginx|openresty)$"), ("Web servers", "Apache httpd", r"^httpd$"),
    ("Web servers", "Varnish", r"^varnish$"), ("Web servers", "Traefik", r"^traefik$"),
    ("Web servers", "Caddy", r"^caddy$"), ("Web servers", "HAProxy", r"^haproxy$"),
    ("Databases", "MariaDB", r"^mariadb$"), ("Databases", "MySQL", r"^(mysql|percona|percona-server)$"),
    ("Databases", "PostgreSQL", r"^(postgres|postgis)$"), ("Databases", "Redis", r"^(redis|valkey|keydb)$"),
    ("Databases", "OpenSearch", r"^opensearch$"), ("Databases", "Elasticsearch", r"^elasticsearch$"),
    ("Databases", "RabbitMQ", r"^rabbitmq$"), ("Databases", "MongoDB", r"^mongo$"),
    ("Databases", "Memcached", r"^memcached$"),
]]
_VERSION = re.compile(r"^v?(\d+(?:\.\d+)?)")


def split_image(image: str) -> tuple[str, str]:
    """('mailhog/mailhog', 'latest') from 'mailhog/mailhog:latest'; a registry port is not a tag; no tag -> ''."""
    image = (image or "").split("@", 1)[0]
    last = image.split("/")[-1]
    if ":" in last:
        repo, _, tag = image.rpartition(":")
        return repo, tag
    return image, ""


def classify(image: str) -> tuple[str, str, str]:
    """(group, product, version) of a running image: known products by repository name with the tag's
    major.minor as version; anything else under "Other container images" by repository and full tag."""
    repo, tag = split_image(image)
    name = repo.split("/")[-1].lower()
    for group, product, rx in CATEGORIES:
        if rx.match(name):
            m = _VERSION.match(tag)
            return group, product, m.group(1) if m else (tag or "latest")
    return "Other container images", repo, tag or "latest"


def _places(conn: sqlite3.Connection, srvs: list, scopes: dict) -> list[dict]:
    """Every (group, product, version, place) the user may see on `srvs`; eol = the endoflife.date row if any."""
    out: list[dict] = []
    for srv in srvs:
        sc = scopes.get(srv["id"], access.NOTHING)
        if sc.tids is not None and not sc.tids and not sc.host:
            continue
        snap = insights.snapshot(conn, srv["id"]).restrict(sc)
        rows = eol.items(conn, snap)
        by_image = {r["where"]: r for r in rows if r["kind"] == "app" and r["where"] != r["project"]}

        def add(group, product, version, where, kind, area=None, tid=None, life=None, image=None):
            out.append({"group": group, "product": product, "version": version, "srv": srv, "area": area,
                        "where": where, "kind": kind, "tid": tid, "eol": life, "image": image})
        if sc.host:
            host_t = next(iter(snap.targets_of("host")), None)
            for r in rows:
                if r["kind"] == "os" and r["version"]:
                    item = r["item"].title() if r["item"].islower() else r["item"]
                    add("Operating systems", item, r["version"], "host", "host",
                        tid=host_t["id"] if host_t else None, life=r)
            if snap.meta.get("kernel"):
                kern_t = next(iter(snap.targets_of("kernel")), None)
                add("Kernels", "Linux", str(snap.meta["kernel"]), "host", "kernel", tid=kern_t["id"] if kern_t else None)
        for a in snap.areas:
            for c in a["containers"]:
                if not c.get("image"):
                    continue
                group, product, version = classify(c["image"])
                add(group, product, version, c.get("name") or c["image"], "container", area=a, tid=c.get("tid"),
                    life=by_image.get(c["image"]), image=c["image"])
        for r in rows:          # Magento / Mage-OS per project
            if r["kind"] == "app" and r["where"] == r["project"] and r["version"]:
                a = snap.areas_by_key.get(r["project"]) or next((x for x in snap.areas if x["name"] == r["project"]), None)
                add("Applications", r["item"].split(" ")[0], r["version"], r["project"], "project", area=a, life=r)
    return out


def _vkey(v: str):
    k = fixplan.version_key(v)
    return (1, k) if k is not None else (0, v)


def catalogue(conn: sqlite3.Connection, srvs: list, scopes: dict) -> dict:
    """{"groups": [{"title", "products": [{"product", "count", "versions": [{"version", "count", "eol"}]}]}]
    in GROUPS order, versions newest first; "partial": the servers in `srvs` without any scan yet}."""
    tree: dict[str, dict[str, dict[str, dict]]] = {}
    for p in _places(conn, srvs, scopes):
        v = tree.setdefault(p["group"], {}).setdefault(p["product"], {}).setdefault(
            p["version"], {"version": p["version"], "count": 0, "eol": None})
        v["count"] += 1
        life = p["eol"]
        if life and life.get("status") and (v["eol"] is None or
                                            eol.STATUS_ORDER[life["status"]] < eol.STATUS_ORDER[v["eol"]["status"]]):
            v["eol"] = life
    groups = []
    for title in GROUPS:
        prods = tree.get(title)
        if not prods:
            continue
        items = []
        for name in sorted(prods, key=str.lower):
            versions = sorted(prods[name].values(), key=lambda v: _vkey(v["version"]), reverse=True)
            items.append({"product": name, "versions": versions, "count": sum(v["count"] for v in versions)})
        groups.append({"title": title, "products": items})
    partial = [s for s in srvs if insights.snapshot(conn, s["id"]).run is None]
    return {"groups": groups, "partial": partial}


def places(conn: sqlite3.Connection, srvs: list, scopes: dict, product: str, version: str) -> list[dict]:
    """The places of one product version (catalogue drill-down) with "vulns": open CVEs of the target (0 when
    none; None when the place has no scanned target, e.g. a Magento project)."""
    rows = [p for p in _places(conn, srvs, scopes) if p["product"] == product and p["version"] == version]
    for p in rows:
        p["vulns"] = None
    _vulns_of(conn, rows)
    rows.sort(key=lambda p: (-(p["vulns"] or 0), servers_label(p["srv"]), (p["area"] or {}).get("name") or "", p["where"]))
    return rows


def servers_label(srv) -> str:
    return (srv["name"] or srv["slug"] or "").lower()
