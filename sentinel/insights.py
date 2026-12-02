"""Aggregations behind the dashboard, the areas pages and the infrastructure map.

Everything is computed from the open findings (`v_findings`) and the latest run's
meta.json, and cached until either changes (a new import or a KEV/EPSS refresh).

Risk score of a node = 10 x P1 + 3 x P2 + 0.5 x P3 (rounded up), counted over distinct CVEs.
P4 is too noisy to rank by; it is shown but does not move the score.
"""
from __future__ import annotations

import bisect
import copy
import json
import ipaddress
import math
import re
import sqlite3
import threading
from dataclasses import dataclass, field

from . import accepted
from .db import LOCAL_SERVER

WEIGHTS = {1: 10.0, 2: 3.0, 3: 0.5}
LAYERS = (  # (target kind, title, what it is)
    ("kernel", "Kernel", "the running Linux kernel"),
    ("host", "Host OS", "Debian packages on the server"),
    ("image", "Container images", "everything inside the running images"),
    ("lockfile", "App dependencies", "composer / npm / pip lockfiles of the projects"),
)


def score_of(counts: dict[int, int]) -> int:
    return math.ceil(sum(WEIGHTS.get(p, 0) * n for p, n in counts.items()))


def level_of(counts: dict[int, int], scanned: bool = True) -> str:
    """CSS level of the worst open priority: p1 .. p4, ok, or none (no data)."""
    if not scanned:
        return "none"
    for p in (1, 2, 3, 4):
        if counts.get(p):
            return f"p{p}"
    return "ok"


@dataclass
class Bucket:
    """A set of distinct CVEs with their best (lowest) priority."""
    vulns: dict[str, int] = field(default_factory=dict)

    def add(self, other: "Bucket | dict[str, int]") -> None:
        src = other.vulns if isinstance(other, Bucket) else other
        for v, p in src.items():
            if p < self.vulns.get(v, 9):
                self.vulns[v] = p

    @property
    def counts(self) -> dict[int, int]:
        c = {1: 0, 2: 0, 3: 0, 4: 0}
        for p in self.vulns.values():
            c[p] += 1
        return c

    @property
    def score(self) -> int:
        return score_of(self.counts)

    @property
    def level(self) -> str:
        return level_of(self.counts)

    @property
    def total(self) -> int:
        return len(self.vulns)


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-").lower() or "area"


def area_key(name: str, path: str | None, taken: set[str]) -> str:
    """The key of an area named `name`: its slug, or "<parent dir>-<name>" when the slug is taken. `taken` is
    not changed (the caller adds the key)."""
    key = _slug(name)
    if key in taken:
        parent = path.rstrip("/").split("/")[-2] if path and path.count("/") > 1 else "x"
        key = _slug(f"{parent}-{name}")
    return key


def _published(ports: str | None) -> list[str]:
    """'0.0.0.0:443->443/tcp, 127.0.0.1:32770->5432/tcp' -> ['0.0.0.0:443', ...] (host side only)."""
    out = []
    for part in (ports or "").split(","):
        part = part.strip()
        if "->" in part:
            out.append(part.split("->")[0].replace("[::]", "::"))
    return sorted(set(out))


# containers behind the web tier that the internet never talks to directly (by image name / container name)
RE_BACKEND_IMAGE = re.compile(r"(?:^|/)(?:mysql|mariadb|percona|postgres|postgis|redis|valkey|keydb|memcached|"
                              r"opensearch|elasticsearch|rabbitmq|mongo|clickhouse|mailpit|mailhog)(?:[:@/-]|$)", re.I)
RE_BACKGROUND_NAME = re.compile(r"cron|consumer|queue|worker|scheduler|build", re.I)


def container_faces_internet(c: dict, area_exposed: bool) -> bool:
    """See Snapshot._exposure. c: an area container ({virtual_host, published, image, name, ...})."""
    if c.get("virtual_host") or any(not hp.startswith(("127.", "::1")) for hp in c.get("published") or []):
        return True
    if not area_exposed:
        return False
    image = (c.get("image") or "").split("@")[0]
    return not (RE_BACKEND_IMAGE.search(image) or RE_BACKGROUND_NAME.search(c.get("name") or ""))


EXPOSURE_RANK = {"internet": 2, "internal": 0}     # unknown = 1: internet-facing first within a priority


def exposure_of(exposure: dict[int, str], tids) -> str | None:
    """A CVE's exposure over the targets it sits on: 'internet' when one target is, 'internal' when every target
    is known internal, else None (unknown, no chip)."""
    vals = [exposure.get(t) for t in tids]
    if any(v == "internet" for v in vals):
        return "internet"
    if vals and all(v == "internal" for v in vals):
        return "internal"
    return None


def exposure_sql(exposure: dict[int, str], col: str = "target_id") -> str:
    """SQL rank of a findings group: MAX(...) gives 2 internet / 1 unknown / 0 every target internal."""
    net = ",".join(str(int(t)) for t, v in exposure.items() if v == "internet")
    inn = ",".join(str(int(t)) for t, v in exposure.items() if v == "internal")
    parts = (f" WHEN {col} IN ({net}) THEN 2" if net else "") + (f" WHEN {col} IN ({inn}) THEN 0" if inn else "")
    return f"MAX(CASE{parts} ELSE 1 END)" if parts else "1"


# names a vhost carries that say nothing about which site it serves (image defaults, catch-alls)
PLACEHOLDER_NAMES = {"www.example.com", "example.com", "localhost", "localhost.localdomain", "_", "_default_"}
RE_DOMAIN = re.compile(r"(\*\.)?[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+")
RE_CONTAINER_FILE = re.compile(r"container ([0-9a-f]{12}):/")
WEB_KINDS = frozenset({"magento2", "laravel", "symfony", "wordpress", "drupal"})    # kinds a web server serves
RE_LOCAL_PROXY = re.compile(r"https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})(?:/|$)")
RE_PROXY_HOST = re.compile(r"https?://(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+))(?::\d{1,5})?(?:/|$)")


def real_names(names) -> list[str]:
    """The vhost names that are domains: lower case, no trailing dot; drops placeholders, `*`,
    IP literals, nginx regexes and single-label names."""
    out = []
    for n in names if isinstance(names, list) else []:
        if not isinstance(n, str) or len(n) > 253:
            continue
        n = n.strip().lower().rstrip(".")
        if n in PLACEHOLDER_NAMES or not RE_DOMAIN.fullmatch(n) or re.fullmatch(r"[0-9.]+", n):
            continue
        if n not in out:
            out.append(n)
    return out


def _ip(text) -> str | None:
    """`text` as a normalised IP address, or None."""
    try:
        return str(ipaddress.ip_address(text)) if isinstance(text, str) else None
    except ValueError:
        return None


def _vhost_domains(containers: list, vhosts) -> dict[str, dict[str, list[str]]]:
    """container name -> {"public": [...], "internal": [...]}: the domains of the vhosts that serve it.
    - a host vhost forwarding to it: proxy_pass to 127.0.0.1/localhost:<port> where <port> is a host
      port the container publishes, or to the container's own IP (docker inspect, probe 1.3) -> public;
    - a vhost read inside the container (file "container <id12>:/...", probe 1.3 reports the id):
      public when the container publishes a port on a non-loopback address or a host vhost forwards
      to it, else internal ("configured, not seen from outside")."""
    by_id, by_port, by_ip, published = {}, {}, {}, set()
    for c in containers:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        if isinstance(c.get("id"), str):
            by_id[c["id"][:12]] = c["name"]
        for ip in c.get("ips") if isinstance(c.get("ips"), list) else []:
            if _ip(ip):
                by_ip.setdefault(_ip(ip), c["name"])
        for hp in _published(c.get("ports") if isinstance(c.get("ports"), str) else None):
            ip, _, port = hp.rpartition(":")
            first, _, last = port.partition("-")          # a published range: 8000-8010
            last = last or first
            if not (first.isdigit() and last.isdigit()):
                continue
            if not ip.startswith(("127.", "::1")):
                published.add(c["name"])                  # even a range too wide to map port by port
            if ip in ("127.0.0.1", "0.0.0.0", "::", "::1", "") and 0 <= int(last) - int(first) <= 1024:
                for p in range(int(first), int(last) + 1):
                    by_port.setdefault(p, c["name"])
    forwarded: dict[str, list[str]] = {}          # host vhosts that forward to a container
    inside: dict[str, list[str]] = {}             # vhosts read inside a container
    for v in vhosts if isinstance(vhosts, list) else []:
        if not isinstance(v, dict):
            continue
        names = real_names(v.get("names"))
        if not names:
            continue
        m = RE_CONTAINER_FILE.match(v["file"]) if isinstance(v.get("file"), str) else None
        if m:
            if by_id.get(m.group(1)):
                inside.setdefault(by_id[m.group(1)], []).extend(names)
            continue
        for u in v.get("proxy_pass") if isinstance(v.get("proxy_pass"), list) else []:
            p = RE_LOCAL_PROXY.match(u) if isinstance(u, str) else None
            if p:
                name = by_port.get(int(p.group(1)))
            else:
                h = RE_PROXY_HOST.match(u) if isinstance(u, str) else None
                name = by_ip.get(_ip(h.group(1) or h.group(2))) if h else None
            if name:
                forwarded.setdefault(name, []).extend(names)
    out: dict[str, dict[str, list[str]]] = {}
    for name in set(forwarded) | set(inside):
        public = name in published or name in forwarded
        out[name] = {"public": forwarded.get(name, []) + (inside.get(name, []) if public else []),
                     "internal": [] if public else inside.get(name, [])}
    return out


class Snapshot:
    """One consistent picture of the infrastructure and its open vulnerabilities."""

    def __init__(self, conn: sqlite3.Connection, server_id: int = LOCAL_SERVER):
        self.server_id = server_id
        # a pre-multi-server DB (the migration check reads one) has a single server and no column
        cond, arg = ("server_id = ?", (server_id,)) if conn.execute(
            "SELECT 1 FROM pragma_table_info('targets') WHERE name = 'server_id'").fetchone() else ("1", ())
        # the newest full run: an images-only run (the local bridge, staging-on-probe A7) has no host meta
        run = conn.execute(f"SELECT * FROM runs WHERE {cond} AND coalesce(json_extract(meta, '$.images_only'), 0) = 0"
                           " ORDER BY id DESC LIMIT 1", arg).fetchone()
        self.run = dict(run) if run else None
        self.meta: dict = json.loads(run["meta"]) if run else {}
        self.targets = {r["id"]: dict(r) for r in
                        conn.execute(f"SELECT * FROM targets WHERE active = 1 AND {cond}", arg)}
        self.by_target: dict[int, Bucket] = {tid: Bucket() for tid in self.targets}
        self.fixable: dict[int, set[str]] = {tid: set() for tid in self.targets}
        self.kev: set[str] = set()      # open CVEs in the CISA KEV list (a scope keeps those in its total)
        # accepted risks (sentinel/accepted.py) do not count; the old DB has no such view
        view = "v_findings_due" if arg else "v_findings"
        for r in conn.execute("SELECT target_id, vuln_id, MIN(priority) AS p, MAX(fixed <> '') AS fx, MAX(kev) AS k"
                              f" FROM {view} WHERE {cond} GROUP BY target_id, vuln_id", arg):
            self.by_target[r["target_id"]].vulns[r["vuln_id"]] = r["p"]
            if r["fx"]:
                self.fixable[r["target_id"]].add(r["vuln_id"])
            if r["k"]:
                self.kev.add(r["vuln_id"])
        self.total = Bucket()
        for b in self.by_target.values():
            self.total.add(b)
        self.layers = self._layers()
        # path -> projects row (meta/projects.json, plan 03) of the server; none before the multi-server DB
        self.rows: dict[str, dict] = {}
        if arg:
            for r in conn.execute("SELECT * FROM projects WHERE server_id = ? AND gone_at IS NULL ORDER BY path",
                                  arg):
                row = dict(r)
                try:
                    row["facts"] = json.loads(row["facts"] or "{}")
                except ValueError:
                    row["facts"] = {}
                row["facts"] = row["facts"] if isinstance(row["facts"], dict) else {}
                self.rows[row["path"]] = row
        self.areas = self._areas()
        self.areas_by_key = {a["key"]: a for a in self.areas}
        self.exposure = self._exposure()

    # ---------- small helpers ----------
    def targets_of(self, kind: str) -> list[dict]:
        return [t for t in self.targets.values() if t["kind"] == kind]

    def node(self, tids: list[int]) -> dict:
        b = Bucket()
        for tid in tids:
            b.add(self.by_target.get(tid, Bucket()))
        scanned = any(self.targets[t]["error"] is None for t in tids if t in self.targets)
        return {"counts": b.counts, "score": b.score, "total": b.total,
                "level": level_of(b.counts, scanned=bool(tids) and scanned),
                "fixable": len(set().union(*(self.fixable.get(t, set()) for t in tids)) if tids else set()),
                "tids": tids}

    def scope_tids(self, scopes: set[str]) -> set[int] | None:
        """Targets a notification scope covers: None = everything ('*'); 'server' = kernel, host
        packages and anything that belongs to no project; otherwise the targets of those areas."""
        if "*" in scopes:
            return None
        tids: set[int] = set()
        for key in scopes:
            tids.update((self.areas_by_key.get(key) or {}).get("tids") or [])
        if "server" in scopes:
            in_area = {t for a in self.areas for t in a["tids"]}
            tids.update(t for t in self.targets if t not in in_area or self.targets[t]["kind"] in ("kernel", "host"))
        return tids

    def restrict(self, scope) -> "Snapshot":
        """The same picture limited to an access.Scope: only its targets, its projects and (without
        the host) no host details. A shallow copy: the cached snapshot is never changed."""
        if scope.tids is None:
            return self
        keep = set(scope.tids)
        new = copy.copy(self)
        new.targets = {t: v for t, v in self.targets.items() if t in keep}
        new.by_target = {t: b for t, b in self.by_target.items() if t in keep}
        new.fixable = {t: v for t, v in self.fixable.items() if t in keep}
        new.total = Bucket()
        for b in new.by_target.values():
            new.total.add(b)
        new.layers = new._layers()
        new.areas = [a for a in self.areas if scope.projects is None or a["key"] in scope.projects]
        new.areas_by_key = {a["key"]: a for a in new.areas}
        new.rows = {p: r for p, r in self.rows.items() if r["key"] in new.areas_by_key}
        names = {c.get("name") for a in new.areas for c in a["containers"]}
        meta = dict(self.meta)
        meta["containers"] = [c for c in self.meta.get("containers") or [] if c.get("name") in names]
        meta["projects"] = [p for p in self.meta.get("projects") or []
                            if p.get("name") in {a["name"] for a in new.areas}]
        meta["scans"] = [s for s in self.meta.get("scans") or [] if s.get("name") in
                         {t["name"] for t in new.targets.values()}]
        if not scope.host:     # listeners, SSH, kernel and OS are the host's
            for k in ("listeners", "ssh_ports", "kernel_info", "kernel", "os"):
                meta.pop(k, None)
        new.meta = meta
        return new

    def area_for(self, c: dict) -> str:
        """Key of the area a container {"name", "workdir", "project"} belongs to, stopped ones included;
        "" when none would take it."""
        nm = c.get("name")
        a = next((a for a in self.areas if any(x.get("name") == nm for x in a["containers"])), None) \
            or self._find(c.get("workdir"), c.get("project")) or self._listed.get(nm)
        if a is not None:
            return a["key"]
        label = (c.get("workdir") or "").rstrip("/").split("/")[-1] or c.get("project") or "standalone"
        return _slug(label) if _slug(label) in self.areas_by_key else ""

    def _image_target(self, image: str) -> int | None:
        return next((t["id"] for t in self.targets.values() if t["kind"] == "image" and t["name"] == image), None)

    # ---------- layers ----------
    def _layers(self) -> list[dict]:
        out = []
        for kind, title, desc in LAYERS:
            tids = [t["id"] for t in self.targets_of(kind)]
            out.append({"kind": kind, "title": title, "desc": desc, "targets": len(tids), **self.node(tids)})
        return out

    # ---------- areas: a project directory and everything that runs from it ----------
    def _areas(self) -> list[dict]:
        projects = self.meta.get("projects") or []
        areas: dict[str, dict] = {}
        keys: set[str] = set()
        rows: dict[str, dict] = getattr(self, "rows", {})     # a test may build a Snapshot without __init__

        def new_area(name: str, path: str | None, magento: str | None = None) -> dict:
            row = rows.get(path) if path else None
            key = row["key"] if row and row["key"] not in keys else area_key(name, path, keys)
            keys.add(key)
            a = {"key": key, "name": name, "path": path, "magento": magento, "containers": [], "lockfiles": [],
                 "vhosts": [], "vhosts_internal": [], "host_sites": [], "networks": set(), "public_ports": [],
                 "local_ports": [],
                 "kind": row["kind"] if row else "", "git": (row["facts"].get("git") or None) if row else None,
                 "facts": row["facts"] if row else {}, "links": None,
                 "found_by": (row["facts"].get("found_by") or []) if row else [], "meta_only": False,
                 "project": row}
            areas[key] = a
            return a

        # Discovery (the projects table, hourly) is newer than the run meta (the nightly scan). After the project
        # roots change, the last scan still lists the old projects: one that sits inside a live project of the
        # table and is no project there is a stale child (oakdale: roots /home/oakdale/www made app/, vendor/, pub/ ...
        # projects of their own). It gets no area; its lockfiles go to the live project by path below.
        def stale(path: str | None) -> bool:
            return bool(path) and path not in rows and any(path.startswith(r.rstrip("/") + "/") for r in rows)

        for p in projects:
            if not stale(p.get("path")):
                new_area(p["name"], p.get("path"), p.get("magento"))
        # ruling S11: a project only meta/projects.json knows is an area without targets or findings
        have = {a["path"] for a in areas.values() if a["path"]}
        for path, row in sorted(rows.items()):
            if path not in have:
                new_area(row["name"], row["path"])["meta_only"] = True
        # ruling S12: a container a project lists goes to it rather than to a pseudo-area
        listed: dict[str, dict] = {}
        for path, row in sorted(rows.items()):
            a = next((x for x in areas.values() if x["path"] == path), None)
            for name in row["facts"].get("containers") or []:
                if a is not None and isinstance(name, str):
                    listed.setdefault(name, a)

        def find_area(workdir: str | None, compose: str | None) -> dict | None:
            if workdir:
                best = max((a for a in areas.values() if a["path"] and
                            (workdir == a["path"] or workdir.startswith(a["path"].rstrip("/") + "/"))),
                           key=lambda a: len(a["path"]), default=None)
                if best:
                    return best
                base = _norm(workdir.rstrip("/").split("/")[-1])
                best = next((a for a in areas.values() if _norm(a["name"]) == base), None)
                if best:
                    return best
            if compose:
                c = _norm(compose)
                best = next((a for a in areas.values() if _norm(a["name"]) == c), None) or \
                    next((a for a in areas.values() if _norm(a["name"]) and c.startswith(_norm(a["name"]))), None)
                if best:
                    return best
            return None

        self._find, self._listed = find_area, listed
        domains = _vhost_domains(self.meta.get("containers") or [], self.meta.get("vhosts"))
        for c in self.meta.get("containers") or []:
            a = find_area(c.get("workdir"), c.get("project")) or listed.get(c.get("name"))
            if a is None:
                label = (c.get("workdir") or "").rstrip("/").split("/")[-1] or c.get("project") or "standalone"
                a = areas.get(_slug(label)) or new_area(label, c.get("workdir"))
            tid = self._image_target(c.get("image"))
            pub = _published(c.get("ports"))
            a["containers"].append({**c, "tid": tid, "published": pub, **self.node([tid] if tid else [])})
            if c.get("virtual_host"):
                a["vhosts"] += [h.strip() for h in c["virtual_host"].split(",") if h.strip()]
            a["vhosts"] += (domains.get(c.get("name")) or {}).get("public", [])
            a["vhosts_internal"] += (domains.get(c.get("name")) or {}).get("internal", [])
            a["networks"].update(c.get("networks") or [])
            for hp in pub:
                (a["local_ports"] if hp.startswith(("127.", "::1")) else a["public_ports"]).append(hp)

        # the host's own web server (nginx / apache outside docker): a vhost whose document root is inside a
        # project serves that project (oakdale, cPanel hosts: no container anywhere, the shop is still public)
        for v in self.meta.get("vhosts") if isinstance(self.meta.get("vhosts"), list) else []:
            if not isinstance(v, dict) or not isinstance(v.get("root"), str) or not isinstance(v.get("file"), str) \
                    or RE_CONTAINER_FILE.match(v["file"]):
                continue
            names, root = real_names(v.get("names")), v["root"].rstrip("/")
            a = max((a for a in areas.values() if a["path"] and
                     (root == a["path"].rstrip("/") or root.startswith(a["path"].rstrip("/") + "/"))),
                    key=lambda a: len(a["path"]), default=None)
            if a is not None and names:
                a["vhosts"] += names
                a["host_sites"] += names
        # a host vhost whose root the scan could not read (Magento's `set $MAGE_ROOT` + include): it goes to the
        # project named like one of its labels (staging.shop.ro -> "staging"), or to the one project on the
        # server that can be a site and has none
        sited = [a for a in areas.values() if a["path"] and not a["containers"] and not a["vhosts"]
                 and WEB_KINDS & set((a["facts"] or {}).get("kinds") or [])]
        for v in self.meta.get("vhosts") if isinstance(self.meta.get("vhosts"), list) else []:
            if not isinstance(v, dict) or not isinstance(v.get("file"), str) or RE_CONTAINER_FILE.match(v["file"]) \
                    or v.get("root") or v.get("proxy_pass"):
                continue
            names = real_names(v.get("names"))
            labels = {l for n in names for l in n.lower().split(".")}
            named = [a for a in sited if _norm(a["name"]) in labels]
            a = named[0] if len(named) == 1 else (sited[0] if len(sited) == 1 else None)
            if a is not None and names:
                a["vhosts"] += names
                a["host_sites"] += names

        lock_paths = {s["name"]: s.get("path") for s in self.meta.get("scans") or [] if s["kind"] == "lockfile"}
        for t in self.targets_of("lockfile"):
            path = lock_paths.get(t["name"])
            a = find_area(path.rsplit("/", 1)[0] if path else None, t["project"])
            if a is None:
                a = areas.get(_slug(t["project"] or "")) or new_area(t["project"] or t["name"], None)
            a["lockfiles"].append({"name": t["name"], "tid": t["id"], "error": t["error"], **self.node([t["id"]])})

        out = []
        for a in areas.values():
            tids = sorted({c["tid"] for c in a["containers"] if c["tid"]} | {l["tid"] for l in a["lockfiles"]})
            a.update(self.node(tids))
            a["networks"] = sorted(a["networks"])
            a["vhosts"] = sorted(set(a["vhosts"]))
            a["host_sites"] = sorted(set(a["host_sites"]))
            a["vhosts_internal"] = sorted(set(a["vhosts_internal"]) - set(a["vhosts"]))
            a["exposed"] = bool(a["vhosts"] or a["public_ports"])
            a["containers"].sort(key=lambda c: (-c["score"], c["name"] or ""))
            a["lockfiles"].sort(key=lambda l: (-l["score"], l["name"]))
            a["workloads"] = len(a["containers"]) + len(a["lockfiles"])
            if a["lockfiles"]:
                a["meta_only"] = False      # a lockfile of it was scanned (a stale child folded in above)
            img = Bucket()
            for tid in {c["tid"] for c in a["containers"] if c["tid"]}:
                img.add(self.by_target[tid])
            dep = Bucket()
            for l in a["lockfiles"]:
                dep.add(self.by_target[l["tid"]])
            a["split"] = {"image": {"counts": img.counts, "score": img.score},
                          "lockfile": {"counts": dep.counts, "score": dep.score}}
            out.append(a)
        out.sort(key=lambda a: (-a["score"], -a["counts"][4], a["name"].lower()))
        return out

    # ---------- exposure context (research SUMMARY #8, Batch 16 Q5: a chip and a sort key, never a demotion) -------
    def _exposure(self) -> dict[int, str]:
        """target id -> 'internet' | 'internal', computed once per run (the snapshot is cached).

        A container faces the internet when it serves a vhost or publishes a port on a public address, or when it
        runs in a project that does (the PHP behind the web server) unless it is a backend service (DB, cache,
        search, queue) or a cron / consumer / worker. An image is internet-facing when one of its containers is;
        an image that no container runs (a build image) is internal. A lockfile follows its project (projects
        without containers and without a site of the host's web server: unknown). Kernel and host packages: unknown (no chip). No container list: unknown."""
        if "containers" not in self.meta:
            return {}
        out: dict[int, str] = {}
        for a in self.areas:
            for c in a["containers"]:
                if c["tid"]:
                    if container_faces_internet(c, a["exposed"]):
                        out[c["tid"]] = "internet"
                    else:
                        out.setdefault(c["tid"], "internal")
            if a["containers"] or a.get("host_sites"):
                for l in a["lockfiles"]:
                    out[l["tid"]] = "internet" if a["exposed"] else "internal"
        for t in self.targets_of("image"):
            out.setdefault(t["id"], "internal")          # in no container: a build or leftover image
        return out

    def _host_web(self) -> tuple[set[int], list[str]]:
        """(ports, server names) of the host's own web server: what the vhosts read on the host listen on."""
        ports, names = set(), []
        for v in self.meta.get("vhosts") if isinstance(self.meta.get("vhosts"), list) else []:
            if not isinstance(v, dict) or not isinstance(v.get("file"), str) or RE_CONTAINER_FILE.match(v["file"]):
                continue
            if isinstance(v.get("server"), str) and v["server"] in ("nginx", "apache") and v["server"] not in names:
                names.append(v["server"])
            for l in v.get("listen") if isinstance(v.get("listen"), list) else []:
                m = re.search(r"(?:^|:)(\d{1,5})$", str(l).split()[0]) if str(l).split() else None
                if m and int(m.group(1)) < 65536:
                    ports.add(int(m.group(1)))
        return ports, sorted(names)

    # ---------- entry points ----------
    def entries(self) -> tuple[list[dict], list]:
        """Ways in from outside: public listeners grouped by the container that owns them,
        plus the list of ports that listen on localhost only."""
        listeners = self.meta.get("listeners")
        owners: dict[int, str] = {}
        for c in self.meta.get("containers") or []:
            for hp in _published(c.get("ports")):
                port = hp.rsplit(":", 1)[-1]
                if not hp.startswith(("127.", "::1")) and port.isdigit():
                    owners.setdefault(int(port), c["name"])
        if listeners is None:  # older collector: only what docker publishes is known
            listeners = [{"addr": "0.0.0.0", "port": p, "public": True} for p in owners]
        ports: dict = {}
        for l in listeners:
            if l["public"]:
                ports.setdefault(l["port"], l)
        local = sorted({l["port"] for l in listeners if not l["public"]}, key=str)
        web_ports, web_names = self._host_web()
        groups: dict[str, dict] = {}
        for port in sorted(ports, key=str):
            owner = owners.get(port) if isinstance(port, int) else None
            known = self.meta.get("ssh_ports")      # probe 1.1: "unknown" when sshd_config was unreadable
            ssh = port in (known if isinstance(known, list) and known else [22])
            if owner:
                key, label, kind = owner, owner, "container"
            elif ssh:
                key, label, kind = "ssh", "SSH", "ssh"
            elif port in web_ports:
                key, label, kind = "host-web", " + ".join(web_names) or "web server", "web"
            else:
                key, label, kind = f"host-{port}", f"host :{port}", "host"
            g = groups.setdefault(key, {"key": key, "label": label, "kind": kind, "ports": []})
            g["ports"].append(port)
        out = list(groups.values())
        for g in out:
            c = next((c for a in self.areas for c in a["containers"] if c["name"] == g["key"]), None)
            g["container"] = c
            g.update({k: c[k] for k in ("score", "level", "counts", "total")} if c else
                     {"score": None, "level": "host", "counts": {}, "total": 0})
            g["proxy"] = bool(c) and ("nginx-proxy" in (c.get("image") or "") or (80 in g["ports"] or 443 in g["ports"]))
        return out, local


_cache: dict[int, tuple[tuple, Snapshot]] = {}    # server id -> (key, snapshot)
_lock = threading.Lock()


def snapshot(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER) -> Snapshot:
    key = tuple(conn.execute(
        "SELECT (SELECT MAX(id) FROM runs WHERE server_id = :s),"
        " (SELECT MAX(imported_at) FROM runs WHERE server_id = :s), (SELECT MAX(updated) FROM vuln_meta),"
        " (SELECT COUNT(*) FROM targets WHERE active = 1 AND server_id = :s),"
        " (SELECT MAX(ok_at) FROM feed_state WHERE name = 'osv-magento')", {"s": server_id}).fetchone()) \
        + accepted.cache_key(conn)
    with _lock:
        cached = _cache.get(server_id)
        if cached is None or cached[0] != key:
            cached = _cache[server_id] = (key, Snapshot(conn, server_id))
        return cached[1]


def forget(server_id: int) -> None:
    """Drop the cached snapshot of one server (its facts changed outside the import key)."""
    with _lock:
        _cache.pop(server_id, None)


def trend(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER, limit: int = 30, tids=None) -> list[dict]:
    """Open distinct CVEs of one server by priority at the time of each of its imports (current KEV/EPSS rules).
    `tids`: only those targets (a user's scope); None = all."""
    runs = conn.execute("SELECT id, imported_at, collected_at FROM runs WHERE server_id = ?"
                        " ORDER BY id DESC LIMIT ?", (server_id, limit)).fetchall()[::-1]
    stamps = sorted({r["imported_at"] for r in runs})
    at = dict(zip(stamps, counts_over(conn, server_id, stamps, tids)))      # one query for all the imports
    out = []
    for r in runs:
        counts = dict(at[r["imported_at"]])
        out.append({"ts": r["collected_at"] or r["imported_at"], "counts": counts, "score": score_of(counts)})
    return out


def counts_over(conn: sqlite3.Connection, server_id: int, stamps: list[str], tids=None) -> list[dict[int, int]]:
    """counts_at for many timestamps (sorted) with one query: each CVE's open intervals are read once and
    bucketed here, so a 30-day chart costs one read of the server's findings, not one per day."""
    n = len(stamps)
    out = [{1: 0, 2: 0, 3: 0, 4: 0} for _ in range(n)]
    if not n or tids == frozenset():
        return out
    only = "" if tids is None else f" AND target_id IN ({','.join(str(int(t)) for t in tids) or 'NULL'})"
    rows = conn.execute(
        "SELECT vuln_id, MIN(priority) AS p, first_seen, resolved_at,"
        " CASE WHEN active = 1 THEN NULL ELSE last_seen END AS gone FROM v_findings_all"
        " WHERE server_id = ? AND first_seen <= ? AND (resolved_at IS NULL OR resolved_at > ?)"
        " AND (active = 1 OR last_seen >= ?)" + only +
        " GROUP BY vuln_id, first_seen, resolved_at, gone",
        (server_id, stamps[-1], stamps[0], stamps[0])).fetchall()
    best: dict[str, list[int]] = {}
    for r in rows:
        p = r["p"]
        if p not in (1, 2, 3, 4):
            continue
        lo = bisect.bisect_left(stamps, r["first_seen"])                 # first_seen <= ts
        hi = n
        if r["resolved_at"] is not None:
            hi = min(hi, bisect.bisect_left(stamps, r["resolved_at"]))   # ts < resolved_at
        if r["gone"] is not None:
            hi = min(hi, bisect.bisect_right(stamps, r["gone"]))         # ts <= last_seen of a gone target
        if lo >= hi:
            continue
        b = best.setdefault(r["vuln_id"], [5] * n)
        for i in range(lo, hi):
            if p < b[i]:
                b[i] = p
    for b in best.values():
        for i, p in enumerate(b):
            if p < 5:
                out[i][p] += 1
    return out


def counts_at(conn: sqlite3.Connection, server_id: int, ts: str, tids=None) -> dict[int, int]:
    """Open distinct CVEs of one server by priority at time `ts` (an import's imported_at); `tids` as in trend."""
    only = "" if tids is None else f" AND target_id IN ({','.join(str(int(t)) for t in tids) or 'NULL'})"
    row = conn.execute(
        "SELECT SUM(p = 1), SUM(p = 2), SUM(p = 3), SUM(p = 4) FROM ("
        " SELECT vuln_id, MIN(priority) AS p FROM v_findings_all"
        " WHERE server_id = ? AND first_seen <= ? AND (resolved_at IS NULL OR resolved_at > ?)"
        " AND (active = 1 OR last_seen >= ?)" + only +       # a target gone later still counted until it went
        " GROUP BY vuln_id)",
        (server_id, ts, ts, ts)).fetchone()
    return {i + 1: row[i] or 0 for i in range(4)}
