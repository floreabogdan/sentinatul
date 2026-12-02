"""Handlers of meta/topology.json and meta/projects.json (probe 2.0, design §8): containers, edges, projects."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path

from . import db, deploys, hostaudit, insights, meta, servers
from .meta import i, lst, name, s

RE_PKEY = re.compile(r"^[a-z0-9._-]{1,80}$")
TOPOLOGY_MAX = 4 << 20
PROJECTS_MAX = 4 << 20
DOC_MAX = 64 << 10
EDGE_KINDS = ("proxy", "net", "dep", "vol", "seen", "pub")
ERRORS_KEEP = 50
PER_MAX = 50                     # list items of one container
PROTOS = ("tcp", "udp", "sctp")


def note(conn, server, member: str, msg: str) -> None:
    """One problem of this upload in kv meta_errors:<slug> (the list meta.receive resets per upload)."""
    key = f"meta_errors:{server['slug']}"
    try:
        errs = json.loads(db.kv_get(conn, key, "[]") or "[]")
    except ValueError:
        errs = []
    errs = (errs if isinstance(errs, list) else []) + [{"member": member, "msg": s(msg[:300], 300)}]
    db.kv_set(conn, key, json.dumps(errs[-ERRORS_KEEP:]))


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _bool(v) -> bool:
    return v is True


def _strs(v, n: int, width: int) -> list[str]:
    return [x for x in (s(x, width) for x in lst(v, n)) if x]


def clean_container(v) -> dict | None:
    """The probe's container record (topology.container_record) rebuilt key by key; None without a valid name."""
    v = _dict(v)
    if not name(v.get("name")):
        return None
    comp = _dict(v.get("compose"))
    nets = []
    for n in lst(v.get("networks"), PER_MAX):
        n = _dict(n)
        if s(n.get("name"), 128):
            nets.append({"name": s(n.get("name"), 128), "ip": s(n.get("ip"), 64),
                         "aliases": _strs(n.get("aliases"), PER_MAX, 128)})
    ports = []
    for p in lst(v.get("ports"), PER_MAX):
        p = _dict(p)
        if i(p.get("port"), 1, 65535) is None or p.get("proto") not in PROTOS:
            continue
        ports.append({"host_ip": s(p.get("host_ip"), 64), "host_port": i(p.get("host_port"), 1, 65535),
                      "port": p["port"], "proto": p["proto"]})
    mounts = []
    for m in lst(v.get("mounts"), PER_MAX):
        m = _dict(m)
        mounts.append({"type": s(m.get("type"), 16), "source": s(m.get("source"), 512),
                       "dest": s(m.get("dest"), 512), "rw": _bool(m.get("rw"))})
    cpus = v.get("cpus")
    cpus = float(cpus) if isinstance(cpus, (int, float)) and not isinstance(cpus, bool) and math.isfinite(cpus) \
        and 0 <= cpus <= 4096 else 0.0
    return {
        "name": v["name"], "id": s(v.get("id"), 64), "image": s(v.get("image"), 300),
        "image_id": s(v.get("image_id"), 128), "state": s(v.get("state"), 32), "health": s(v.get("health"), 32),
        "exit": i(v.get("exit"), -(1 << 31), 1 << 31), "oom_killed": _bool(v.get("oom_killed")),
        "restarts": i(v.get("restarts"), 0, 10 ** 9), "started": s(v.get("started"), 40),
        "finished": s(v.get("finished"), 40), "restart_policy": s(v.get("restart_policy"), 32),
        "compose": {"project": s(comp.get("project"), 128), "service": s(comp.get("service"), 128),
                    "workdir": s(comp.get("workdir"), 512), "files": _strs(comp.get("files"), PER_MAX, 512)},
        "depends_on": _strs(v.get("depends_on"), PER_MAX, 128),
        "networks": nets, "ports": ports, "mounts": mounts,
        "healthcheck": _bool(v.get("healthcheck")), "user": s(v.get("user"), 128),
        "mem_limit": i(v.get("mem_limit"), 0, 1 << 50), "cpus": cpus,
        "rollback": _strs(v.get("rollback"), PER_MAX, 300),
        "isolated": _bool(v.get("isolated")), "protected": _bool(v.get("protected")),
    }


def _containers(topo: dict) -> list[dict]:
    out, names = [], set()
    for v in lst(topo.get("containers"), 2000):
        r = clean_container(v)
        if r and r["name"] not in names:
            names.add(r["name"])
            out.append(r)
    return out


def edges_of(topo: dict) -> set[tuple[str, str, str, str]]:
    """(kind, src, dst, detail) of one topology upload; only containers of the upload as container ends."""
    cs = _containers(topo)
    names = {c["name"] for c in cs}
    out: set = set()
    for c in cs:
        for p in c["ports"]:
            if p["host_port"]:
                out.add(("pub", f"{p['host_ip']}:{p['host_port']}", c["name"], f"{p['port']}/{p['proto']}"))
        for m in c["mounts"]:
            if m["type"] == "volume" and m["source"]:
                out.add(("vol", c["name"], f"volume:{m['source']}", m["dest"]))
        proj = c["compose"]["project"]
        for d in c["depends_on"]:
            for o in cs:
                if proj and o is not c and o["compose"]["project"] == proj and o["compose"]["service"] == d:
                    out.add(("dep", c["name"], o["name"], ""))
    by_net: dict[str, list[str]] = {}
    for c in cs:
        for n in c["networks"]:
            by_net.setdefault(n["name"], []).append(c["name"])
    for net, members in by_net.items():
        members = sorted(set(members))
        for a_i, a in enumerate(members):
            for b in members[a_i + 1:]:
                out.add(("net", a, b, net))
    for v in lst(topo.get("vhosts"), 2000):
        v = _dict(v)
        target = v.get("target") if v.get("target") in names else ""
        if not target:
            continue
        detail = v.get("container") if v.get("container") in names else ""
        for h in _strs(v.get("names"), 50, 253):
            out.add(("proxy", h, target, detail))
    for r in lst(topo.get("seen"), 5000):
        r = _dict(r)
        port = i(r.get("port"), 1, 65535)
        if r.get("src") in names and (r.get("dst") in names or r.get("dst") == "host") and port:
            out.add(("seen", r["src"], r["dst"], str(port)))
    return out


def link_containers(conn, server_id: int) -> None:
    """containers.project_key = Snapshot.area_for of every row of the server (a fresh insights.Snapshot;
    stopped containers are placed by their compose workdir / project)."""
    snap = insights.Snapshot(conn, server_id)
    for r in conn.execute("SELECT name, facts FROM containers WHERE server_id = ?", (server_id,)).fetchall():
        try:
            compose = _dict(_dict(json.loads(r["facts"] or "{}")).get("compose"))
        except ValueError:
            compose = {}
        key = snap.area_for({"name": r["name"], "workdir": compose.get("workdir") or None,
                             "project": compose.get("project") or None})
        conn.execute("UPDATE containers SET project_key = ? WHERE server_id = ? AND name = ?",
                     (key, server_id, r["name"]))


def _load(conn, server, path: Path, member: str, cap: int) -> dict | None:
    doc = meta.load_json(path, cap)
    if not isinstance(doc, dict) or doc.get("schema") != 1 or isinstance(doc.get("schema"), bool):
        note(conn, server, member, "schema 1 expected")
        return None
    return doc


def on_topology(conn, settings, server, path, name, collected_at) -> None:
    topo = _load(conn, server, path, name, TOPOLOGY_MAX)
    if topo is None:
        return
    sid = server["id"]
    cs = _containers(topo)
    for c in cs:
        conn.execute(
            "INSERT INTO containers(server_id, name, facts, state, health, image, image_id, first_seen, last_seen)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, name) DO UPDATE SET facts = excluded.facts,"
            " state = excluded.state, health = excluded.health, image = excluded.image, image_id = excluded.image_id,"
            " last_seen = excluded.last_seen, gone_at = NULL",
            (sid, c["name"], json.dumps(c), c["state"], c["health"], c["image"], c["image_id"], collected_at,
             collected_at))
    names = [c["name"] for c in cs]
    conn.execute(f"UPDATE containers SET gone_at = ? WHERE server_id = ? AND gone_at IS NULL"
                 f" AND name NOT IN ({','.join('?' * len(names))})", (collected_at, sid, *names))
    first = {(r["kind"], r["src"], r["dst"], r["detail"]): r["first_seen"] for r in conn.execute(
        "SELECT kind, src, dst, detail, first_seen FROM edges WHERE server_id = ?", (sid,))}
    conn.execute("DELETE FROM edges WHERE server_id = ?", (sid,))
    conn.executemany("INSERT INTO edges(server_id, kind, src, dst, detail, first_seen, last_seen)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?)",
                     [(sid, *e, first.get(e, collected_at), collected_at) for e in sorted(edges_of(topo))])
    link_containers(conn, sid)
    insights.forget(sid)


meta.register(meta.Member("meta/topology.json", TOPOLOGY_MAX, on_topology))


KINDS = ("magento2", "laravel", "symfony", "wordpress", "drupal", "node", "python", "go", "ruby", "static", "unknown")
DOC_NAMES = ("README.md", "README", "readme.md", "README.rst", "INSTALL.md", "DEPLOY.md", "DEPLOYMENT.md",
             "docs/README.md")
LIST_MAX = 200
RE_HEAD = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")


def _path(v) -> str:
    p = s(v, 512)
    return p if p.startswith("/") and ".." not in p.split("/") else ""


def _strmap(v, n: int = LIST_MAX, width: int = 128) -> dict:
    out = {}
    for k, x in list(_dict(v).items())[:n]:
        if s(k, 128) and isinstance(x, str):
            out[s(k, 128)] = s(x[:width], width)
    return out


def _git(v) -> dict:
    g = _dict(v)
    head = g["head"] if isinstance(g.get("head"), str) and RE_HEAD.match(g["head"]) else ""
    log = [{"h": x["h"] if isinstance(x.get("h"), str) and RE_HEAD.match(x["h"]) else "", "an": s(x.get("an"), 128),
            "at": s(x.get("at"), 40), "s": s(x.get("s"), 300)} for x in map(_dict, lst(g.get("log"), 20))]
    authors = [{"name": s(x.get("name"), 128), "commits": i(x.get("commits"), 0, 10 ** 9) or 0,
                "last": s(x.get("last"), 10)} for x in map(_dict, lst(g.get("authors"), 20)) if s(x.get("name"), 128)]
    return {"state": s(g.get("state"), 32), "rel": s(g.get("rel"), 512), "branch": s(g.get("branch"), 255),
            "head": head, "head_at": s(g.get("head_at"), 40), "remote": s(g.get("remote"), 300),
            "fetched_at": s(g.get("fetched_at"), 40), "dirty": i(g.get("dirty"), 0, 10 ** 6),
            "dirty_files": _strs(g.get("dirty_files"), LIST_MAX, 512), "behind": i(g.get("behind"), 0, 10 ** 6),
            "ahead": i(g.get("ahead"), 0, 10 ** 6), "log": log, "authors": authors}


def _manifests(v) -> dict:
    v, out = _dict(v), {}
    comp = _dict(v.get("composer"))
    if comp:
        out["composer"] = {"name": s(comp.get("name"), 128), "description": s(comp.get("description"), 300),
                           "type": s(comp.get("type"), 128), "require": _strmap(comp.get("require")),
                           "scripts": _strs(comp.get("scripts"), LIST_MAX, 128)}
    pkg = _dict(v.get("package"))
    if pkg:
        out["package"] = {"name": s(pkg.get("name"), 128), "description": s(pkg.get("description"), 300),
                          "scripts": _strmap(pkg.get("scripts"), LIST_MAX, 200), "deps": _strmap(pkg.get("deps")),
                          "engines": _strmap(pkg.get("engines"))}
    return out


def _docker(v) -> dict:
    v = _dict(v)
    files = [{"rel": s(d.get("rel"), 512), "from": _strs(d.get("from"), 20, 256),
              "expose": _strs(d.get("expose"), 20, 256), "user": s(d.get("user"), 256)}
             for d in map(_dict, lst(v.get("dockerfiles"), 50))]
    compose = []
    for f in map(_dict, lst(v.get("compose"), 50)):
        svcs = [{"name": s(x.get("name"), 128), "image": s(x.get("image"), 300), "build": s(x.get("build"), 512),
                 "depends_on": _strs(x.get("depends_on"), 50, 128), "ports": _strs(x.get("ports"), 50, 128),
                 "networks": _strs(x.get("networks"), 50, 128), "volumes": _strs(x.get("volumes"), 50, 512),
                 "healthcheck": _bool(x.get("healthcheck")), "env_keys": _strs(x.get("env_keys"), LIST_MAX, 128)}
                for x in map(_dict, lst(f.get("services"), 100))]
        compose.append({"file": s(f.get("file"), 512), "services": svcs})
    return {"dockerfiles": files, "compose": compose}


def _stores(v) -> list:
    return [{"store": s(x.get("store"), 32), "role": s(x.get("role"), 32), "from": s(x.get("from"), 128),
             "host": s(x.get("host"), 253), "port": s(str(x.get("port") or ""), 16), "name": s(x.get("name"), 128),
             "user_set": _bool(x.get("user_set")), "password_set": _bool(x.get("password_set")),
             "target": s(x.get("target"), 128)} for x in map(_dict, lst(v, 50))]


def _docs(v) -> list:
    out, seen = [], set()
    for d in map(_dict, lst(v, 20)):
        if d.get("name") in DOC_NAMES and d["name"] not in seen:
            seen.add(d["name"])
            sha = d["sha256"] if isinstance(d.get("sha256"), str) and RE_SHA.match(d["sha256"]) else ""
            out.append({"name": d["name"], "bytes": i(d.get("bytes"), 0, 1 << 30) or 0, "sha256": sha})
    return out


def clean_project(v) -> dict | None:
    """{"name", "path", "kind", "facts"} of one §5.3 project rebuilt key by key; None without a valid name or an
    absolute path free of "..". """
    v = _dict(v)
    nm, path = name(v.get("name")), _path(v.get("path"))
    if not nm or not path:
        return None
    env = _dict(v.get("env"))
    facts = {
        "owner": s(v.get("owner"), 128), "found_by": _strs(v.get("found_by"), 20, 128),
        "kinds": _strs(v.get("kinds"), 20, 32),
        "components": [{"rel": s(c.get("rel"), 512), "kind": c.get("kind") if c.get("kind") in KINDS else "unknown",
                        "markers": _strs(c.get("markers"), 20, 64)} for c in map(_dict, lst(v.get("components"), 30))],
        "containers": [x for x in (name(x) for x in lst(v.get("containers"), LIST_MAX)) if x],
        "web_roots": [x for x in (_path(x) for x in lst(v.get("web_roots"), LIST_MAX)) if x],
        "sites": _strs(v.get("sites"), LIST_MAX, 253),
        "git": _git(v.get("git")), "manifests": _manifests(v.get("manifests")), "docker": _docker(v.get("docker")),
        "env": {"file": s(env.get("file"), 128), "keys": _strs(env.get("keys"), LIST_MAX, 128),
                "values": _strmap(env.get("values"), LIST_MAX, 300)},
        "stores": _stores(v.get("stores")), "docs": _docs(v.get("docs")),
    }
    return {"name": nm, "path": path, "kind": v.get("kind") if v.get("kind") in KINDS else "unknown", "facts": facts}


def assign_keys(conn, server_id: int, projects: list[dict], order: list[str]) -> dict[str, str]:
    """path -> key: a known path keeps its key; new paths in `order`, then in upload order, get
    insights.area_key over every key the server ever had. A project without a usable key is left out."""
    rows = {r["path"]: r["key"] for r in conn.execute("SELECT path, key FROM projects WHERE server_id = ?",
                                                       (server_id,))}
    taken = set(rows.values())
    out = {p["path"]: rows[p["path"]] for p in projects if p["path"] in rows}
    rank = {p: n for n, p in enumerate(order)}
    new = sorted((p for p in projects if p["path"] not in rows),
                 key=lambda p: (0, rank[p["path"]]) if p["path"] in rank else (1, 0))
    for p in new:
        key = insights.area_key(p["name"], p["path"], taken)
        if not RE_PKEY.match(key) or key in taken:
            continue
        taken.add(key)
        out[p["path"]] = key
    return out


def _order(conn, server_id: int) -> list[str]:
    """Project paths of the server's newest full run (the order of today's areas)."""
    run = conn.execute("SELECT meta FROM runs WHERE server_id = ? AND coalesce(json_extract(meta, '$.images_only'), 0)"
                       " = 0 ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()
    try:
        ps = json.loads(run["meta"]).get("projects") if run and run["meta"] else []
    except (ValueError, AttributeError):
        ps = []
    return [p["path"] for p in ps or [] if isinstance(p, dict) and isinstance(p.get("path"), str)]


def _read_doc(base: Path, rel: str) -> bytes | None:
    """base/rel, no symlink followed below base; a regular file of at most DOC_MAX bytes."""
    fds = []
    try:
        fds.append(os.open(base, os.O_RDONLY | os.O_DIRECTORY))
        parts = rel.split("/")
        for p in parts[:-1]:
            fds.append(os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        fds.append(os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[-1]))
        st = os.fstat(fds[-1])
        if not stat.S_ISREG(st.st_mode) or st.st_size > DOC_MAX:
            return None
        data = os.read(fds[-1], DOC_MAX + 1)
        return data if len(data) <= DOC_MAX else None
    except OSError:
        return None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _ingest_docs(conn, sid: int, key: str, p: dict, base: Path, at: str) -> None:
    names = [d["name"] for d in p["facts"]["docs"]]
    for n in names:
        data = _read_doc(base, f"docs/{p['name']}/{n}")
        if data is None:
            continue
        text = data.decode("utf-8", "replace").replace("\x00", "")
        conn.execute("INSERT INTO project_docs(server_id, key, name, text, sha256, at) VALUES(?, ?, ?, ?, ?, ?)"
                     " ON CONFLICT(server_id, key, name) DO UPDATE SET text = excluded.text,"
                     " sha256 = excluded.sha256, at = excluded.at",
                     (sid, key, n, text, hashlib.sha256(data).hexdigest(), at))
    conn.execute(f"DELETE FROM project_docs WHERE server_id = ? AND key = ? AND name NOT IN"
                 f" ({','.join('?' * len(names))})", (sid, key, *names))


def _git_row(conn, server, key: str, p: dict, at: str) -> None:
    """A project_git row when (branch, head, dirty, behind) changed; the git_moved / git_dirty events."""
    g, sid = p["facts"]["git"], server["id"]
    if not g["head"]:
        return
    prev = conn.execute("SELECT branch, head, dirty, behind FROM project_git WHERE server_id = ? AND key = ?"
                        " ORDER BY at DESC LIMIT 1", (sid, key)).fetchone()
    cur = (g["branch"], g["head"], g["dirty"], g["behind"])
    if prev is not None and tuple(prev) == cur:
        return
    conn.execute("INSERT OR REPLACE INTO project_git(server_id, key, at, branch, head, remote, dirty, behind)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (sid, key, at, *cur[:2], g["remote"], *cur[2:]))
    ref = f"/project/{key}/git"
    if prev is not None and prev["head"] and prev["head"] != g["head"]:
        hostaudit.add_event(conn, "project", "git_moved", "low", f"{p['name']}: head moved to {g['head'][:12]}",
                            ref=ref, ts=at, scope=key, server_id=sid)
        deploys.record(conn, sid, [{"project": p["name"], "version": g["head"][:12], "at": g["head_at"] or at}])
    env = server["env"] if "env" in server.keys() else ""
    if env == "production" and (g["dirty"] or 0) > 0 and (prev is None or not prev["dirty"]):
        hostaudit.add_event(conn, "project", "git_dirty", "low",
                            f"{p['name']}: {g['dirty']} tracked files changed on the server",
                            ref=ref, ts=at, scope=key, server_id=sid)


def plain_folder(p: dict) -> bool:
    """A folder of a project root with nothing of a project in it (audit 2026-12-02): a home's Mail/, bin/, www/
    or keychange-<date>/ has no marker, kind, component, container, web root, site, git, manifest, compose file,
    env file or store. It is listed among the folders of /discovery, not as a project."""
    f = p["facts"]
    if p["kind"] != "unknown" or set(f["found_by"]) != {"root"}:
        return False
    if any(f[k] for k in ("kinds", "components", "containers", "web_roots", "sites", "manifests", "stores")):
        return False
    g, d = f["git"] or {}, f["docker"] or {}
    return not (g.get("head") or g.get("remote") or g.get("branch") or d.get("compose") or d.get("dockerfiles")
                or (f["env"] or {}).get("file"))


SYSTEM_DIRS = ("/tmp", "/var/tmp", "/var/log", "/var/lib/docker", "/run", "/var/run", "/proc", "/sys", "/dev", "/etc",
               "/usr", "/lib", "/boot", "/root/.cache")


def data_mount(p: dict, claimed: set) -> bool:
    """A folder found only because a container mounts it, when it is a system folder (/tmp for a CI runner,
    /var/log/journal for CrowdSec) or every container mounting it belongs to a project found on its own (the data/
    folder of a compose stack): the container's data, not a project."""
    f = p["facts"]
    if p["kind"] != "unknown" or set(f["found_by"]) != {"mount"}:
        return False
    if any(f[k] for k in ("kinds", "components", "web_roots", "sites", "manifests", "stores")):
        return False
    g, d = f["git"] or {}, f["docker"] or {}
    if g.get("head") or g.get("remote") or d.get("compose") or d.get("dockerfiles") or (f["env"] or {}).get("file"):
        return False
    system = any(p["path"] == s or p["path"].startswith(s + "/") for s in SYSTEM_DIRS)
    return system or bool(f["containers"]) and set(f["containers"]) <= claimed


def on_projects(conn, settings, server, path, name, collected_at) -> None:
    doc = _load(conn, server, path, name, PROJECTS_MAX)
    if doc is None:
        return
    sid = server["id"]
    projects, paths, folders, mounts = [], set(), [], []
    for v in lst(doc.get("projects"), 2000):
        p = clean_project(v)
        if p and p["path"] not in paths:
            paths.add(p["path"])
            if plain_folder(p):
                folders.append(p["path"])
            else:
                projects.append(p)
    claimed = {x for p in projects if set(p["facts"]["found_by"]) != {"mount"} for x in p["facts"]["containers"]}
    for p in [p for p in projects if data_mount(p, claimed)]:
        projects.remove(p)
        mounts.append({"path": p["path"], "containers": p["facts"]["containers"][:20]})
    keys = assign_keys(conn, sid, projects, _order(conn, sid))
    for p in projects:
        key = keys.get(p["path"])
        if key is None:
            note(conn, server, name, f"no key for project {p['name']}")
            continue
        facts = json.dumps(p["facts"], sort_keys=True)
        docs = json.dumps(p["facts"]["docs"], sort_keys=True)
        conn.execute(
            "INSERT INTO projects(server_id, key, name, path, kind, facts, facts_hash, docs_hash, first_seen,"
            " last_seen) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, key) DO UPDATE SET"
            " name = excluded.name, path = excluded.path, kind = excluded.kind, facts = excluded.facts,"
            " facts_hash = excluded.facts_hash, docs_hash = excluded.docs_hash, last_seen = excluded.last_seen,"
            " gone_at = NULL",
            (sid, key, p["name"], p["path"], p["kind"], facts, hashlib.sha256(facts.encode()).hexdigest(),
             hashlib.sha256(docs.encode()).hexdigest(), collected_at, collected_at))
        _git_row(conn, server, key, p, collected_at)
        _ingest_docs(conn, sid, key, p, Path(path).parent, collected_at)
    live = [keys[p["path"]] for p in projects if p["path"] in keys]
    conn.execute(f"UPDATE projects SET gone_at = ? WHERE server_id = ? AND gone_at IS NULL"
                 f" AND key NOT IN ({','.join('?' * len(live))})", (collected_at, sid, *live))
    u = _dict(doc.get("unassigned"))
    unassigned = {"containers": [x for x in (meta.name(x) for x in lst(u.get("containers"), 100)) if x],
                  "sites": [x for x in (s(x, 253) for x in lst(u.get("sites"), 100)) if x],
                  "marker_dirs": [{"path": s(d.get("path"), 512), "markers": _strs(d.get("markers"), 20, 64)}
                                  for d in map(_dict, lst(u.get("marker_dirs"), 100)) if s(d.get("path"), 512)],
                  "folders": sorted(folders)[:100],
                  "mounts": sorted(mounts, key=lambda m: m["path"])[:100]}
    db.kv_set(conn, servers.kv_key("project_unassigned", server), json.dumps(unassigned, sort_keys=True))
    link_containers(conn, sid)
    insights.forget(sid)


def on_doc_member(conn, settings, server, path, name, collected_at) -> None:
    """meta/docs/<project>/<doc>: accepted and capped here; on_projects reads the file."""


meta.register(meta.Member("meta/projects.json", PROJECTS_MAX, on_projects))
meta.register(meta.Member("meta/docs/", DOC_MAX, on_doc_member))
