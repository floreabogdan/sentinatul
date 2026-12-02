"""Part `discovery` (design §5.3): what a project is — marker files, kind, components."""
from __future__ import annotations

import json
import os
import pwd
import stat

from . import config2, kit, topology

MARKERS = (".git", "composer.json", "package.json", "artisan", "bin/magento", "app/etc/env.php", "wp-config.php",
           "manage.py", "pyproject.toml", "requirements.txt", "go.mod", "Gemfile", "Dockerfile",
           "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
EXTRAS = ("wp-includes/version.php", "index.html")
COMPONENTS_MAX = 30
KIND_ORDER = ("magento2", "laravel", "symfony", "wordpress", "drupal", "node", "python", "go", "ruby", "static")
MAGENTO_PKGS = ("magento/product-community-edition", "magento/product-enterprise-edition",
                "mage-os/product-community-edition")
NODE_REFINE = ("next", "nuxt", "express", "@nestjs/core")


def read_json(legacy, root: str, rel: str, limit: int = 1 << 20) -> dict:
    """The JSON object in root/rel (no symlink followed, at most `limit` bytes); {} for anything else."""
    data = legacy.safe_read(root, rel, limit)
    if data is None:
        return {}
    try:
        obj = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return {}
    return obj if isinstance(obj, dict) else {}


def _mode_at(dir_fd: int, rel: str):
    """File type of `rel` below dir_fd, no symlink followed at any component; None when absent."""
    parts = rel.split("/")
    fds = []
    try:
        for p in parts[:-1]:
            fds.append(os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1] if fds else dir_fd))
        return stat.S_IFMT(os.stat(parts[-1], dir_fd=fds[-1] if fds else dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return None
    finally:
        for fd in reversed(fds):
            os.close(fd)


def markers_at(dir_fd: int) -> list:
    """MARKERS present directly in this directory, in MARKERS order (.git: dir or file; the rest: regular files)."""
    out = []
    for m in MARKERS:
        mode = _mode_at(dir_fd, m)
        if mode == stat.S_IFREG or (m == ".git" and mode == stat.S_IFDIR):
            out.append(m)
    return out


def extras_at(dir_fd: int) -> set:
    return {e for e in EXTRAS if _mode_at(dir_fd, e) == stat.S_IFREG}


def _walk(legacy, path: str, depth: int) -> tuple:
    """(markers of path, every directory below it with markers [{"rel","markers"}], extras of path)."""
    try:
        fd = legacy.open_dir(path)
    except OSError:
        return [], [], set()
    top, comps, extras = [], [], set()
    try:
        for dirpath, dirnames, _files, dfd in os.fwalk(".", dir_fd=fd, follow_symlinks=False):
            level = len([p for p in dirpath.split("/") if p not in ("", ".")])
            dirnames[:] = [d for d in dirnames if d not in legacy.PRUNE and level < depth
                           and _mode_at(dfd, d) == stat.S_IFDIR]
            found = markers_at(dfd)
            if level == 0:
                top, extras = found, extras_at(dfd)
            elif found:
                comps.append({"rel": os.path.normpath(dirpath), "markers": found})
    except OSError:
        pass
    finally:
        os.close(fd)
    return top, sorted(comps, key=lambda c: c["rel"]), extras


def walk_markers(legacy, path: str, depth: int) -> tuple:
    """(markers of path, components [{"rel","markers"}] sorted by rel, extras of path); legacy.PRUNE pruned,
    no directory deeper than `depth`, no symlink followed. Unopenable path -> ([], [], set())."""
    top, comps, extras = _walk(legacy, path, depth)
    return top, comps[:COMPONENTS_MAX], extras


def kinds_of(markers: set, require: set, deps: set, extras: set) -> list:
    """Every matching kind in KIND_ORDER order (design §5.3 step 4); node is followed by node:<x> refinements."""
    out = []
    if "bin/magento" in markers or require & set(MAGENTO_PKGS):
        out.append("magento2")
    if "artisan" in markers and "laravel/framework" in require:
        out.append("laravel")
    if "symfony/framework-bundle" in require:
        out.append("symfony")
    if "wp-config.php" in markers or "wp-includes/version.php" in extras:
        out.append("wordpress")
    if any(r.startswith("drupal/core") for r in require):
        out.append("drupal")
    if "package.json" in markers:
        out.append("node")
        out += ["node:" + d.split("/")[0].lstrip("@") for d in NODE_REFINE if d in deps]
    if markers & {"manage.py", "pyproject.toml", "requirements.txt"}:
        out.append("python")
    if "go.mod" in markers:
        out.append("go")
    if "Gemfile" in markers:
        out.append("ruby")
    if not out and "index.html" in extras:
        out.append("static")
    return out


def kind_of(kinds: list) -> str:
    """The first plain kind (no ':'), or "unknown"."""
    return next((k for k in kinds if ":" not in k), "unknown")


SYSTEM_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/run", "/etc", "/var/lib/docker", "/usr", "/boot")
UNASSIGNED_MAX = 100


def under(child: str, parent: str) -> bool:
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def unique_name(name: str, taken: set) -> str:
    """The 1.x rule: name, then name-2, name-3, ..."""
    if name not in taken:
        return name
    i = 2
    while f"{name}-{i}" in taken:
        i += 1
    return f"{name}-{i}"


def _owner(path: str) -> str:
    try:
        return pwd.getpwuid(os.stat(path, follow_symlinks=False).st_uid).pw_name
    except (OSError, KeyError):
        return ""


def _opens(legacy, path: str) -> bool:
    try:
        os.close(legacy.open_dir(path))
        return True
    except OSError:
        return False


def _names(obj: dict, key: str) -> set:
    got = obj.get(key)
    return {k for k in got if isinstance(k, str)} if isinstance(got, dict) else set()


def _kinds_at(legacy, path: str, markers: list, extras: set) -> list:
    comp = read_json(legacy, path, "composer.json") if "composer.json" in markers else {}
    pkg = read_json(legacy, path, "package.json") if "package.json" in markers else {}
    return kinds_of(set(markers), _names(comp, "require") | _names(comp, "require-dev"),
                    _names(pkg, "dependencies") | _names(pkg, "devDependencies"), extras)


def _site(v: dict) -> str:
    names = v.get("names") or []
    return names[0] if names and isinstance(names[0], str) else ""


def _binds(rec: dict) -> list:
    return [m.get("source") or "" for m in rec.get("mounts") or [] if m.get("type") == "bind"]


def build(legacy, legacy_projects: list, topo: dict, roots: list, depth: int, left=None) -> dict:
    """The project list (design §5.3); `left()` = seconds left, below 2 no more candidates or components."""
    left = left or (lambda: 1e9)
    recs = [r for r in topo.get("containers") or [] if isinstance(r, dict)]
    vhosts = [v for v in topo.get("vhosts") or [] if isinstance(v, dict)]
    truncated, projects = [], []
    for lp in legacy_projects:
        path = lp.get("path") or ""
        projects.append({"name": lp.get("name") or "", "path": path, "owner": lp.get("owner") or "",
                         "found_by": ["root" if os.path.dirname(path.rstrip("/")) in roots
                                      or path.rstrip("/") in roots else "compose"]})
    names = {p["name"] for p in projects}
    cands = sorted({(v.get("host_root") or "", "vhost") for v in vhosts if v.get("host_root")}
                   | {(s, "mount") for r in recs if (r.get("compose") or {}).get("project") for s in _binds(r) if s})
    for path, how in cands:
        if left() < 2:
            truncated.append("projects")
            break
        if (path == "/" or any(under(path, p["path"]) for p in projects)
                or any(under(path, s) for s in SYSTEM_PREFIXES) or not _opens(legacy, path)):
            continue
        name = unique_name(os.path.basename(path.rstrip("/")) or "project", names)
        names.add(name)
        projects.append({"name": name, "path": path, "owner": _owner(path), "found_by": [how]})
    for p in projects:
        path = p["path"]
        top, comps, extras = walk_markers(legacy, path, depth) if left() >= 2 else ([], [], set())
        if left() < 2 and "projects" not in truncated:
            truncated.append("projects")
        p["found_by"] += ["git" if m == ".git" else "marker:" + m for m in top]
        p["components"] = [{"rel": c["rel"], "kind": kind_of(_kinds_at(legacy, os.path.join(path, c["rel"]),
                                                                          c["markers"], set())),
                            "markers": c["markers"]} for c in comps]
        kinds = _kinds_at(legacy, path, top, extras)
        for c in comps:
            kinds += _kinds_at(legacy, os.path.join(path, c["rel"]), c["markers"], set())
        p["kinds"] = list(dict.fromkeys(kinds))
        p["kind"] = kind_of(p["kinds"])
        p["containers"] = sorted({r.get("name") or "" for r in recs
                                  if any(under(s, path) for s in
                                         [(r.get("compose") or {}).get("workdir") or ""] + _binds(r) if s)})
        roots_in = sorted({v["host_root"] for v in vhosts if v.get("host_root") and under(v["host_root"], path)})
        p["web_roots"] = roots_in
        p["sites"] = sorted({_site(v) for v in vhosts if _site(v) and (
            (v.get("host_root") and under(v["host_root"], path)) or (v.get("target") or "") in p["containers"])})
    placed_c = {c for p in projects for c in p["containers"]}
    placed_s = {s for p in projects for s in p["sites"]}
    un = {"containers": sorted({r.get("name") or "" for r in recs
                                if r.get("state") == "running" and r.get("name") not in placed_c}),
          "sites": sorted({_site(v) for v in vhosts if _site(v) and _site(v) not in placed_s}),
          "marker_dirs": []}
    bases = list(roots) + [os.path.dirname(((r.get("compose") or {}).get("workdir") or "").rstrip("/"))
                           for r in recs if (r.get("compose") or {}).get("workdir")]
    seen = set()
    for base in dict.fromkeys(bases):
        if not base or left() < 2:
            continue
        for c in _walk(legacy, base, 2)[1]:
            d = os.path.normpath(os.path.join(base, c["rel"]))
            if d not in seen and not any(under(d, p["path"]) for p in projects):
                seen.add(d)
                un["marker_dirs"].append({"path": d, "markers": c["markers"]})
    un["marker_dirs"].sort(key=lambda m: m["path"])
    for k in ("containers", "sites", "marker_dirs"):
        if len(un[k]) > UNASSIGNED_MAX:
            un[k] = un[k][:UNASSIGNED_MAX]
            truncated.append("unassigned." + k)
    return {"schema": 1, "projects": projects, "unassigned": un, "truncated": truncated}


@kit.collector("discovery", budget=120.0, after=("topology",))
def collect(ctx) -> None:
    """The project list for this run -> ctx.share["discovery"] (written by `discovery.save`)."""
    try:
        depth = int(config2.value(ctx.cfg, "project_depth", ctx.root))
    except (TypeError, ValueError):
        depth = 3
    facts = topology.legacy_facts(ctx)
    topo = ctx.share.get("topology") or {"containers": [], "vhosts": []}
    roots = [r for r in facts.get("roots") or [] if isinstance(r, str)]
    ctx.share["discovery"] = build(ctx.legacy, [p for p in facts.get("projects") or [] if isinstance(p, dict)],
                                   topo, roots, max(1, min(4, depth)), left=lambda: kit.left(ctx))


PROJECTS_MAX = 4 << 20
DROP_ORDER = (("docs",), ("git", "log"), ("git", "dirty_files"), ("manifests",))


def _encode(data: dict) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


@kit.collector("discovery.save", budget=10.0, after=("discovery", "gitfacts", "projectfacts"))
def save(ctx) -> None:
    """meta/projects.json; over 4 MiB, drops docs, git.log, git.dirty_files, manifests until it fits."""
    data = ctx.share.get("discovery")
    if not isinstance(data, dict):
        return
    data["schema"] = 1
    data.setdefault("truncated", [])
    out = _encode(data)
    for path in DROP_ORDER:
        if len(out) <= PROJECTS_MAX:
            break
        for p in data.get("projects") or []:
            holder = p.get(path[0]) if len(path) == 2 else p
            if isinstance(holder, dict) and path[-1] in holder:
                holder[path[-1]] = [] if path[-1] != "manifests" else {}
        if "size" not in data["truncated"]:
            data["truncated"].append("size")
        out = _encode(data)
    while len(out) > PROJECTS_MAX and data.get("projects"):     # last resort: fewer projects
        data["projects"].pop()
        if "projects" not in data["truncated"]:
            data["truncated"].append("projects")
        out = _encode(data)
    ctx.put("meta/projects.json", out)
