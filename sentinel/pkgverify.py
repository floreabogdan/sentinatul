"""A vendor file flagged by the probe, compared with the official Composer package (audit 2026-12-02).

The probe's web rules see eval, create_function, preg_replace /e... in vendor/ too: the coding-standard test
fixtures, rector's own rules, phpunit, Carbon's padding. When the file is byte for byte the one of the package
version that composer.lock installed, it is the vendor's code, not a backdoor: the finding is acknowledged as
"official package <name> <version>" on every server, now and when it comes back (indicators.file_origins, bound
to the sha256 and to the path tail vendor/<name>/<file>). A file that differs from the official one, or that the
package does not have at all, is recorded as modified and stays open: that is the interesting case.

Packages come from repo.packagist.org (p2 metadata, GitHub zipballs), repo.mage-os.org (mage-os/*) and
mirror.mage-os.org (magento/*, the public mirror of repo.magento.com). A fetched version's file hashes are kept
in pkg_files; a fetch is tried once per version (pkg_fetches). Runs in its own thread from the watcher, hourly.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import logging
import re
import threading
import zipfile

import httpx

from . import indicators
from .db import connect, kv_get, kv_set
from .db import now as db_now

log = logging.getLogger(__name__)

EVERY = dt.timedelta(hours=1)
MAX_ZIP = 150 << 20                  # aws/aws-sdk-php is ~30 MB
MAX_FETCHES = 20                     # new package versions per round
TIMEOUT = httpx.Timeout(120, connect=15)
RE_PKG = re.compile(r"^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$")
REPOS = ("https://repo.packagist.org/p2/{}.json", "https://repo.mage-os.org/p2/{}.json",
         "https://mirror.mage-os.org/p2/{}.json")
_lock = threading.Lock()


def split_vendor(path: str) -> tuple[str, str, str] | None:
    """(project prefix, package, file inside the package) of a path under vendor/, else None."""
    i = (path or "").rfind("/vendor/")
    if i < 0:
        return None
    parts = path[i + 8:].split("/")
    if len(parts) < 3:
        return None
    pkg = f"{parts[0]}/{parts[1]}".lower()
    return (path[:i], pkg, "/".join(parts[2:])) if RE_PKG.match(pkg) else None


def locked_version(conn, server_id: int, prefix: str, package: str) -> str | None:
    """The version composer.lock of the project at `prefix` installed (Sentinel's lockfile targets)."""
    for t in conn.execute("SELECT id, name FROM targets WHERE server_id = ? AND kind = 'lockfile' AND active = 1"
                          " AND name LIKE '%composer.lock'", (server_id,)).fetchall():
        lockdir = t["name"][:-len("composer.lock")].rstrip("/")
        if not lockdir or not (prefix == lockdir or prefix.endswith("/" + lockdir)):
            continue
        r = conn.execute("SELECT version FROM target_packages WHERE target_id = ? AND lower(name) = ?",
                         (t["id"], package)).fetchone()
        if r:
            return r["version"]
    return None


# pub/static/<area>/<Vendor>/<theme>/<locale>/<file>: a file not under a Module_Name folder is a copy of lib/web
# from magento2-base (uppy.min.js, jquery...), deployed by setup:static-content:deploy.
RE_STATIC = re.compile(r"^(.*)/pub/static/(?:frontend|adminhtml|base)/[^/]+/[^/]+/[a-z]{2}_[A-Z]{2}/(.+)$")
RE_MODULE_DIR = re.compile(r"^[A-Z][A-Za-z0-9]*_[A-Za-z0-9]+$")
BASE_PACKAGES = ("magento/magento2-base", "mage-os/magento2-base")


def split_static(path: str) -> tuple[str, str] | None:
    """(project prefix, file under lib/web) of a deployed static copy of lib/web, else None."""
    m = RE_STATIC.match(path or "")
    if m is None:
        return None
    rel = m.group(2)
    first = rel.split("/", 1)[0]
    if RE_MODULE_DIR.match(first) or rel.startswith(("js/bundle/", "_cache/")) or rel.endswith(".min.min.js"):
        return None
    return m.group(1), rel


def _static_candidate(conn, r) -> dict | None:
    ss = split_static(r["path"])
    if ss is None:
        return None
    prefix, rel = ss
    for pkg in BASE_PACKAGES:
        version = locked_version(conn, r["server_id"], prefix, pkg)
        if version:
            break
    else:
        pkg, version = ("mage-os/magento2-base" if "/MageOS/" in r["path"] else "magento/magento2-base"), None
    return {"id": r["id"], "sha256": r["sha256"], "package": pkg, "rel": f"lib/web/{rel}", "tail": rel,
            "version": version}


def candidates(conn) -> list[dict]:
    """Open, unacknowledged vendor (and lib/web static) findings with a hash whose content has no recorded origin."""
    out = []
    for r in conn.execute("SELECT id, server_id, path, sha256 FROM indicators WHERE gone_at IS NULL AND ack_at IS NULL"
                          " AND sha256 IS NOT NULL AND sha256 != '' AND (path LIKE '%/vendor/%'"
                          " OR path LIKE '%/pub/static/%') AND rule != ?",
                          (indicators.BAD_HASH_RULE,)).fetchall():
        sv = split_vendor(r["path"])
        if sv is None:
            c = _static_candidate(conn, r)
            if c is not None and not conn.execute("SELECT 1 FROM file_origins WHERE sha256 = ? AND tail = ?",
                                                  (c["sha256"], c["tail"])).fetchone():
                out.append(c)
            continue
        prefix, pkg, rel = sv
        tail = f"vendor/{pkg}/{rel}"
        if conn.execute("SELECT 1 FROM file_origins WHERE sha256 = ? AND tail = ?", (r["sha256"], tail)).fetchone():
            continue
        out.append({"id": r["id"], "sha256": r["sha256"], "package": pkg, "rel": rel, "tail": tail,
                    "version": locked_version(conn, r["server_id"], prefix, pkg)})
    return out


def expand(versions: list) -> list[dict]:
    """Composer 2 minified metadata: each entry only lists what changed from the previous one."""
    out, cur = [], {}
    for v in versions or []:
        if not isinstance(v, dict):
            continue
        cur = {**cur, **v}
        cur = {k: x for k, x in cur.items() if x != "__unset"}
        out.append(dict(cur))
    return out


def _norm(v: str) -> str:
    return (v or "").strip().lower().removeprefix("v")


_META: dict = {}          # package -> [(version, zip url, repository)], newest first; for one round


def releases(client: httpx.Client, package: str) -> list[tuple[str, str, str]]:
    """The versions of a package with a downloadable zip, from the first repository that has it."""
    if package in _META:
        return _META[package]
    out: list = []
    for tmpl in REPOS:
        try:
            r = client.get(tmpl.format(package))
        except httpx.HTTPError:
            continue
        if r.status_code != 200:
            continue
        try:
            data = r.json()
        except ValueError:
            continue
        versions = (data.get("packages") or {}).get(package)
        if data.get("minified") == "composer/2.0":
            versions = expand(versions)
        out = [(str(v.get("version")), v["dist"]["url"], tmpl.split("/p2/")[0]) for v in versions or []
               if isinstance(v, dict) and isinstance(v.get("dist"), dict)
               and str(v["dist"].get("url", "")).startswith("https://")]
        if out:
            break
    _META[package] = out
    return out


def find_dist(client: httpx.Client, package: str, version: str) -> tuple[str, str] | None:
    """(zip url, repository) of that exact version, else None."""
    for v, url, repo in releases(client, package):
        if _norm(v) == _norm(version):
            return url, repo
    return None


RE_STABLE = re.compile(r"^v?\d+(\.\d+)*$")
MAX_GUESS = 12            # newest minor lines tried for a package composer.lock does not list to Sentinel
MAX_GUESS_ALL = 80        # then every older patch of those lines, newest first (a file can change inside a line:
                          # phpunit's src/Util/Filter.php differs between 12.5.42 and 12.5.45); fetches are cached,
                          # so a long search goes on over the next rounds within MAX_FETCHES each


def guess_version(conn, client: httpx.Client, package: str, rel: str, sha: str, budget: dict) -> str | None:
    """The version whose file `rel` has this content, among the newest stable ones (dev packages are not in the
    lockfile scan): the official origin is then proven by the content itself."""
    stable = sorted((x for x in releases(client, package) if RE_STABLE.match(x[0])),
                    key=lambda x: tuple(int(n) for n in _norm(x[0]).split(".")), reverse=True)
    lines, tries = set(), []
    for x in stable:                 # the newest patch of each minor line: a file rarely changes inside a line
        line = tuple(_norm(x[0]).split(".")[:2])
        if line not in lines:
            lines.add(line)
            tries.append(x)
    heads = tries[:MAX_GUESS]
    kept = {tuple(_norm(x[0]).split(".")[:2]) for x in heads}
    rest = [x for x in stable if x not in heads and tuple(_norm(x[0]).split(".")[:2]) in kept]
    for v, _url, _repo in (heads + rest)[:MAX_GUESS_ALL]:
        if conn.execute("SELECT 1 FROM pkg_fetches WHERE package = ? AND version = ?", (package, v)).fetchone() is None:
            if budget["fetched"] >= MAX_FETCHES:
                return None
            budget["fetched"] += 1
        if fetch(conn, client, package, v) != "ok":
            continue
        r = conn.execute("SELECT sha256 FROM pkg_files WHERE package = ? AND version = ? AND rel = ?",
                         (package, v, rel)).fetchone()
        if r is not None and r["sha256"] == sha:
            return v
    return None


def hash_zip(data: bytes) -> dict[str, str]:
    """rel path -> sha256 of every file of a package zip, without the top folder a GitHub zipball adds."""
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        tops = {n.split("/", 1)[0] for n in names}
        strip = len(tops) == 1 and all("/" in n for n in names)
        for n in names:
            rel = n.split("/", 1)[1] if strip else n
            with z.open(n) as fh:
                h = hashlib.sha256()
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            out[rel] = h.hexdigest()
    return out


def fetch(conn, client: httpx.Client, package: str, version: str) -> str:
    """Fills pkg_files for one package version once; returns the fetch status."""
    r = conn.execute("SELECT status FROM pkg_fetches WHERE package = ? AND version = ?", (package, version)).fetchone()
    if r is not None:
        return r["status"]
    status, source = "missing", None
    try:
        dist = find_dist(client, package, version)
        if dist is not None:
            url, source = dist
            with client.stream("GET", url) as resp:
                resp.raise_for_status()
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf += chunk
                    if len(buf) > MAX_ZIP:
                        raise ValueError("package too large")
            files = hash_zip(bytes(buf))
            conn.executemany("INSERT OR REPLACE INTO pkg_files(package, version, rel, sha256) VALUES(?, ?, ?, ?)",
                             [(package, version, rel, h) for rel, h in files.items()])
            status = "ok"
    except (httpx.HTTPError, ValueError, zipfile.BadZipFile) as e:
        status = "error"
        log.warning("pkgverify: %s %s: %s: %s", package, version, type(e).__name__, e)
    conn.execute("INSERT OR REPLACE INTO pkg_fetches(package, version, status, source, at) VALUES(?, ?, ?, ?, ?)",
                 (package, version, status, source, db_now()))
    conn.commit()
    return status


def verify(conn, client: httpx.Client) -> dict:
    """One round over the open vendor findings. Returns counts."""
    out = {"official": 0, "modified": 0, "unknown": 0, "acked": 0, "fetched": 0}
    todo = candidates(conn)
    _META.clear()
    for c in todo:
        if conn.execute("SELECT 1 FROM file_origins WHERE sha256 = ? AND tail = ?", (c["sha256"], c["tail"])).fetchone():
            continue                     # decided earlier in this round (the same file on another server)
        if not c["version"]:
            v = guess_version(conn, client, c["package"], c["rel"], c["sha256"], out)
            if v is None:
                out["unknown"] += 1      # no locked version to compare with: neither official nor modified
                continue
            out["official"] += 1
            out["acked"] += indicators.set_origin(conn, c["sha256"], c["tail"], "clean", "package",
                                                  f"{c['package']} {v}", "pkgverify")
            conn.commit()
            continue
        known = conn.execute("SELECT status FROM pkg_fetches WHERE package = ? AND version = ?",
                             (c["package"], c["version"])).fetchone()
        if known is None:
            if out["fetched"] >= MAX_FETCHES:
                continue
            out["fetched"] += 1
            status = fetch(conn, client, c["package"], c["version"])
        else:
            status = known["status"]
        if status != "ok":
            out["unknown"] += 1
            continue
        r = conn.execute("SELECT sha256 FROM pkg_files WHERE package = ? AND version = ? AND rel = ?",
                         (c["package"], c["version"], c["rel"])).fetchone()
        note = f"{c['package']} {c['version']}"
        if r is not None and r["sha256"] == c["sha256"]:
            out["official"] += 1
            out["acked"] += indicators.set_origin(conn, c["sha256"], c["tail"], "clean", "package", note, "pkgverify")
        else:
            out["modified"] += 1
            indicators.set_origin(conn, c["sha256"], c["tail"], "modified", "package",
                                  note if r is not None else f"{note} (the package has no such file)", "pkgverify")
        conn.commit()
    return out


def run_round(settings) -> dict:
    if not _lock.acquire(blocking=False):
        return {}
    try:
        conn = connect(settings.db_path)
        try:
            with httpx.Client(timeout=TIMEOUT, follow_redirects=True,
                              headers={"User-Agent": "Sentinel package check"}) as client:
                out = verify(conn, client)
            if any(out.values()):
                log.info("pkgverify: %s", out)
            return out
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        log.exception("pkgverify round failed")
        return {}
    finally:
        _lock.release()


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    """Called by the watcher on every turn: one round per hour, in its own thread."""
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        last = kv_get(conn, "pkgverify_last") or ""
        if _lock.locked() or (last and now - dt.datetime.fromisoformat(last) < EVERY):
            return False
        kv_set(conn, "pkgverify_last", now.isoformat(timespec="seconds"))
        conn.commit()
    finally:
        conn.close()
    (spawn or (lambda s: threading.Thread(target=run_round, args=(s,), name="sentinel-pkgverify",
                                          daemon=True).start()))(settings)
    return True
