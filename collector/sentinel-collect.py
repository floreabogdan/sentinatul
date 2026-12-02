#!/usr/bin/env python3
"""Sentinel collector: read-only inventory + vulnerability scan of one host.

Runs on the monitored host (root, or a user in the docker group), stdlib only.
Everything is scanned with Trivy in a throw-away container; nothing on the host
is modified except the output directory and the Trivy cache.

Output: <out>/<UTC timestamp>/
  meta.json                       host facts, containers, projects, scan list
  host.json                       Trivy report for the host's Debian packages
  kernel.json                     running kernel's CVEs (OSV / Debian tracker), Trivy-shaped
  image--<slug>.json              Trivy report per running container image
  lock--<project>--<slug>.json    Trivy report per lockfile (composer/npm/...)
and a `latest` symlink to the newest run.

Remote servers (on the Sentinel host, as dev): `--remote DATA` scans the inventories probes uploaded
(DATA/scan-queue/*.json -> DATA/probe/<slug>/<stamp>/), `--rescan-remote DATA` rescans each server's
newest one; Trivy runs offline (--network none, no capabilities, read-only mounts of the inventory
and of the Trivy cache, no docker socket) and the runs land
in DATA/inbox/<slug>/<UTC timestamp>/.
"""
from __future__ import annotations

import argparse
import datetime as dt
import functools
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

TRIVY_IMAGE = os.environ.get("SENTINEL_TRIVY_IMAGE", "aquasec/trivy:0.76.2")
LOCKFILES = {
    "composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "requirements.txt", "go.sum", "Gemfile.lock",
    "Cargo.lock",
}
PRUNE = {"node_modules", "vendor", ".git", "pub", "var", "generated", ".cache", "dist", "build"}
MAX_DEPTH = 4


def log(msg: str) -> None:
    print(f"[{dt.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def run(cmd: list[str], timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:120]


def trivy(cache: Path, mounts: list[str], args: list[str], timeout: int = 1800,
          network: str | None = None, sandbox: bool = False) -> subprocess.CompletedProcess:
    """Trivy in a throwaway container. sandbox=True (remote inventories, i.e. data a probe uploaded):
    no network, no capabilities, no privilege gain, the shared cache read-only; a run that times out
    has its container removed and comes back as a failed CompletedProcess instead of raising."""
    cmd = ["nice", "-n", "15", "docker", "run", "--rm"]
    if network == "none" or sandbox:
        cmd += ["--network", "none"]
    name = None
    if sandbox:
        name = f"sentinel-remote-scan-{os.getpid()}-{time.monotonic_ns()}"
        cmd += ["--name", name, "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    cmd += ["-v", f"{cache}:/root/.cache/trivy" + (":ro" if sandbox else "")]
    for m in mounts:
        cmd += ["-v", m]
    if not sandbox:
        return run(cmd + [TRIVY_IMAGE] + args, timeout)
    try:
        return run(cmd + [TRIVY_IMAGE] + args, timeout)
    except subprocess.TimeoutExpired:
        run(["docker", "rm", "-f", name], 120)     # killing `docker run` leaves the container running
        return subprocess.CompletedProcess(cmd, 124, "", f"timeout after {timeout}s")


def record(scans: list[dict], run_dir: Path, kind: str, name: str, file: str,
           res: subprocess.CompletedProcess, extra: dict | None = None) -> None:
    """Notes one scan in `scans` and, if it worked, writes its report to run_dir/file."""
    ok = res.returncode == 0
    scans.append({"kind": kind, "name": name, "file": file if ok else None, "ok": ok,
                  "error": None if ok else (res.stderr or "")[-2000:], **(extra or {})})
    if ok:
        (run_dir / file).write_text(res.stdout)
    else:
        log(f"  FAILED {kind} {name}: {(res.stderr or '').strip()[-300:]}")


def containers() -> list[dict]:
    res = run(["docker", "ps", "--no-trunc", "--format", "{{json .}}"])
    out = []
    for line in res.stdout.splitlines():
        c = json.loads(line)
        out.append({
            "name": c.get("Names"), "image": c.get("Image"), "status": c.get("Status"),
            "created": c.get("CreatedAt"), "ports": c.get("Ports"),
            "project": (c.get("Labels") or "").split("com.docker.compose.project=")[-1].split(",")[0]
            if "com.docker.compose.project=" in (c.get("Labels") or "") else None,
        })
    # topology facts for the infrastructure map; of the environment only the
    # nginx-proxy routing variable is read, never anything else (secrets live there)
    names = [c["name"] for c in out if c["name"]]
    if names:
        fmt = ('{"name":{{json .Name}},"workdir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},'
               '"networks":[{{range $k, $v := .NetworkSettings.Networks}}{{json $k}},{{end}}""],'
               '"env":[{{range .Config.Env}}{{json .}},{{end}}""]}')
        res = run(["docker", "inspect", "--format", fmt, *names])
        info = {}
        for line in res.stdout.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            vhost = next((e.split("=", 1)[1] for e in d["env"] if e.startswith("VIRTUAL_HOST=")), None)
            info[d["name"].lstrip("/")] = {"workdir": d.get("workdir") or None,
                                           "networks": [n for n in d["networks"] if n],
                                           "virtual_host": vhost}
        for c in out:
            c.update(info.get(c["name"], {}))
    return out


def listeners() -> list[dict]:
    """TCP sockets listening on the host (`ss`), without process names."""
    res = run(["ss", "-Htln"])
    out = []
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr, _, port = parts[3].rpartition(":")
        addr = addr.strip("[]")
        out.append({"addr": addr, "port": int(port) if port.isdigit() else port,
                    "public": addr not in ("127.0.0.1", "::1") and not addr.startswith("127.")})
    uniq = {(l["addr"], l["port"]): l for l in out}
    return sorted(uniq.values(), key=lambda l: (not l["public"], str(l["port"])))


def ssh_ports() -> list[int]:
    """Ports sshd listens on, from its config (readable without root on Debian)."""
    ports = []
    files = [Path("/etc/ssh/sshd_config"), *sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))]
    for f in files:
        try:
            for line in f.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0].lower() == "port" and parts[1].isdigit():
                    ports.append(int(parts[1]))
        except OSError:
            continue
    return sorted(set(ports)) or [22]


def kernel_info() -> dict:
    release = platform.uname().release
    pkg = f"linux-image-{release}"
    res = run(["dpkg-query", "-W", "-f", "${Version}", pkg])
    installed = run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Package} ${Version}\\n", "linux-image-[0-9]*"])
    return {"release": release, "package": pkg, "version": res.stdout.strip() if res.returncode == 0 else None,
            "installed": [l.split("|", 1)[1] for l in installed.stdout.splitlines()
                          if l.startswith("ii") and "-unsigned" not in l],
            "reboot_required": Path("/var/run/reboot-required").exists()}


def _version_fixed(affected: list[dict], ecosystem: str) -> str:
    # records list every Debian release and backport package; only the queried one counts
    for a in affected:
        if (a.get("package") or {}).get("ecosystem") != ecosystem or a["package"].get("name") != "linux":
            continue
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if e.get("fixed"):
                    return e["fixed"]
    return ""


def kernel_report(kern: dict, os_id: str, os_version: str) -> dict:
    """Vulnerabilities of the running kernel's source package, from OSV (Debian security
    tracker data), in the shape of a Trivy report. Trivy itself skips kernel packages."""
    import urllib.request
    ecosystem = f"Debian:{os_version.split('.')[0]}"
    body = json.dumps({"package": {"name": "linux", "ecosystem": ecosystem},
                       "version": kern["version"]}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                 headers={"Content-Type": "application/json", "User-Agent": "sentinel-collector"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    vulns = []
    for v in data.get("vulns") or []:
        for cve in v.get("upstream") or [v["id"]]:
            vulns.append({
                "VulnerabilityID": cve, "PkgName": kern["package"], "InstalledVersion": kern["version"],
                "FixedVersion": _version_fixed(v.get("affected") or [], ecosystem), "Severity": "UNKNOWN",
                "Title": (v.get("details") or "")[:300], "PublishedDate": v.get("published"),
                "PrimaryURL": f"https://security-tracker.debian.org/tracker/{cve}",
            })
    return {"SchemaVersion": 2, "ArtifactName": kern["release"], "ArtifactType": "kernel",
            "Metadata": {"OS": {"Family": os_id, "Name": os_version}},
            "Results": [{"Target": f"kernel {kern['release']}", "Class": "os-pkgs", "Type": os_id,
                         "Packages": [{"Name": kern["package"], "Version": kern["version"]}],
                         "Vulnerabilities": vulns}]}


def find_lockfiles(root: Path) -> list[Path]:
    found: list[Path] = []
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).parts) - base_depth
        dirnames[:] = [d for d in dirnames if d not in PRUNE and depth < MAX_DEPTH]
        # .composer-global holds the developer's global composer tools, not the app
        dirnames[:] = [d for d in dirnames if d != ".composer-global"]
        found += [Path(dirpath) / f for f in filenames if f in LOCKFILES]
    return sorted(found)


def magento_version(lock: Path) -> str | None:
    if lock.name != "composer.lock":
        return None
    try:
        pkgs = json.loads(lock.read_text()).get("packages", [])
    except (OSError, ValueError):
        return None
    for p in pkgs:
        if p.get("name") in ("magento/product-community-edition", "magento/product-enterprise-edition",
                             "mage-os/product-community-edition"):
            return f"{p['name']} {p.get('version')}"
    return None


def publish(run_dir: Path, meta: dict, keep: int) -> None:
    """Writes meta.json, points `latest` at the run and drops all but the newest `keep` runs."""
    (run_dir / "meta.json").write_text(json.dumps(meta, indent=1))
    latest = run_dir.parent / "latest"
    if latest.is_symlink() or latest.exists():
        latest.unlink()
    latest.symlink_to(run_dir.name)
    for old in sorted(p for p in run_dir.parent.glob("*T*Z") if p.is_dir())[:-keep]:
        shutil.rmtree(old)


# ---------- remote servers: Trivy over the inventory a probe uploaded (sentinel/probeapi.py) ----------
RE_SERVER = re.compile(r"[a-z0-9][a-z0-9-]{1,39}")     # sentinel/servers.py RE_SLUG
RESERVED_SERVERS = ("latest",)                          # sentinel/servers.py RESERVED_SLUGS
STALE_RUNNING = 3 * 3600      # > TimeoutStartSec=2h of deploy/sentinel-remote-scan.service
REMOTE_COMMON = ["--quiet", "--format", "json", "--scanners", "vuln", "--skip-db-update",
                 "--skip-java-db-update", "--offline-scan", "--cache-backend", "memory"]


def remote_meta(unpacked: Path, slug: str, scans: list[dict], facts: dict | None = None) -> dict:
    """meta.json of a remote run, from the probe's host/facts.json; paths are the remote server's."""
    if facts is None:
        facts = json.loads((unpacked / "host" / "facts.json").read_text())
    ident, host = facts.get("identity") or {}, facts.get("host") or {}
    kern = host.get("kernel") or {}
    return {
        "schema": 3,
        "server": slug,
        "collected_at": ident.get("collected_at"),
        "hostname": ident.get("hostname"),
        "kernel": kern.get("release") or (ident.get("uname") or {}).get("release"),
        "kernel_info": kern,
        "listeners": host.get("listeners") or [],
        "ssh_ports": host.get("ssh_ports") or [],
        "addresses": host.get("addresses") or [],      # the exposure check tries every public one
        "os": (host.get("os_release") or ident.get("os_release") or {}).get("PRETTY_NAME"),
        "trivy_image": TRIVY_IMAGE,
        "containers": (facts.get("docker") or {}).get("containers") or [],
        "projects": [{"name": p["name"], "path": p["path"],
                      "lockfiles": [f"{p['path'].rstrip('/')}/{rel}" for rel in p.get("lockfiles") or []],
                      "magento": p.get("magento")} for p in facts.get("projects") or []],
        "vhosts": host.get("vhosts") or [],
        "services": host.get("services") or {},
        "scans": scans,
    }


def _inventory_dir(data: Path, job: dict) -> tuple[str, Path]:
    """(server slug, unpacked inventory) of a scan job; the inventory must be a dir of data/probe/<slug>/."""
    slug_ = job.get("server")
    if not isinstance(slug_, str) or not RE_SERVER.fullmatch(slug_) or slug_ in RESERVED_SERVERS:
        raise ValueError(f"bad server in scan job: {str(slug_)[:40]!r}")
    root = (data / "probe" / slug_).resolve()
    unpacked = (data / str(job.get("unpacked") or "")).resolve()
    if unpacked.parent != root or not unpacked.is_dir():
        raise ValueError(f"scan job inventory {str(job.get('unpacked'))[:120]!r} is not a dir of {root}")
    return slug_, unpacked


def _inside(base: Path, rel: str) -> Path | None:
    """base/rel if it is a regular file within base (no `..`, no symlink out of it), else None."""
    p = (base / rel).resolve()
    return p if p.is_relative_to(base) and p.is_file() else None


# >>> image-libs (probe 1.6): `trivy sbom` of the SBOM a probe built per image
SBOM_FILE = "app-libs.cdx.json"
SBOM_MAX = 4 << 20                  # sentinel/imagelibs.py drops bigger ones when the bundle arrives


def lib_paths(res: subprocess.CompletedProcess, sbom: Path) -> subprocess.CompletedProcess:
    """Trivy's report of an SBOM scan with PkgPath set from the SBOM's sentinel:path property (where the
    library sits in the image), matched by bom-ref, else by purl. The report is kept as is when it can't be."""
    if res.returncode != 0:
        return res
    try:
        if sbom.stat().st_size > SBOM_MAX:
            return res
        comps = json.loads(sbom.read_bytes()).get("components") or []
        report = json.loads(res.stdout)
    except (OSError, ValueError, AttributeError, RecursionError):
        return res
    by_ref, by_purl = {}, {}
    for c in comps if isinstance(comps, list) else []:
        if not isinstance(c, dict):
            continue
        path = next((p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)
                     and p.get("name") == "sentinel:path" and isinstance(p.get("value"), str)), None)
        if path:
            by_ref.setdefault(c.get("bom-ref"), path[:1000])
            by_purl.setdefault(c.get("purl"), path[:1000])
    for r in (report.get("Results") or []) if isinstance(report, dict) else []:
        for item in (r.get("Vulnerabilities") or []) + (r.get("Packages") or []):
            ident = item.get("PkgIdentifier") or item.get("Identifier") or {}
            path = by_ref.get(ident.get("BOMRef")) or by_purl.get(ident.get("PURL"))
            if path and not item.get("PkgPath"):
                item["PkgPath"] = path
    return subprocess.CompletedProcess(res.args, 0, json.dumps(report), res.stderr)
# <<< image-libs


def remote_scan(data: Path, job: dict, cache: Path, keep: int = 14) -> Path:
    """Scans a probe's unpacked inventory with Trivy: offline, no network, read-only mount, no docker
    socket. Writes data/inbox/<slug>/<UTC>/ (shaped like a local run) and returns it."""
    slug_, unpacked = _inventory_dir(data, job)
    facts = json.loads((unpacked / "host" / "facts.json").read_text())
    if facts.get("server", slug_) != slug_:
        raise ValueError(f"inventory of server {str(facts.get('server'))[:40]!r} under probe/{slug_}/")
    cache = cache.resolve()     # the local scan's cache, mounted read-only: the DB must be there already
    base = data.resolve() / "inbox" / slug_
    base.mkdir(parents=True, exist_ok=True)
    run_dir = base / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir.mkdir()
    mounts = [f"{unpacked}:/scan:ro"]
    scans: list[dict] = []

    rec = functools.partial(record, scans, run_dir)

    def scan(args: list[str]) -> subprocess.CompletedProcess:
        return trivy(cache, mounts, [*args[:1], *REMOTE_COMMON, *args[1:]], sandbox=True)

    ident, host = facts.get("identity") or {}, facts.get("host") or {}
    hostname = ident.get("hostname") or slug_
    log(f"{slug_}: host OS packages ({unpacked.name})")
    if (unpacked / "host" / "var" / "lib" / "dpkg" / "status").is_file():
        rec("host", hostname, "host.json", scan(["rootfs", "/scan/host"]))

    kern = host.get("kernel") or {}
    os_rel = host.get("os_release") or ident.get("os_release") or {}
    if os_rel.get("ID") == "debian" and kern.get("version") and kern.get("package") and kern.get("release"):
        log(f"{slug_}: kernel {kern['release']} ({kern['version']})")
        try:
            out = json.dumps(kernel_report(kern, "debian", str(os_rel.get("VERSION_ID") or "")))
            rec("kernel", kern["release"], "kernel.json", subprocess.CompletedProcess([], 0, out, ""))
        except Exception as e:  # network, OSV outage: keep the previous kernel findings
            rec("kernel", kern["release"], "kernel.json", subprocess.CompletedProcess([], 1, "", repr(e)))

    ctrs = (facts.get("docker") or {}).get("containers") or []
    images = facts.get("images") or {}
    img_root = unpacked / "images"
    for d in sorted(p for p in img_root.iterdir() if p.is_dir() and not p.is_symlink()) if img_root.is_dir() else []:
        hid = d.name
        name = (next((c["image"] for c in ctrs if c.get("image") and c.get("image_id") in (hid, f"sha256:{hid}")),
                     None) or (images.get(hid) or {}).get("image") or f"sha256:{hid}"[:19])
        log(f"{slug_}: image {name}")
        sbom = _inside(d, SBOM_FILE)        # probe 1.6: the image's application libraries, read by the probe
        skip = ["--skip-files", SBOM_FILE] if sbom else []      # rootfs would read the SBOM a second time
        rec("image", name, f"image--{slug(name)}.json", scan(["rootfs", *skip, f"/scan/images/{hid}"]))
        if sbom:
            log(f"{slug_}: image {name}: libraries")
            rec("image", name, f"image-libs--{slug(name)}.json",
                lib_paths(scan(["sbom", "--list-all-pkgs", f"/scan/images/{hid}/{SBOM_FILE}"]), sbom), {"part": "libs"})

    for p in facts.get("projects") or []:
        proj_dir = unpacked / "projects" / p["name"]
        for rel in p.get("lockfiles") or []:
            lock = _inside(proj_dir, rel) if proj_dir.is_dir() and "/" not in p["name"] else None
            if lock is None:        # too large or unreadable on the server: listed, never shipped
                continue
            rel = str(lock.relative_to(proj_dir))
            log(f"{slug_}: lockfile {p['name']}/{rel}")
            rec("lockfile", f"{p['name']}/{rel}", f"lock--{slug(p['name'])}--{slug(rel)}.json",
                   scan(["fs", f"/scan/projects/{p['name']}/{rel}"]),
                   {"project": p["name"], "path": f"{p['path'].rstrip('/')}/{rel}"})

    publish(run_dir, remote_meta(unpacked, slug_, scans, facts), keep)
    log(f"{slug_}: done: {run_dir} ({len(scans)} scans, {sum(not s['ok'] for s in scans)} failed)")
    return run_dir


def scan_queue(data: Path, cache: Path, keep: int) -> int:
    """Runs every queued job (data/scan-queue/*.json), oldest first. A job is first renamed *.json.running
    (so nothing that dies mid-scan, a timeout, a kill, makes the path unit fire on it again), deleted once
    scanned, renamed *.json.failed if it cannot be scanned. Nightly --rescan-remote covers both."""
    rc = 0
    queue = data / "scan-queue"
    for stale in queue.glob("*.json.running"):  # left by a run that died; older than the unit's timeout
        try:
            if time.time() - stale.stat().st_mtime > STALE_RUNNING:
                stale.rename(stale.with_name(stale.name.removesuffix(".running") + ".failed"))
                log(f"scan job {stale.name}: stale, marked failed")
        except OSError as e:
            log(f"scan job {stale.name}: cannot mark stale: {e!r}")
    jobs = []
    for p in queue.glob("*.json"):
        try:
            jobs.append((p.stat().st_mtime, p.name, p))
        except OSError:         # gone meanwhile
            continue
    for _, _, job_file in sorted(jobs):
        claimed = job_file.with_name(job_file.name + ".running")
        try:
            job_file.rename(claimed)
            os.utime(claimed)       # the claim time, for the stale check above
        except OSError as e:    # cannot claim it: leave it, but say so; a second run would hit the same
            log(f"scan job {job_file.name}: cannot claim: {e!r}")
            rc = 1
            continue
        try:
            remote_scan(data, json.loads(claimed.read_text()), cache, keep)
            claimed.unlink()
        except Exception as e:
            log(f"scan job {job_file.name} failed: {e!r}")
            rc = 1
            try:
                claimed.rename(job_file.with_name(job_file.name + ".failed"))
            except OSError as e2:
                log(f"scan job {job_file.name}: cannot mark failed: {e2!r}")
    return rc


def rescan_remote(data: Path, cache: Path, keep: int) -> int:
    """Nightly: rescans every server's newest uploaded inventory with today's Trivy DB."""
    rc = 0
    probe = data / "probe"
    for server_dir in sorted(p for p in probe.iterdir() if p.is_dir()) if probe.is_dir() else []:
        inv = [d for d in server_dir.iterdir() if d.is_dir() and
               ((d / "host" / "var" / "lib" / "dpkg" / "status").is_file() or (d / "images").is_dir())]
        if not inv:
            continue
        newest = max(inv, key=lambda d: d.name)
        try:
            remote_scan(data, {"server": server_dir.name, "unpacked": f"probe/{server_dir.name}/{newest.name}"},
                        cache, keep)
        except Exception as e:
            log(f"rescan of {server_dir.name}/{newest.name} failed: {e!r}")
            rc = 1
    return rc


def update_db(cache: Path) -> int:
    """`--update-db`: only refresh the Trivy DB (the probe brings redwood-staging's data; the remote rescans and the
    local image scan below run with --skip-db-update)."""
    cache.mkdir(parents=True, exist_ok=True)
    log(f"updating Trivy DB ({TRIVY_IMAGE})")
    res = trivy(cache, [], ["image", "--download-db-only", "--quiet"])
    if res.returncode != 0:
        log("Trivy DB download failed:\n" + res.stderr[-2000:])
        return 1
    return 0


def local_images(out: Path, cache: Path, keep: int) -> int:
    """`--local-images` (staging-on-probe A8): the bridge until the probe scans libraries inside images (1.6).
    Only `trivy image --image-src docker` of this host's running containers, as a run in OUT marked
    images_only: no host, kernel or lockfile scans (the probe brings those). Run --update-db first."""
    cache.mkdir(parents=True, exist_ok=True)
    run_dir = out.resolve() / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir.mkdir(parents=True)
    common = ["--quiet", "--format", "json", "--scanners", "vuln", "--skip-db-update",
              "--list-all-pkgs"]     # library counts for the parity item image-libs
    scans: list[dict] = []
    rec = functools.partial(record, scans, run_dir)
    ctrs = containers()
    for image in sorted({c["image"] for c in ctrs}):
        log(f"image {image}")
        rec("image", image, f"image--{slug(image)}.json",
            trivy(cache, ["/var/run/docker.sock:/var/run/docker.sock"], ["image", *common, "--image-src", "docker", image]))
    meta = {"schema": 2, "images_only": True,
            "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "hostname": socket.gethostname(), "trivy_image": TRIVY_IMAGE, "containers": ctrs, "scans": scans}
    publish(run_dir, meta, keep)
    failed = sum(not s["ok"] for s in scans)
    log(f"done: {run_dir} ({len(scans)} image scans, {failed} failed)")
    return 0 if failed == 0 else 2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remote", metavar="DATA", help="scan the queued probe inventories (DATA/scan-queue/*.json)")
    ap.add_argument("--rescan-remote", metavar="DATA", help="rescan every server's newest probe inventory")
    ap.add_argument("--out", default="/var/lib/sentinel/inbox")
    ap.add_argument("--cache", default=os.environ.get("SENTINEL_TRIVY_CACHE", "/var/cache/sentinel-trivy"))
    ap.add_argument("--projects", nargs="*", default=["/var/www/docker"],
                    help="directories whose subdirectories are projects")
    ap.add_argument("--skip-images", action="store_true")
    ap.add_argument("--keep", type=int, default=14, help="number of runs to keep")
    ap.add_argument("--update-db", action="store_true", help="only refresh the Trivy DB")
    ap.add_argument("--local-images", action="store_true",
                    help="only this host's running Docker images, as an images-only run in --out")
    args = ap.parse_args()

    if args.update_db:
        return update_db(Path(args.cache).resolve())
    if args.local_images:
        return local_images(Path(args.out), Path(args.cache).resolve(), args.keep)

    if args.remote or args.rescan_remote:
        data, cache = Path(args.remote or args.rescan_remote).resolve(), Path(args.cache)
        return (scan_queue if args.remote else rescan_remote)(data, cache, args.keep)

    cache = Path(args.cache).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    run_dir = Path(args.out).resolve() / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir.mkdir(parents=True)
    common = ["--quiet", "--format", "json", "--scanners", "vuln", "--skip-db-update"]
    scans: list[dict] = []

    rec = functools.partial(record, scans, run_dir)

    log(f"updating Trivy DB ({TRIVY_IMAGE})")
    res = trivy(cache, [], ["image", "--download-db-only", "--quiet"])
    if res.returncode != 0:
        log("Trivy DB download failed:\n" + res.stderr[-2000:])
        return 1

    log("host OS packages")
    host_mounts = ["/etc/os-release:/host/etc/os-release:ro", "/var/lib/dpkg:/host/var/lib/dpkg:ro"]
    if Path("/etc/debian_version").exists():
        host_mounts.append("/etc/debian_version:/host/etc/debian_version:ro")
    rec("host", socket.gethostname(), "host.json", trivy(cache, host_mounts, ["rootfs", *common, "/host"]))

    kern = kernel_info()
    os_rel = dict(l.split("=", 1) for l in Path("/etc/os-release").read_text().splitlines() if "=" in l)
    os_id, os_ver = os_rel.get("ID", "").strip('"'), os_rel.get("VERSION_ID", "").strip('"')
    if os_id == "debian" and kern["version"]:
        log(f"kernel {kern['release']} ({kern['version']})")
        try:
            out = json.dumps(kernel_report(kern, os_id, os_ver))
            rec("kernel", kern["release"], "kernel.json", subprocess.CompletedProcess([], 0, out, ""))
        except Exception as e:  # network, OSV outage: keep the previous kernel findings
            rec("kernel", kern["release"], "kernel.json", subprocess.CompletedProcess([], 1, "", repr(e)))

    ctrs = containers()
    if not args.skip_images:
        for image in sorted({c["image"] for c in ctrs}):
            log(f"image {image}")
            rec("image", image, f"image--{slug(image)}.json",
                   trivy(cache, ["/var/run/docker.sock:/var/run/docker.sock"],
                         ["image", *common, "--image-src", "docker", image]))

    projects = []
    for root in args.projects:
        root_p = Path(root)
        if not root_p.is_dir():
            continue
        for proj in sorted(p for p in root_p.iterdir() if p.is_dir()):
            locks = find_lockfiles(proj)
            projects.append({"name": proj.name, "path": str(proj),
                             "lockfiles": [str(l) for l in locks],
                             "magento": next(filter(None, map(magento_version, locks)), None)})
            for lock in locks:
                rel = lock.relative_to(proj)
                log(f"lockfile {proj.name}/{rel}")
                rec("lockfile", f"{proj.name}/{rel}", f"lock--{slug(proj.name)}--{slug(str(rel))}.json",
                       trivy(cache, [f"{lock.parent}:/scan:ro"], ["fs", *common, f"/scan/{lock.name}"]),
                       {"project": proj.name, "path": str(lock)})

    uname = platform.uname()
    meta = {
        "schema": 2,
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "kernel": uname.release,
        "kernel_info": kern,
        "listeners": listeners(),
        "ssh_ports": ssh_ports(),
        "os": next((l.split("=", 1)[1].strip().strip('"') for l in Path("/etc/os-release").read_text().splitlines()
                    if l.startswith("PRETTY_NAME=")), None),
        "trivy_image": TRIVY_IMAGE,
        "containers": ctrs,
        "projects": projects,
        "scans": scans,
    }
    publish(run_dir, meta, args.keep)
    failed = sum(not s["ok"] for s in scans)
    log(f"done: {run_dir} ({len(scans)} scans, {failed} failed)")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
