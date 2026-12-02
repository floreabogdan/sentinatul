"""The probe upload API: validates and unpacks a probe bundle, ingests its audit, queues inventory scans.
The bundle comes from a remote server: every member, path and byte is checked before anything is used."""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import tarfile
import zlib
from pathlib import Path

from . import hostaudit, indicators, servers
from . import imagelibs                 # probe 1.6: SBOMs of the images
from . import meta, metaparts  # noqa: F401  (metaparts registers the meta/ handlers)
from .config import Settings

MAX_UPLOAD = 50 << 20          # compressed body
MAX_UNPACKED = 300 << 20       # sum of the member sizes
MAX_FILES = 20_000
MIN_INTERVAL = 300             # seconds between two uploads of one server
KEEP = 14                      # uploads and unpacked bundles kept per server
PREFIXES = ("manifest.json", "audit.json", "capabilities.json", "host/", "images/", "projects/",
            "meta/")
PREFIXES += ("indicators.json", "samples/")    # probe 1.4: compromise indicators (sentinel/indicators.py)
RE_SAMPLE = re.compile(r"samples/[0-9a-f]{64}")
KINDS = ("audit", "inventory")
MAX_CAPABILITIES = 64 << 10    # capabilities.json is parsed on every Servers page render
MAX_CAP_ENTRIES = 200
MAX_FACTS = 4 << 20            # host/facts.json, read only when vhosts came back empty
WEB_PORTS = (80, 443)
WEB_NAMES = ("nginx", "apache2", "httpd")


EXT_MAX = 64 << 10             # one PAX header (tarfile reads it whole into memory)
EXT_TOTAL = 16 << 20           # all of them together
# the whole decompressed stream: member data, one header + padding per member, extended headers, end blocks
STREAM_MAX = MAX_UNPACKED + (MAX_FILES + 2) * 1024 + EXT_TOTAL + 20 * 512
# The pre-check whitelist. The probe writes with Python's default PAX format: "0" files, "5" directories,
# "x" PAX headers for long or non-ASCII names; "\0" is the old regular type. Anything else (X, g, L, K,
# links, devices, fifos, sparse, contiguous) is refused before tarfile reads it.
TYPE_FILE = (tarfile.REGTYPE, tarfile.AREGTYPE)
PAX_KEYS = {b"path", b"mtime", b"atime", b"ctime", b"uid", b"gid", b"uname", b"gname", b"hdrcharset"}
RE_PAX_RECORD = re.compile(rb"([1-9][0-9]{0,5}) ([^=\n\0]+)=")


class BundleError(ValueError):
    """A refused bundle; the message is stored as the server's last error."""


class BundleTooLarge(BundleError):
    """A bundle over a size limit (413)."""


def _check_pax(buf: bytes) -> None:
    """Strict PAX record framing ("<len> <key>=<value>\\n" back to back, covering the whole header) and
    whitelisted keys only: no size override, no sparse map, so tarfile walks the stream as we did."""
    pos = 0
    while pos < len(buf):
        m = RE_PAX_RECORD.match(buf, pos)
        if m is None:
            raise BundleError("bad tar extended header")
        end = pos + int(m.group(1))
        if end > len(buf) or end <= m.end() or buf[end - 1:end] != b"\n":
            raise BundleError("bad tar extended header")
        if m.group(2) not in PAX_KEYS:
            raise BundleError(f"tar extended header key not allowed: {m.group(2)[:40].decode('ascii', 'replace')}")
        pos = end


def _precheck(tgz: Path) -> None:
    """Walks the raw tar headers through the gzip stream in constant memory, before tarfile parses
    anything: bounds the decompressed size (gzip bomb) and every PAX header (tarfile reads it whole into
    memory). A strict whitelist of member types, so the walk skips exactly what tarfile skips."""
    total = ext_total = blocks = 0

    def read(f, n: int) -> bytes:
        nonlocal total
        total += n
        if total > STREAM_MAX:
            raise BundleTooLarge(f"more than {MAX_UNPACKED >> 20} MB unpacked")
        b = f.read(n)
        if len(b) != n:
            raise BundleError("truncated bundle")
        return b

    with gzip.open(tgz, "rb") as f:
        while True:
            head = read(f, 512)
            if head == b"\0" * 512:
                return
            blocks += 1
            if blocks > 3 * (MAX_FILES + 2):
                raise BundleError(f"more than {MAX_FILES} files")
            try:
                size = tarfile.nti(head[124:136])
            except (tarfile.HeaderError, ValueError):
                raise BundleError("bad tar header") from None
            kind = head[156:157]
            name = head[0:100].split(b"\0", 1)[0]
            if size < 0:
                raise BundleError("bad tar header")
            padded = -(-size // 512) * 512
            if kind == tarfile.XHDTYPE:
                ext_total += size
                if size > EXT_MAX or ext_total > EXT_TOTAL:
                    raise BundleTooLarge("tar extended header too large")
                _check_pax(read(f, padded)[:size])
                continue
            # tarfile turns an old-style file whose name ends in "/" into a directory and skips no data for it
            is_dir = kind == tarfile.DIRTYPE or kind == tarfile.AREGTYPE and name.endswith(b"/")
            if is_dir:
                if size:
                    raise BundleError("tar directory header with a size")
                continue
            if kind not in TYPE_FILE:
                raise BundleError(f"member type not allowed (symlink, link, device or other): {kind!r}")
            if size > MAX_UNPACKED:
                raise BundleTooLarge(f"more than {MAX_UNPACKED >> 20} MB unpacked")
            while padded:
                n = min(padded, 1 << 20)
                read(f, n)
                padded -= n


def data_dir(settings: Settings) -> Path:
    return settings.db_path.parent


def _stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _allowed(name: str, is_dir: bool) -> bool:
    for p in PREFIXES:
        if p.endswith("/"):
            if name.startswith(p) and len(name) > len(p) or is_dir and name + "/" == p:
                return True
        elif name == p and not is_dir:
            return True
    return False


def _check_member(m: tarfile.TarInfo) -> str:
    name = m.name
    if not (m.isreg() or m.isdir()) or m.issparse():
        raise BundleError(f"member type not allowed (symlink, link or device?): {name[:120]}")
    if m.isdir():
        name = name.rstrip("/")
    if (not name or name.startswith("/") or "\\" in name or "\0" in name
            or os.path.normpath(name) != name or ".." in name.split("/")):
        raise BundleError(f"bad member path: {name[:120]}")
    if not _allowed(name, m.isdir()):
        raise BundleError(f"member path not allowed: {name[:120]}")
    if name == "capabilities.json" and m.size > MAX_CAPABILITIES:
        raise BundleError(f"capabilities.json over {MAX_CAPABILITIES >> 10} KB")
    if name.startswith("meta/") and m.isreg() and m.size > meta.cap_for(name):
        raise BundleError(f"{name[:120]} over {meta.cap_for(name) >> 10} KB")
    _check_indicator_member(name, m)
    if imagelibs.bad_sbom_path(name):           # probe 1.6: images/<id>/app-libs.cdx.json only
        raise BundleError(f"bad SBOM path: {name[:120]}")
    return name


def _check_indicator_member(name: str, m: tarfile.TarInfo) -> None:
    if name == "indicators.json" and m.size > indicators.MAX_JSON:
        raise BundleError(f"indicators.json over {indicators.MAX_JSON >> 20} MB")
    if name.startswith("samples/"):
        if m.isdir() or not RE_SAMPLE.fullmatch(name):
            raise BundleError(f"bad sample name: {name[:120]}")
        if m.size > indicators.MAX_SAMPLE:
            raise BundleError(f"sample over {indicators.MAX_SAMPLE >> 10} KB: {name[:120]}")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


REUSE_PREFIXES = ("images/", "projects/", "host/")
REUSE_MIN = 64 << 10           # a smaller file is cheaper to send than to plan
PLAN_MAX_FILES = 5000
PLAN_MAX_BODY = 1 << 20
RE_SHA = re.compile(r"[0-9a-f]{64}")


def _reuse_name(name) -> bool:
    """A path a bundle may take from the previous inventory instead of sending it (S4)."""
    return (isinstance(name, str) and 0 < len(name) <= 512 and name.startswith(REUSE_PREFIXES)
            and "\\" not in name and "\0" not in name and ".." not in name.split("/")
            and os.path.normpath(name) == name and _allowed(name, False))


def newest_inventory(settings: Settings, slug: str) -> Path | None:
    """The newest unpacked inventory bundle of the server, or None."""
    base = data_dir(settings) / "probe" / slug
    try:
        dirs = sorted((d for d in base.iterdir() if d.is_dir() and not d.is_symlink()), reverse=True)
    except OSError:
        return None
    return next((d for d in dirs if _kind(d) == "inventory"), None)


def _listed(src: Path) -> dict[str, dict]:
    try:
        m = json.loads((src / "manifest.json").read_text())
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    files = m.get("files") if isinstance(m, dict) else None
    return {f["path"]: f for f in files if isinstance(f, dict) and isinstance(f.get("path"), str)} \
        if isinstance(files, list) else {}


def _source(src: Path, name: str, size) -> Path | None:
    """src/name when it is a regular file inside src (no symlink) of that size, else None."""
    path = src / name
    try:
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(src.resolve()):
            return None
        return path if path.stat().st_size == size else None
    except OSError:
        return None


def reuse_plan(settings: Settings, slug: str, files: list) -> list[str]:
    """The sha256 of each planned file Sentinel already holds, byte for byte, in the newest inventory."""
    src = newest_inventory(settings, slug)
    if src is None:
        return []
    listed, have, hashed = _listed(src), [], 0
    for f in files[:PLAN_MAX_FILES]:
        if not isinstance(f, dict):
            continue
        name, size, sha = f.get("name"), f.get("size"), f.get("sha256")
        if (not _reuse_name(name) or not isinstance(size, int) or isinstance(size, bool) or size < REUSE_MIN
                or not isinstance(sha, str) or not RE_SHA.fullmatch(sha) or sha in have):
            continue
        e = listed.get(name)
        if not e or e.get("size") != size or e.get("sha256") != sha:
            continue
        path = _source(src, name, size)
        if path is None or hashed + size > MAX_UNPACKED:
            continue
        hashed += size
        if _sha256(path) == sha:
            have.append(sha)
    return have


def _reuse(manifest: dict, listed: dict, files: dict, dest: Path, reuse_from: Path | None, total: int) -> int:
    """Copies the manifest entries marked "reuse" from the newest inventory into dest. -> the new total."""
    src_listed = None
    for name, f in listed.items():
        if f.get("reuse") is not True:
            continue
        size = f.get("size")
        refused = BundleError(f"reuse {name[:120]}")
        if manifest.get("kind") != "inventory" or reuse_from is None or name in files or not _reuse_name(name) \
                or not isinstance(size, int) or isinstance(size, bool):
            raise refused
        if src_listed is None:
            src_listed = _listed(reuse_from)
        e = src_listed.get(name)
        src = _source(reuse_from, name, size)
        if src is None or not e or e.get("size") != size or e.get("sha256") != f.get("sha256"):
            raise refused
        total += size
        if total > MAX_UNPACKED:
            raise BundleTooLarge(f"more than {MAX_UNPACKED >> 20} MB unpacked")
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest / name)
        files[name] = size
    return total


def _unpack(tgz: Path, dest: Path, slug: str, reuse_from: Path | None = None) -> dict:
    files: dict[str, int] = {}
    total = count = samples = 0
    _precheck(tgz)
    with tarfile.open(tgz, "r:gz") as t:
        for m in t:
            count += 1
            if count > MAX_FILES:
                raise BundleError(f"more than {MAX_FILES} files")
            name = _check_member(m)
            if m.isreg():
                if name in files:
                    raise BundleError(f"duplicate member: {name[:120]}")
                files[name] = m.size
                samples += name.startswith("samples/")
                if samples > indicators.MAX_SAMPLES:
                    raise BundleError(f"more than {indicators.MAX_SAMPLES} samples")
                total += m.size
                if total > MAX_UNPACKED:
                    raise BundleTooLarge(f"more than {MAX_UNPACKED >> 20} MB unpacked")
        t.extractall(dest, filter="data")
    if "manifest.json" not in files:
        raise BundleError("no manifest.json")
    try:
        manifest = json.loads((dest / "manifest.json").read_text())
    except ValueError:
        raise BundleError("manifest.json is not JSON") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise BundleError("bad manifest.json")
    if manifest.get("server") != slug:
        raise BundleError(f"bundle for server {str(manifest.get('server'))[:40]!r}, token for {slug!r}")
    if manifest.get("kind") not in KINDS:
        raise BundleError(f"unknown bundle kind {str(manifest.get('kind'))[:40]!r}")
    if not isinstance(manifest.get("identity"), dict) or not isinstance(manifest.get("status"), dict):
        raise BundleError("manifest without identity or status")
    listed: dict[str, dict] = {}
    for f in manifest["files"]:
        if not isinstance(f, dict) or not isinstance(f.get("path"), str):
            raise BundleError("bad manifest entry")
        listed[f["path"]] = f
    total = _reuse(manifest, listed, files, dest, reuse_from, total)      # S4 (plan 04)
    for name, size in files.items():
        if name == "manifest.json":
            continue
        f = listed.get(name)
        if f is None:
            raise BundleError(f"file not in the manifest: {name[:120]}")
        if f.get("size") != size:
            raise BundleError(f"size differs from the manifest: {name[:120]}")
        if f.get("sha256") != _sha256(dest / name):
            raise BundleError(f"sha256 differs from the manifest: {name[:120]}")
        if name.startswith("samples/") and f["sha256"] != name[len("samples/"):]:
            raise BundleError(f"sample name is not its sha256: {name[:120]}")
    missing = [p for p in listed if p not in files]
    if missing:
        raise BundleError(f"listed in the manifest but missing: {missing[0][:120]}")
    if "audit.json" not in files:
        raise BundleError("no audit.json")
    return manifest


def unpack(tgz: Path, dest: Path, slug: str, reuse_from: Path | None = None) -> dict:
    """Checks and extracts a bundle into dest (which must not exist) and returns its manifest.
    Anything wrong: dest is removed and BundleError says why."""
    dest.mkdir(parents=True, exist_ok=False)
    try:
        manifest = _unpack(tgz, dest, slug, reuse_from=reuse_from)
        imagelibs.check_sboms(dest)             # probe 1.6: a bad SBOM is dropped, the upload stays
        return manifest
    except BundleError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (tarfile.TarError, OSError, EOFError, zlib.error, UnicodeDecodeError) as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise BundleError(f"unreadable bundle: {type(e).__name__}") from None
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def too_soon(server, now: dt.datetime | None = None) -> bool:
    last = servers.parse_time(server["last_upload_at"])
    now_ = now or dt.datetime.now(dt.timezone.utc)
    return last is not None and (now_ - last).total_seconds() < MIN_INTERVAL


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def part_times(audit_data: dict, manifest: dict) -> tuple[str, str]:
    """(audit part time, inventory part time): audit.json's collected_at when it reads as a time, else the
    manifest's identity.collected_at; the inventory time is always the manifest's. Both cut to 40."""
    ident = manifest.get("identity") if isinstance(manifest.get("identity"), dict) else {}
    m = ident.get("collected_at")
    m = m[:40] if isinstance(m, str) else ""
    a = audit_data.get("collected_at") if isinstance(audit_data, dict) else None
    a = a[:40] if isinstance(a, str) and servers.parse_time(a[:40]) is not None else m
    return a, m


def newer(value: str, stored) -> bool:
    """True when value is later than stored, or either does not read as a time (never drop on garbage)."""
    v, s = servers.parse_time(value), servers.parse_time(stored)
    if v is None or s is None:
        return True
    return v > s


def receive(conn: sqlite3.Connection, settings: Settings, server, body: Path) -> dict:
    """Takes an uploaded bundle (body, a file under data/uploads/<slug>/): unpacks, ingests, records."""
    if too_soon(server):
        raise BundleError("too soon")
    slug = server["slug"]
    data = data_dir(settings)
    base = _stamp()
    stamp = base
    reuse_from = newest_inventory(settings, slug)
    for _ in range(5):        # two uploads in the same second (both passed the rate limit) get distinct names
        unpacked = data / "probe" / slug / stamp
        upload = data / "uploads" / slug / f"{stamp}.tar.gz"
        if not upload.exists():
            try:
                manifest = unpack(body, unpacked, slug, reuse_from=reuse_from)
                break
            except FileExistsError:
                pass
        stamp = f"{base}-{secrets.token_hex(3)}"
    else:
        raise BundleError("no free name for the upload")
    job_path = data / "scan-queue" / f"{slug}-{stamp}.json"
    moved = False
    try:
        try:
            audit_data = json.loads((unpacked / "audit.json").read_text())
        except ValueError:
            audit_data = None
        if not isinstance(audit_data, dict):
            raise BundleError("audit.json is not a JSON object")
        a_time, i_time = part_times(audit_data, manifest)          # S3: an older bundle than stored adds nothing
        fresh_audit = newer(a_time, server["audit_collected_at"])
        fresh_inv = manifest["kind"] == "inventory" and newer(i_time, server["inventory_collected_at"])
        if not fresh_audit and not fresh_inv:
            shutil.rmtree(unpacked, ignore_errors=True)
            body.unlink(missing_ok=True)
            return {"kind": manifest["kind"], "files": len(manifest["files"]), "indicators": "none", "stale": True}
        upload.parent.mkdir(parents=True, exist_ok=True)
        os.replace(body, upload)
        moved = True
        if fresh_audit:
            _write_atomic(hostaudit.audit_dir(settings, server) / "audit.json", (unpacked / "audit.json").read_bytes())
            hostaudit.ingest(conn, audit_data, settings, server)
            servers.record_status(conn, server, manifest["identity"], manifest["status"], settings)
            conn.execute("UPDATE servers SET audit_collected_at = ? WHERE id = ?", (a_time, server["id"]))
            conn.commit()
        stored = indicators.receive(conn, settings, server, unpacked)
        if fresh_audit:
            from . import liveerrors
            liveerrors.coverage(conn, settings, server, unpacked)
        if fresh_inv:
            conn.execute("UPDATE servers SET last_inventory_at = ?, inventory_collected_at = ? WHERE id = ?",
                         (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), i_time, server["id"]))
            conn.commit()
            job = {"server": slug, "unpacked": f"probe/{slug}/{stamp}",
                   "collected_at": manifest["identity"].get("collected_at")}
            _write_atomic(job_path, json.dumps(job).encode())
        if fresh_audit:
            meta.receive(conn, settings, server, unpacked, manifest)  # probe 2.0 parts: never raises (S8)
    except BaseException:     # nothing half-stored stays behind: the probe sends the bundle again
        shutil.rmtree(unpacked, ignore_errors=True)
        if moved:
            upload.unlink(missing_ok=True)
        job_path.unlink(missing_ok=True)
        raise
    retain(settings, slug)
    # the probe remembers what it reported (one-shot findings, samples sent) only when this says "stored"
    ind = "stored" if stored is not None else "dropped" if any(f["path"] == "indicators.json" for f in manifest["files"]) \
        else "none"
    return {"kind": manifest["kind"], "files": len(manifest["files"]), "indicators": ind}


def _kind(d: Path) -> str | None:
    try:
        return json.loads((d / "manifest.json").read_text()).get("kind")
    except (OSError, ValueError, AttributeError):
        return None


def retain(settings: Settings, slug: str) -> None:
    """Keeps the newest KEEP uploads and unpacked bundles of a server, plus its newest unpacked inventory
    (the nightly re-scan needs it even after a day of hourly audits)."""
    data = data_dir(settings)
    uploads = sorted((data / "uploads" / slug).glob("*.tar.gz"), reverse=True)
    for p in uploads[KEEP:]:
        p.unlink(missing_ok=True)
    dirs = sorted((p for p in (data / "probe" / slug).glob("*") if p.is_dir()), reverse=True)
    inventory = next((d for d in dirs if _kind(d) == "inventory"), None)
    for d in dirs[KEEP:]:
        if d != inventory:
            shutil.rmtree(d, ignore_errors=True)
    indicators.retain_samples(settings, slug)


CAP_STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "partial")
# probe 1.4 as a plain user: a collector only root can read. Not a fault and not an error: counted apart and shown
# grey ("not available without root"), never mixed into the counts above.
NEEDS_ROOT = "needs-root"


RE_CAP_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def web_server_seen(bundle: Path) -> str | None:
    """What in the bundle's host/facts.json says a web server runs (a listener on 80/443 or named
    nginx/apache2/httpd, an installed nginx/apache/httpd), or None."""
    path = bundle / "host" / "facts.json"
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FACTS:
            return None
        facts = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(facts, dict):
        return None
    for l in facts.get("listeners") if isinstance(facts.get("listeners"), list) else []:
        if not isinstance(l, dict):
            continue
        procs = str(l.get("process") or "").split(",")
        if l.get("port") in WEB_PORTS or any(p in WEB_NAMES for p in procs):
            return f"port {l.get('port')} is listening"
    svc = facts.get("services") if isinstance(facts.get("services"), dict) else {}
    found = [n for n in WEB_NAMES if n in svc]
    return f"{found[0]} is installed" if found else None


def _expected(name: str, bundle: Path) -> str | None:
    """Why an "empty" collector is a gap: every server listens on something; vhosts when a web server runs."""
    if name == "listeners":
        return "no listening socket found: every server has some"
    if name == "vhosts" and (seen := web_server_seen(bundle)):
        return f"no vhost read although {seen}"
    return None


def capabilities(settings: Settings, slug: str) -> dict | None:
    """The capability report of the newest unpacked bundle (probe 1.1+): counts per status and the
    collectors that were not ok (the blind spots). None when the newest bundle has none (older probe)
    or it is not a sane report (too big, not JSON, wrong shape)."""
    dirs = sorted((p for p in (data_dir(settings) / "probe" / slug).glob("*") if p.is_dir()), reverse=True)
    if not dirs:
        return None
    path = dirs[0] / "capabilities.json"
    try:
        if path.is_symlink() or path.stat().st_size > MAX_CAPABILITIES:
            return None
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    collectors = doc.get("collectors") if isinstance(doc, dict) else None
    if not isinstance(collectors, dict):
        return None
    counts = {s: 0 for s in CAP_STATUSES}
    gaps, needs_root, skipped = [], [], 0
    for name, c in sorted(collectors.items())[:MAX_CAP_ENTRIES]:
        if not RE_CAP_NAME.fullmatch(name):
            skipped += 1
            continue
        c = c if isinstance(c, dict) else {}
        if c.get("status") == NEEDS_ROOT:
            needs_root.append(name)
            continue
        status = c.get("status") if c.get("status") in counts else "error"
        counts[status] += 1
        reason = c.get("reason")
        reason = reason[:200] if isinstance(reason, str) else ""
        if status not in ("ok", "empty"):
            gaps.append({"name": name, "status": status, "reason": reason})
        elif status == "empty" and (why := _expected(name, dirs[0])):
            # nothing where something must be (probe 1.1 says "empty"): a blind spot, not an all-clear
            gaps.append({"name": name, "status": status, "reason": why})
    skipped += max(0, len(collectors) - MAX_CAP_ENTRIES)
    if gap := imagelibs.sbom_gap(dirs[0]):          # probe 1.6: "SBOM rejected" on the server page
        gaps.append(gap)
    user, root = doc.get("user"), doc.get("as_root")
    return {"counts": counts, "gaps": gaps, "needs_root": needs_root, "skipped": skipped,
            "user": user[:64] if isinstance(user, str) else "", "as_root": root if isinstance(root, bool) else None,
            "collected_at": str(doc.get("collected_at") or "")[:40]}


ROOT_SHOWN = 20
ROOT_WHY = {"group-writable": "writable by its group", "world-writable": "writable by everyone",
            "symlink not followed": "a symlink, not followed"}


def _why_text(why: str) -> str:
    """The probe's reason for not reading a directory, as the server page shows it."""
    if why.startswith("owned by uid "):
        return f"owned by another user (uid {why[13:]})"
    return ROOT_WHY.get(why, why)


def root_report(settings: Settings, slug: str) -> list | None:
    """The project root patterns the newest bundle's probe expanded (host/facts.json "roots", probe
    1.3+): [{"pattern", "matched" (at most ROOT_SHOWN), "more", "truncated", "refused": [[dir, why]],
    "problem"}]. None when the newest bundle has no such report (older probe) or it is not sane."""
    dirs = sorted((p for p in (data_dir(settings) / "probe" / slug).glob("*") if p.is_dir()), reverse=True)
    if not dirs:
        return None
    path = dirs[0] / "host" / "facts.json"
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FACTS:
            return None
        facts = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    items = facts.get("roots") if isinstance(facts, dict) else None
    if not isinstance(items, list):
        return None
    out = []
    for it in items[:servers.MAX_ROOTS * 2]:
        if not isinstance(it, dict) or not isinstance(it.get("pattern"), str):
            continue
        matched = [m[:300] for m in it.get("matched") or [] if isinstance(m, str)] \
            if isinstance(it.get("matched"), list) else []
        refused = [[str(r[0])[:300], str(r[1])[:100]] for r in it.get("refused") or []
                   if isinstance(r, list) and len(r) == 2] if isinstance(it.get("refused"), list) else []
        problem = it.get("problem")
        out.append({"pattern": it["pattern"][:300], "matched": matched[:ROOT_SHOWN],
                    "more": max(0, len(matched) - ROOT_SHOWN), "truncated": it.get("truncated") is True,
                    "refused": refused[:ROOT_SHOWN], "problem": problem[:200] if isinstance(problem, str) else None})
    return out


def _norm_root(r: str) -> str:
    return r.rstrip("/") or "/" if len(r) > 1 else r


def root_view(roots: list[str], report: list | None) -> dict:
    """What the server page shows under Project roots: per configured root its matches (from the
    probe's report), the directories the probe refused (in English) and its problem; `old_probe`
    when a root is a pattern and the newest bundle has no report (the probe does not expand yet)."""
    if report is None:
        return {"rows": [], "old_probe": any("*" in r or "?" in r for r in roots)}
    by = {_norm_root(it["pattern"]): it for it in report}
    rows = []
    for r in roots:
        it = by.get(_norm_root(r))
        if it is None:
            continue
        rows.append({"root": r, "matched": it["matched"], "more": it["more"], "truncated": it["truncated"],
                     "refused": [(d, _why_text(w)) for d, w in it["refused"]], "problem": it["problem"]})
    return {"rows": rows, "old_probe": False}
