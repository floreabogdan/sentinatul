"""Signed probe releases kept by Sentinel (spec 2026-11-24-probe-management-part5-design.md §3).

Releases come only through git: `tools/probe_release.py sign` (Alix's laptop) writes probe/releases/<seq>/
(manifest.json, manifest.sig, sentinel-probe.py), it is committed and deployed, and Sentinel imports it at
startup and on sync. Each one is checked with the same stdlib verifier the probe uses (probe/relsig.py) and
the committed probe/release-key.json; a bad one is logged and skipped. The probe checks again itself:
Sentinel cannot change a release.
"""
from __future__ import annotations

import importlib.util
import io
import json
import logging
import os
import re
import shutil
import stat
import sqlite3
import tarfile
import tempfile
from pathlib import Path

from .config import Settings
from .db import audit, kv_set, now

PROBE_DIR = Path(__file__).resolve().parent.parent / "probe"
KEY_FILE = PROBE_DIR / "release-key.json"
SOURCE_DIR = PROBE_DIR / "releases"   # in the repo and the image; written by tools/probe_release.py sign
NAMES = ("manifest.json", "manifest.sig", "sentinel-probe.py")
RE_SEQ_DIR = re.compile(r"[1-9][0-9]{0,9}")
KV_LAST_IMPORT = "probe_releases_import"

log = logging.getLogger(__name__)

_RELSIG = None


class ReleaseError(Exception):
    """A release that is refused; the message is shown to the user."""


def _relsig():
    global _RELSIG
    if _RELSIG is None:
        spec = importlib.util.spec_from_file_location("sentinel_relsig", PROBE_DIR / "relsig.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _RELSIG = mod
    return _RELSIG


def release_key() -> dict | None:
    """The public release key from probe/release-key.json; None when it is not there yet."""
    try:
        data = KEY_FILE.read_bytes()
    except FileNotFoundError:
        return None
    try:
        return _relsig().load_key(data)
    except _relsig().SigError as e:
        raise ReleaseError(f"{KEY_FILE.name}: {e}") from None


def fingerprint() -> str | None:
    """The release key id grouped by 4 hex chars ("dbb2 2f89 … 4fce") for reading; None when
    probe/release-key.json is not there. A broken key file raises ReleaseError."""
    key = release_key()
    if key is None:
        return None
    return " ".join(key["id"][i:i + 4] for i in range(0, len(key["id"]), 4))


def releases_dir(settings: Settings) -> Path:
    return settings.db_path.parent / "probe-releases"


def read_release_dir(d: Path) -> dict[str, bytes]:
    """The three files of probe/releases/<seq>/: exactly those names, regular files (no symlinks), size-capped."""
    rs = _relsig()
    limits = {"manifest.json": rs.MAX_MANIFEST, "manifest.sig": rs.SIG_LEN, "sentinel-probe.py": rs.MAX_PROBE}
    if d.is_symlink() or not d.is_dir():
        raise ReleaseError("not a directory")
    names = sorted(p.name for p in d.iterdir())
    if names != sorted(NAMES):
        raise ReleaseError(f"must hold exactly {', '.join(NAMES)} (found: {', '.join(names)[:200]})")
    files = {}
    for name in NAMES:
        st = (d / name).lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ReleaseError(f"{name} is not a regular file")
        if st.st_size > limits[name]:
            raise ReleaseError(f"{name} is larger than {limits[name]} bytes")
        files[name] = (d / name).read_bytes()
    return files


def add_files(conn: sqlite3.Connection, settings: Settings, files: dict[str, bytes], by: str, ip: str | None,
              expect_seq: int | None = None) -> int:
    """Check one release (signature, manifest, file) and store it; return its seq."""
    rs = _relsig()
    key = release_key()
    if key is None:
        raise ReleaseError("no release key configured: run `python3 tools/probe_release.py keygen` "
                           "on the laptop and commit probe/release-key.json")
    try:
        m = rs.check_release(key, files["manifest.json"], files["manifest.sig"], files["sentinel-probe.py"])
    except rs.SigError as e:
        raise ReleaseError(str(e)) from None
    if expect_seq is not None and m["seq"] != expect_seq:
        raise ReleaseError(f"the manifest says seq {m['seq']}, the directory is {expect_seq}")
    seq, version = m["seq"], m["version"]
    try:
        _store(conn, settings, files, m, by, ip)
    except sqlite3.IntegrityError:
        raise ReleaseError(f"seq {seq} or version {version} was stored by another import meanwhile: "
                           "nothing was stored by this one") from None
    except (sqlite3.Error, OSError) as e:
        raise ReleaseError(f"could not store the release ({e}): nothing was stored, try again") from None
    return seq


def _store(conn: sqlite3.Connection, settings: Settings, files: dict[str, bytes], m: dict, by: str,
           ip: str | None) -> None:
    """Row and files together or not at all: the row is inserted (not committed), the files are moved into
    place, then the commit; any failure rolls the row back and removes what this call wrote."""
    seq, version = m["seq"], m["version"]
    last = conn.execute("SELECT MAX(seq) FROM probe_releases").fetchone()[0]
    if last is not None and seq <= last:
        raise ReleaseError(f"seq {seq} is not newer than the last release (seq {last})")
    if conn.execute("SELECT 1 FROM probe_releases WHERE version = ?", (version,)).fetchone():
        raise ReleaseError(f"version {version} is already stored")
    base = releases_dir(settings)
    base.mkdir(mode=0o750, parents=True, exist_ok=True)
    final = base / str(seq)
    if final.exists():
        raise ReleaseError(f"{final} exists but is not in the table: check and remove it by hand")
    tmp = Path(tempfile.mkdtemp(prefix=f".{seq}-", dir=base))
    renamed = False
    try:
        os.chmod(tmp, 0o750)
        for name in NAMES:
            fd = os.open(tmp / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            with os.fdopen(fd, "wb") as f:
                f.write(files[name])
            os.chmod(tmp / name, 0o640)          # umask can only remove bits; make it exact
        conn.execute(
            "INSERT INTO probe_releases(seq, version, sha256, size, manifest, min_from_seq, needs_reinstall, "
            "min_python, released_at, changelog, uploaded_at, uploaded_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (seq, version, m["sha256"], m["size"], files["manifest.json"].decode("utf-8"), m["min_from_seq"],
             int(m["needs_reinstall"]), m["min_python"], m["released_at"], m["changelog"], now(), by))
        os.rename(tmp, final)                    # fails on a non-empty dir: another upload's files stay
        renamed = True
        audit(conn, by, ip, "probe release added", f"{version} (seq {seq}) sha256 {m['sha256'][:12]}")   # commits
    except BaseException:
        conn.rollback()
        shutil.rmtree(final if renamed else tmp, ignore_errors=True)
        raise


def import_releases(conn: sqlite3.Connection, settings: Settings, src: Path | None = None) -> dict:
    """Import every new probe/releases/<seq>/ in seq order. Already imported with the same bytes: nothing.
    Same seq with other bytes: refused and logged as an error (the stored release is never replaced).
    Invalid: logged and skipped. Returns {"imported": [...], "unchanged": [...], "refused": [[name, why]]}."""
    src = SOURCE_DIR if src is None else src
    res: dict = {"imported": [], "unchanged": [], "refused": []}
    entries = sorted(src.iterdir(), key=lambda p: (len(p.name), p.name)) if src.is_dir() else []
    for d in entries:
        if not d.is_dir() or d.name.startswith("."):
            continue                                       # README.md, editor files, an interrupted sign
        try:
            if not RE_SEQ_DIR.fullmatch(d.name):
                raise ReleaseError("the directory name must be the seq")
            seq = int(d.name)
            files = read_release_dir(d)
            known = get(conn, seq)
            if known is not None:
                try:
                    same = all(file_path(settings, seq, n).read_bytes() == files[n] for n in NAMES)
                except OSError:
                    same = False
                if not same:
                    raise ReleaseError(f"seq {seq} ({known['version']}) is already imported with other bytes: "
                                       "the stored release is kept; a signed release must never change")
                res["unchanged"].append(seq)
                continue
            add_files(conn, settings, files, "git", None, expect_seq=seq)
            res["imported"].append(seq)
            log.info("probe release seq %s imported from %s", seq, d)
        except (ReleaseError, OSError) as e:
            res["refused"].append([d.name, str(e)])
            log.error("probe release %s refused: %s", d, e)
        except Exception as e:    # one odd entry must not stop the others or the recorded result
            res["refused"].append([d.name, f"unexpected {type(e).__name__}: {e}"])
            log.exception("probe release %s refused (unexpected error)", d)
    try:
        kv_set(conn, KV_LAST_IMPORT, json.dumps(dict(res, at=now())))
        conn.commit()
    except sqlite3.Error as e:
        log.error("probe releases: could not record the import result: %s", e)
    return res


def import_safely(conn: sqlite3.Connection, settings: Settings) -> dict | None:
    """import_releases for startup and sync: never raises, never blocks them."""
    try:
        return import_releases(conn, settings)
    except Exception:
        log.exception("probe releases: import failed")
        return None


def last_import(conn: sqlite3.Connection) -> dict | None:
    row = conn.execute("SELECT v FROM kv WHERE k = ?", (KV_LAST_IMPORT,)).fetchone()
    try:
        return json.loads(row["v"]) if row else None
    except ValueError:
        return None


def listing(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT r.*, (SELECT COUNT(*) FROM servers s WHERE s.probe_sha256 = r.sha256) AS servers_on "
        "FROM probe_releases r ORDER BY r.seq DESC").fetchall()


def get(conn: sqlite3.Connection, seq: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM probe_releases WHERE seq = ?", (seq,)).fetchone()


def yank(conn: sqlite3.Connection, seq: int, by: str, ip: str | None) -> bool:
    """Mark a release as withdrawn: servers are no longer offered it, and its open "Update now" requests are
    closed now (same transaction), not at the probe's next poll. Returns False, changing nothing, when it is
    already yanked (also when a parallel yank won: the UPDATE only takes a release that is not yanked)."""
    r = get(conn, seq)
    if r is None:
        raise ReleaseError(f"no release with seq {seq}")
    try:
        at = now()
        cur = conn.execute("UPDATE probe_releases SET yanked_at = ?, yanked_by = ? WHERE seq = ?"
                           " AND yanked_at IS NULL", (at, by, seq))
        if cur.rowcount != 1:
            conn.rollback()
            return False
        closed = conn.execute("UPDATE probe_update_requests SET closed_at = ?, result = ? WHERE seq = ?"
                              " AND closed_at IS NULL", (at, f"{r['version']} was yanked", seq)).rowcount
        detail = f"{r['version']} (seq {seq})" + (f", {closed} open update request(s) closed" if closed else "")
        audit(conn, by, ip, "probe release yanked", detail)                # commits all of it
    except BaseException:
        conn.rollback()
        raise
    return True


def restore(conn: sqlite3.Connection, seq: int, by: str, ip: str | None) -> bool:
    """Undo a yank: the release can be offered again at once (offers, the canary gate and the install bundle
    read yanked_at on every request; nothing else keeps the yank). Update requests the yank closed stay closed;
    earlier canary confirmations and rollbacks still count. Returns False, changing nothing, when the release
    is not yanked (also when a parallel restore won: the UPDATE only takes the yank it read)."""
    r = get(conn, seq)
    if r is None:
        raise ReleaseError(f"no release with seq {seq}")
    if not r["yanked_at"]:
        return False
    try:
        cur = conn.execute("UPDATE probe_releases SET yanked_at = NULL, yanked_by = NULL WHERE seq = ?"
                           " AND yanked_at = ?", (seq, r["yanked_at"]))
        if cur.rowcount != 1:
            conn.rollback()
            return False
        audit(conn, by, ip, "probe release restored",
              f"{r['version']} (seq {seq}), yanked {r['yanked_at'][:16]} by {r['yanked_by'] or '?'}")   # commits
    except BaseException:
        conn.rollback()
        raise
    return True


INSTALL_FILES = ("sentinel-probe-updater.py", "release-key.json", "install.sh")   # from the image, next to the release


def install_tar(settings: Settings, seq: int) -> bytes:
    """The install bundle of the install screen (GET /probe/install-<seq>.tar): the release's three signed files
    from <data>/probe-releases/<seq>/, plus sentinel-probe-updater.py, release-key.json, install.sh and
    systemd/* shipped with this Sentinel. No config and no key: install.sh asks for the key apart. Always the
    same bytes for the same files (mtime 0, root:root, 0644 and 0755 for install.sh). ReleaseError when a
    file is missing."""
    files: list[tuple[str, bytes, int]] = []
    try:
        for name in NAMES:
            files.append((name, file_path(settings, seq, name).read_bytes(), 0o644))
        for name in INSTALL_FILES:
            files.append((name, (PROBE_DIR / name).read_bytes(), 0o755 if name == "install.sh" else 0o644))
        units = sorted(p for p in (PROBE_DIR / "systemd").iterdir() if p.is_file() and not p.is_symlink())
        for p in units:
            files.append((f"systemd/{p.name}", p.read_bytes(), 0o644))
    except OSError as e:
        raise ReleaseError(f"install bundle for seq {seq}: {e}") from None
    if not units:
        raise ReleaseError("install bundle: probe/systemd/ is empty")

    def info(name: str, mode: int, size: int = 0, kind=tarfile.REGTYPE) -> tarfile.TarInfo:
        t = tarfile.TarInfo(name)
        t.type, t.mode, t.size, t.mtime = kind, mode, size, 0
        t.uid = t.gid = 0
        t.uname = t.gname = "root"
        return t

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.addfile(info("systemd", 0o755, kind=tarfile.DIRTYPE))
        for name, data, mode in sorted(files):
            tar.addfile(info(name, mode, len(data)), io.BytesIO(data))
    return buf.getvalue()


def file_path(settings: Settings, seq: int, name: str) -> Path:
    if name not in NAMES:
        raise ReleaseError(f"not a release file: {name!r}")
    return releases_dir(settings) / str(int(seq)) / name
