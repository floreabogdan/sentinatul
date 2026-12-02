"""The outbox (design §6.4): a bundle Sentinel could not take (no answer, 429, 5xx) waits in
state/outbox/<kind>.tar.gz (newest wins) and is sent again by the poll step `outbox`, one file per
RETRY_AFTER; too old ones are dropped. pre_upload slims an inventory: big files Sentinel already holds
byte for byte (POST PLAN_PATH) go as manifest entries marked "reuse"."""
from __future__ import annotations

import fcntl
import io
import json
import os
import re
import stat
import tarfile
import time
from pathlib import Path

from . import legacy, live, statefiles

RETRY_AFTER = 300
MAX_AGE = {"audit": 6 * 3600, "inventory": 26 * 3600}
SPOOL_CODES = frozenset([0, 429] + list(range(500, 600)))
DROP_CODES = (400, 401, 403, 409, 413)
REUSE_MIN = 64 << 10
REUSE_PREFIXES = ("images/", "projects/", "host/")
PLAN_PATH = "/api/probe/v1/upload/plan"
PLAN_MAX = 5000
REUSE_KEEP = 5000
ORDER = ("audit", "inventory")
RE_BUNDLE = re.compile(r"^.+-(audit|inventory)-\d{8}T\d{6}Z\.tar\.gz$")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")


def kind_of(tar_path) -> str | None:
    m = RE_BUNDLE.match(Path(tar_path).name)
    return m.group(1) if m else None


def _box(state) -> Path:
    return Path(state) / "outbox"


def _regular(p: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(p).st_mode)
    except OSError:
        return False


def spool(cfg, tar_path, code) -> None:
    kind, tar_path = kind_of(tar_path), Path(tar_path)
    if kind is None or code not in SPOOL_CODES or not _regular(tar_path):
        return
    box = _box(legacy.STATE)
    box.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.replace(tar_path, box / f"{kind}.tar.gz")
    limit = int((cfg or {}).get("max_upload_mb") or 0) << 20
    spooled = [box / f"{k}.tar.gz" for k in ORDER if _regular(box / f"{k}.tar.gz")]
    if limit and len(spooled) > 1 and sum(p.stat().st_size for p in spooled) > limit:
        min(spooled, key=lambda p: p.stat().st_mtime).unlink(missing_ok=True)


def step(cfg, state, result) -> None:
    state = Path(state)
    box = _box(state)
    if not box.is_dir():
        return
    with legacy.lock_file(state / "lock") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return                                     # a collect is running: it may be writing here
        now = time.time()
        waiting = []
        for kind in ORDER:
            p = box / f"{kind}.tar.gz"
            if not _regular(p):
                continue
            if now - p.stat().st_mtime > MAX_AGE[kind]:
                p.unlink(missing_ok=True)
            else:
                waiting.append((kind, p))
        if not waiting:
            return
        tried = box / ".tried"
        try:
            if now - os.lstat(tried).st_mtime < RETRY_AFTER:
                return
        except OSError:
            pass
        tried.touch()
        os.utime(tried, (now, now))
        kind, path = waiting[0]
        try:
            code = legacy.upload(cfg, path, sleep=lambda s: None)
        except Exception as e:  # noqa: BLE001 - kept for the next try
            legacy.log(f"outbox: {kind}: {type(e).__name__}: {e}")
            return
        if code == 200:
            path.unlink(missing_ok=True)
            if kind == "inventory":
                (state / "last-inventory").touch()
        elif code in DROP_CODES:
            path.unlink(missing_ok=True)


def drop_all(state) -> None:
    box = _box(state)
    try:
        names = os.listdir(box)
    except OSError:
        return
    for n in names:
        p = box / n
        if _regular(p):
            p.unlink(missing_ok=True)


def _manifest(t: tarfile.TarFile) -> dict:
    m = t.getmember("manifest.json")
    if not m.isfile() or m.size > 64 << 20:
        raise ValueError("bad manifest.json")
    doc = json.loads(t.extractfile(m).read())
    if not isinstance(doc, dict) or not isinstance(doc.get("files"), list):
        raise ValueError("bad manifest.json")
    return doc


def _candidates(doc: dict) -> list:
    out = []
    for f in doc["files"]:
        if (isinstance(f, dict) and isinstance(f.get("path"), str) and f["path"].startswith(REUSE_PREFIXES)
                and isinstance(f.get("size"), int) and f["size"] >= REUSE_MIN
                and isinstance(f.get("sha256"), str) and RE_SHA.match(f["sha256"])):
            out.append(f)
            if len(out) == PLAN_MAX:
                break
    return out


def _ask(cfg, cands: list) -> set:
    body = json.dumps({"files": [{"name": f["path"], "size": f["size"], "sha256": f["sha256"]} for f in cands]})
    got = legacy._http_raw(cfg, PLAN_PATH, body.encode(), headers={"Content-Type": "application/json"},
                           limit=1 << 20, timeout=30)
    if int(got[0]) != 200:
        return set()
    have = json.loads(got[-1] if isinstance(got[-1], (bytes, str)) else b"").get("have")
    return {h for h in have if isinstance(h, str) and RE_SHA.match(h)} if isinstance(have, list) else set()


def _remember(shas) -> None:
    old = statefiles.read_json(legacy.STATE, "reuse.json", {})
    old = old if isinstance(old, dict) else {}
    now = int(time.time())
    old.update({s: now for s in shas})
    keep = sorted(old.items(), key=lambda kv: kv[1] if isinstance(kv[1], int) else 0)[-REUSE_KEEP:]
    statefiles.write_json(legacy.STATE, "reuse.json", dict(keep))


def pre_upload(cfg, tar_path):
    tar_path = Path(tar_path)
    if kind_of(tar_path) != "inventory":
        return tar_path
    slim = tar_path.with_name(tar_path.name[:-len(".tar.gz")] + ".slim.tar.gz")
    try:
        with tarfile.open(tar_path, mode="r:gz") as t:
            doc = _manifest(t)
            cands = _candidates(doc)
            if not cands:
                return tar_path
            have = _ask(cfg, cands)
            skip = {f["path"] for f in cands if f["sha256"] in have}
            if not skip:
                return tar_path
            for f in doc["files"]:
                if isinstance(f, dict) and f.get("path") in skip:
                    f["reuse"] = True
            man = json.dumps(doc, indent=1).encode()
            with tarfile.open(slim, mode="w:gz") as out:
                for m in t:
                    if m.name in skip:
                        continue
                    if m.name == "manifest.json":
                        ti = tarfile.TarInfo("manifest.json")
                        ti.size, ti.mode, ti.mtime, ti.uid, ti.gid = len(man), m.mode, m.mtime, m.uid, m.gid
                        ti.uname, ti.gname = m.uname, m.gname
                        out.addfile(ti, io.BytesIO(man))
                    elif m.isfile():
                        out.addfile(m, t.extractfile(m))
                    elif m.isdir():
                        out.addfile(m)
        _remember({f["sha256"] for f in cands if f["path"] in skip})
        return slim
    except Exception as e:  # noqa: BLE001 - the full tar is always a valid upload
        slim.unlink(missing_ok=True)
        legacy.log(f"reuse: {type(e).__name__}: {e}")
        return tar_path


live.register_step("outbox", step)
live.ON_DECOMMISSION.append(drop_all)
