"""The beat (design §6.3): every BEAT_DUE seconds, after a poll Sentinel answered, one gzip JSON body of the
beat parts goes to PATH. Never spooled: a failed beat keeps the cursors and is tried again after BEAT_RETRY."""
from __future__ import annotations

import gzip
import json
import os
import resource
import time
from pathlib import Path

from . import kit, legacy, live, livecfg, statefiles

BEAT_DUE = 240
BEAT_RETRY = 120
BEAT_BUDGET = 25.0
BEAT_MAX = 256 << 10
BEAT_ORDER = ("dockerevents", "stats", "sites")
USER_PARTS = ("sites",)
PATH = "/api/probe/v1/beat"
_KEEP = {"_cursor": "cursor", "_site_pos": "site_pos", "_stats_pos": "stats_pos"}
_CUT = ("containers", "events", "sites")


def _state(state) -> dict:
    v = statefiles.read_json(state, "beat.json", {})
    return v if isinstance(v, dict) else {}


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def due(state, now) -> bool:
    st = _state(state)
    at, tried = _num(st.get("at")), _num(st.get("tried"))
    return (at is None or now - at >= BEAT_DUE) and (tried is None or now - tried >= BEAT_RETRY)


def _last(state) -> dict:
    rows = statefiles.read_json(state, "runs.json", [])
    out: dict = {}
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("kind") in ("audit", "inventory"):
            out[r["kind"]] = {"at": r.get("at"), "seconds": r.get("seconds"), "error": r.get("error") or ""}
    return out


def _meminfo() -> dict:
    out = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            if k in ("MemTotal", "MemAvailable"):
                out[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return out


def _host() -> dict:
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = []
    mem = _meminfo()
    disks = []
    for mount in ("/", "/var/lib/docker"):
        if mount != "/" and not os.path.isdir(mount):
            continue
        try:
            s = os.statvfs(mount)
        except OSError:
            continue
        if s.f_blocks:
            disks.append({"mount": mount, "used_pct": int(round(100 * (s.f_blocks - s.f_bfree) / s.f_blocks))})
    return {"load": load, "mem_total": mem.get("MemTotal"), "mem_avail": mem.get("MemAvailable"), "disks": disks}


def _fit(doc: dict) -> None:
    for key in _CUT:
        while isinstance(doc.get(key), list) and doc[key] and len(json.dumps(doc)) > BEAT_MAX:
            doc[key] = doc[key][:len(doc[key]) // 2]
            if key == "events":
                doc["events_truncated"] = True


def body(cfg, state, root, now) -> dict:
    """The beat body; the parts' `_` keys (cursors) stay in it until step() takes them out."""
    doc = {"schema": 1, "at": int(now),
           "probe": {"version": legacy.PROBE_VERSION, "seq": legacy.running_seq(),
                     "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                     "outbox": statefiles.outbox_size(state), "last": _last(state),
                     "beat_seconds": _num(_state(state).get("seconds"))},
           "host": _host()}
    ctx = kit.make_ctx("beat", cfg, state, state, "collect", legacy)
    ctx.deadline = time.monotonic() + BEAT_BUDGET
    ctx.share["beat_state"] = _state(state)
    parts = kit.registry()["beat"]
    for name in BEAT_ORDER if root else USER_PARTS:
        part = parts.get(name)
        if part is None:
            continue
        got = kit.run_part(ctx, part)
        if isinstance(got, dict):
            doc.update(got)
    _fit(doc)
    return doc


def send(cfg, doc) -> int:
    try:
        data = gzip.compress(json.dumps(doc, separators=(",", ":")).encode())
        got = legacy._http_raw(cfg, PATH, data, headers={"Content-Type": "application/json",
                                                         "Content-Encoding": "gzip"}, limit=4096, timeout=20)
        return int(got[0])
    except Exception:  # noqa: BLE001 - a failed beat is tried again later
        return 0


def step(cfg, state, result) -> None:
    root = kit.probe_mode(legacy) == "root"
    now = time.time()
    if not livecfg.beat_on(cfg, root) or not due(state, now):
        return
    t0 = time.monotonic()
    doc = body(cfg, state, root, now)
    keep = {_KEEP[k]: doc.pop(k) for k in list(doc) if k in _KEEP}
    for k in [k for k in doc if k.startswith("_")]:
        doc.pop(k)
    code = send(cfg, doc)
    old = _state(state)
    new = {k: old[k] for k in ("at", "cursor", "site_pos", "stats_pos", "seconds") if k in old}
    if code == 200:
        new.update(keep, at=int(now), seconds=round(time.monotonic() - t0, 3))
    new["tried"] = int(now)
    statefiles.write_json(state, "beat.json", new)


def add_word(out, cfg, state) -> None:
    cmds = out.get("commands")
    if isinstance(cmds, list) and "beat" not in cmds and livecfg.beat_on(cfg or {}, kit.probe_mode(legacy) == "root"):
        cmds.append("beat")


live.register_step("beat", step)
