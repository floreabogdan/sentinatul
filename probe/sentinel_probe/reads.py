"""Reads (probe 2.0, design §6.1, plan 05): read-only asks Sentinel hands out in the poll answer (`reads`).
Each item is checked here first (shape, id, kind enabled in config.json, not answered before, not expired,
root-only kinds), its id is written to reads-done.json BEFORE the part runs (a crash never runs it twice),
then the read part (kit.read_kind) runs and its answer is posted gzipped to /api/probe/v1/reads/<id>.
A refusal is answered too, so Sentinel shows why; an item without a usable id is only logged."""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import re
from pathlib import Path
from typing import Optional

from . import config2, kit, legacy, live, statefiles

READ_KINDS = ("tail", "datastore", "collect")
ROOT_ONLY = ("tail", "datastore")
ITEM_KEYS = frozenset({"id", "kind", "params", "by", "expires_at"})
MAX_AHEAD = 660                     # expires_at at most 10 min (+60 s clock skew) ahead
DONE_KEEP = 86400                   # reads-done.json keeps ids for 24 h
MAX_GZ = 1 << 20
ERROR_MAX = 300
DONE_FILE = "reads-done.json"
RE_EXPIRES = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _utc(now) -> dt.datetime:
    if now is None:
        return dt.datetime.now(dt.timezone.utc)
    return now if now.tzinfo else now.replace(tzinfo=dt.timezone.utc)


def _when(text) -> Optional[dt.datetime]:
    if not isinstance(text, str) or not RE_EXPIRES.match(text):
        return None
    try:
        return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def check_read(item, cfg: dict, done: dict, now: dt.datetime, root: bool) -> Optional[str]:
    """The refusal text for one poll item, or None when it may run."""
    if not isinstance(item, dict) or set(item) != ITEM_KEYS:
        return "bad item"
    rid = item["id"]
    if not isinstance(rid, str) or not legacy.RE_REQ_ID.match(rid):
        return "bad id"
    kind = item["kind"]
    if not isinstance(kind, str) or kind not in READ_KINDS:
        return "unknown kind"
    if kind not in (config2.value(cfg or {}, "reads", root) or []):
        return "kind not enabled in config.json"
    if rid in (done or {}):
        return "already answered"
    exp = _when(item["expires_at"])
    now = _utc(now)
    if exp is None or exp < now or (exp - now).total_seconds() > MAX_AHEAD:
        return "expired"
    if not root and kind in ROOT_ONLY:
        return "plain-user mode"
    if not isinstance(item["params"], dict):
        return "bad params"
    return None


def _cut(text: str) -> str:
    return legacy.redact(str(text))[:ERROR_MAX]


def answer_doc(ok: bool, error: str = "", data: Optional[dict] = None) -> bytes:
    """The gzip of {"ok", "error", "data"} Sentinel expects."""
    doc = {"ok": bool(ok), "error": _cut(error) if error else "", "data": data if data is not None else {}}
    return gzip.compress(json.dumps(doc, separators=(",", ":")).encode(), mtime=0)


def send(cfg: dict, rid: str, body: bytes, http=None) -> int:
    """POST the gzipped answer to /api/probe/v1/reads/<rid>; the HTTP status (0: no answer)."""
    path = "/api/probe/v1/reads/" + rid
    headers = {"Authorization": "Bearer %s" % cfg.get("token", ""),
               "User-Agent": "sentinel-probe/%s" % legacy.PROBE_VERSION,
               "Content-Type": "application/json", "Content-Encoding": "gzip"}
    if http is not None:
        return int(http("POST", path, body, headers)[0] or 0)
    try:              # the same POST as the beat (legacy._http_raw: no redirect, SSL_CERT_FILE, https only)
        return int(legacy._http_raw(cfg, path, body, headers={"Content-Type": "application/json",
                                                              "Content-Encoding": "gzip"},
                                    limit=1 << 16, timeout=30)[0] or 0)
    except (legacy.ProbeError, ValueError):
        return 0


def _prune(done: dict, now: dt.datetime) -> dict:
    keep = {}
    for rid, at in (done or {}).items():
        try:
            t = dt.datetime.fromisoformat(str(at))
        except ValueError:
            continue
        t = t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
        if (now - t).total_seconds() < DONE_KEEP:
            keep[rid] = at
    return keep


def _run(cfg: dict, state: Path, part, params: dict) -> bytes:
    ctx = kit.make_ctx("read", cfg, None, state, "collect", legacy)
    budget = min(part.budget, kit.left(ctx))
    try:
        with kit._running(part, budget, ctx.mode):
            data = part.fn(ctx, params)
    except kit.Refused as e:
        return answer_doc(False, str(e) or "refused by the probe")
    except Exception as e:  # noqa: BLE001 - a read part never stops the poll
        legacy.log("reads: %s: %s: %s" % (part.name, type(e).__name__, _cut(e)))
        return answer_doc(False, "error: " + type(e).__name__)
    if not isinstance(data, dict):
        return answer_doc(False, "error: the read gave no answer")
    body = answer_doc(True, "", data)
    return body if len(body) <= MAX_GZ else answer_doc(False, "answer too large")


def answer_all(cfg: dict, state: Path, items: list, root: bool, now=None, http=None) -> int:
    """Check, run and answer every read of one poll answer; the number of answers Sentinel took (200)."""
    now = _utc(now)
    done = statefiles.read_json(state, DONE_FILE, {})
    done = _prune(done if isinstance(done, dict) else {}, now)
    took = 0
    for item in items if isinstance(items, list) else []:
        try:
            why = check_read(item, cfg, done, now, root)
            if why in ("bad item", "bad id"):
                legacy.log("reads: item dropped: %s" % why)
                continue
            rid = item["id"]
            if why is not None:
                body = answer_doc(False, "refused by the probe: " + why)
            else:
                part = kit.registry()["reads"].get(item["kind"])
                done[rid] = now.isoformat(timespec="seconds")
                statefiles.write_json(state, DONE_FILE, done)          # before the run: never twice
                if part is None:
                    body = answer_doc(False, "refused by the probe: this probe has no %s read" % item["kind"])
                else:
                    body = _run(cfg, state, part, item["params"])
            if send(cfg, rid, body, http) == 200:
                took += 1
        except Exception as e:  # noqa: BLE001 - one bad item never stops the others
            legacy.log("reads: %s: %s" % (type(e).__name__, _cut(e)))
    return took


COLLECT_KINDS = ("audit", "inventory")
COLLECT_GAP = 600                   # one collect from a read per 10 min, whatever Sentinel asks
WANT_FILE = "collect-want"


@kit.read_kind("collect", word="reads", budget=5.0)
def collect(ctx, params) -> dict:
    """Only marks the wish: the collect runs after the poll (an inventory outlives the answer window)."""
    if not isinstance(params, dict) or set(params) != {"kind"} or not isinstance(params["kind"], str) \
            or params["kind"] not in COLLECT_KINDS:
        raise kit.Refused("bad params")
    legacy._put(Path(ctx.state) / WANT_FILE, params["kind"].encode(), 0o600)
    return {"started": True}


def run_wanted(cfg: dict, state: Path, now=None) -> Optional[int]:
    """The collect a read asked for, at most one per COLLECT_GAP; its exit code, or None when none ran."""
    path = Path(state) / WANT_FILE
    raw = legacy._small(path, 64)
    if raw is None and not path.exists():
        return None
    try:
        os.unlink(path)
    except OSError:
        pass
    kind = (raw or b"").decode("utf-8", "replace").strip()
    if kind not in COLLECT_KINDS:
        return None
    if not legacy.poll_due(Path(state), "collect-at", COLLECT_GAP, now):
        legacy.log("collect: skipped, the last one was less than 10 minutes ago")
        return None
    return legacy.collect(argparse.Namespace(config=live.CONFIG["path"] or legacy.DEFAULT_CONFIG, kind=kind,
                                             dry_run=False, out=None))


def status_extra(out: dict, cfg: dict, state: Path) -> None:
    """The status words of reads: `reads` always, `again` for a root probe; the enabled kinds and the mode."""
    root = kit.probe_mode(legacy) == "root"
    cmds = out.setdefault("commands", [])
    for word in ("reads", "again") if root else ("reads",):
        if word not in cmds:          # before "meta", which the status keeps last (plan 01)
            cmds.insert(cmds.index("meta") if "meta" in cmds else len(cmds), word)
    out["reads"] = list(config2.value(cfg or {}, "reads", root) or [])
    out.setdefault("mode", "root" if root else "user")


def step(cfg: dict, state: Path, result: dict) -> None:
    answer_all(cfg, state, result.get("reads") or [], kit.probe_mode(legacy) == "root")


live.register_step("reads", step)
