"""The approved dictionary (probe 2.0, plan 09, design §6.5): after a poll whose answer carried X-Probe-Dict, the
probe downloads GET /api/probe/v1/dict when its copy is missing, of another version or older than MAX_AGE, and
keeps it in state/dict.json (0600). Every value is checked again here with pinned copies of Sentinel's rules; the
values are literals, never compiled. A bad answer keeps the old file; this step never raises."""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from . import config2, kit, legacy, live, statefiles

PATH = "/api/probe/v1/dict"
MAX_BYTES = 1 << 20
MAX_AGE = 6 * 3600
MAX_DOMAINS, MAX_PATHS, MAX_SMALL = 20000, 5000, 5000          # MAX_SMALL: gtm and emails
RE_VALUE = re.compile(r"^[a-z0-9._~/%+=&?:@,;!*$()\[\]_-]{3,200}$")       # pinned copies of Sentinel's rules
RE_HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
RE_GTM = re.compile(r"^GTM-[A-Z0-9]{4,10}$")
RE_EMAIL = re.compile(r"^[a-z0-9._%+-]{1,64}@(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_http = None                                  # tests replace it; None = legacy._http

_LISTS = (("domains", RE_HOST, MAX_DOMAINS), ("gtm", RE_GTM, MAX_SMALL), ("emails", RE_EMAIL, MAX_SMALL),
          ("paths", RE_VALUE, MAX_PATHS))


def clean(doc):
    """The download, checked: {"version": int, "domains", "gtm", "emails", "paths": sorted distinct lists}."""
    if not isinstance(doc, dict):
        return None
    v = doc.get("version")
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        return None
    out = {"version": v}
    for name, rx, cap in _LISTS:
        got = doc.get(name)
        if not isinstance(got, list):
            got = []
        keep = []
        for item in got:
            if isinstance(item, str) and len(item) <= 320 and rx.fullmatch(item):
                keep.append(item)
                if len(keep) >= cap:
                    break
        out[name] = sorted(set(keep))
    return out


def load(state: Path) -> dict:
    doc = clean(statefiles.read_json(state, "dict.json", {}))
    if doc is None:
        return {"version": 0, "domains": set(), "gtm": set(), "emails": set(), "paths": set()}
    return {"version": doc["version"], "domains": set(doc["domains"]), "gtm": set(doc["gtm"]),
            "emails": set(doc["emails"]), "paths": set(doc["paths"])}


def due(state: Path, want, now: float) -> bool:
    if want is None:
        return False
    path = Path(state) / "dict.json"
    try:
        st = path.stat()
    except OSError:
        return True
    doc = clean(statefiles.read_json(state, "dict.json", {}))
    try:
        wanted = int(want)
    except (TypeError, ValueError):
        return False
    return doc is None or doc["version"] != wanted or now - st.st_mtime > MAX_AGE


def _on(cfg: dict) -> bool:
    return bool(config2.value(cfg or {}, "dict", kit.probe_mode(legacy) == "root"))


def step(cfg: dict, state: Path, result: dict) -> None:
    try:
        if not _on(cfg) or not due(state, (result or {}).get("dict"), time.time()):
            return
        headers = {}
        etag = legacy._small(Path(state) / "dict.etag", 64) if (Path(state) / "dict.etag").is_file() else None
        if etag:
            headers["If-None-Match"] = etag.decode("ascii", "replace").strip()
        http = _http or legacy._http
        code, body, _ = http(cfg, "GET", PATH, headers=headers, limit=MAX_BYTES, timeout=30)
        if code == 200:
            try:
                doc = clean(json.loads(body))
            except ValueError:
                doc = None
            if doc is None:
                legacy.log("dict: bad answer")
                return
            statefiles.write_json(state, "dict.json", doc)
            legacy._put(Path(state) / "dict.etag", ('"%d"' % doc["version"]).encode())
            legacy.log("dict: version %d (%d domains, %d paths)" % (doc["version"], len(doc["domains"]),
                                                                    len(doc["paths"])))
        elif code == 304:
            os.utime(Path(state) / "dict.json")
        else:
            legacy.log("dict: HTTP %s" % (code,))
    except Exception as e:  # noqa: BLE001 - the dictionary never breaks the poll
        legacy.log("dict: %s: %s" % (type(e).__name__, e))


def status_extra(out: dict, cfg: dict, state: Path) -> None:
    cmds = out.setdefault("commands", [])
    if _on(cfg) and isinstance(cmds, list) and "dict" not in cmds:     # before "meta", kept last (plan 01)
        cmds.insert(cmds.index("meta") if "meta" in cmds else len(cmds), "dict")


live.register_step("dict", step)
