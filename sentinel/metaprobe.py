"""The handler of `meta/probe.json` (probe 2.0 §5.1): what the probe says about itself, bounded, in kv probe_meta:<slug>."""
from __future__ import annotations

import json
import math
from pathlib import Path

from . import db, meta
from .meta import i, lst, name, s

MEMBER = "meta/probe.json"
MAX = 256 << 10
GROUPS = ("collector", "beat", "read", "action")
STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "needs-root", "partial")
NOT_RUN = "not run"
READS = ("tail", "datastore", "collect")


def _secs(v, default):
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
        return round(min(max(float(v), 0.0), 3600.0), 1)
    return default


def _rows(v, n: int) -> list[dict]:
    return [r for r in lst(v, n) if isinstance(r, dict)]


def _names(v, n: int) -> list[str]:
    out = []
    for x in lst(v, n):
        if (x := name(x)) and x not in out:
            out.append(x)
    return out


def _status(v) -> str:
    """A part status of meta/probe.json; "" is what the probe writes for a part that did not run in this bundle
    (actions, beat and read parts, dict-match without a dictionary): NOT_RUN, not an error (plan 11 Task 8)."""
    if v == "":
        return NOT_RUN
    return v if v in STATUSES else "error"


def clean(doc: dict) -> dict:
    parts = []
    for r in _rows(doc.get("parts"), 200):
        if not name(r.get("name")) or r.get("group") not in GROUPS:
            continue
        parts.append({"name": r["name"], "group": r["group"], "on": r.get("on") is True,
                      "status": _status(r.get("status")),
                      "seconds": _secs(r.get("seconds"), 0.0)})
    recipes = [{"name": r["name"], "label": s(r.get("label"), 128), "project": name(r.get("project"))}
               for r in _rows(doc.get("recipes"), 32) if name(r.get("name"))]
    runs = [{"kind": s(r.get("kind"), 16), "at": s(r.get("at"), 32), "seconds": _secs(r.get("seconds"), None),
             "rss_kib": i(r.get("rss_kib"), 0, 1 << 30), "bytes": i(r.get("bytes"), 0, 1 << 40),
             "error": s(r.get("error"), 300)} for r in _rows(doc.get("runs"), 20)]
    outbox = doc.get("outbox") if isinstance(doc.get("outbox"), dict) else {}
    reads = []
    for x in lst(doc.get("reads"), 16):
        if isinstance(x, str) and x in READS and x not in reads:
            reads.append(x)
    return {
        "version": s(doc.get("version"), 32),
        "seq": i(doc.get("seq"), 0, 10 ** 6),
        "mode": doc.get("mode") if doc.get("mode") in ("root", "user") else "root",
        "features": _names(doc.get("features"), 32),
        "reads": reads,
        "parts": parts,
        "recipes": recipes,
        "protected_containers": [x for x in (s(v, 128) for v in lst(doc.get("protected_containers"), 64)) if x],
        "log_sources": [{"id": name(r.get("id")), "type": s(r.get("type"), 32), "site": s(r.get("site"), 253)}
                        for r in _rows(doc.get("log_sources"), 64)],
        "runs": runs,
        "outbox": {"files": i(outbox.get("files"), 0, 10 ** 6) or 0, "bytes": i(outbox.get("bytes"), 0, 1 << 40) or 0},
        "config_problems": [x for x in (s(v, 300) for v in lst(doc.get("config_problems"), 50)) if x],
        "truncated": _names(doc.get("truncated"), 8),
    }


def handle(conn, settings, server, path: Path, name: str, collected_at: str) -> None:
    doc = meta.load_json(path, MAX)
    if not isinstance(doc, dict) or doc.get("schema") != 1 or isinstance(doc.get("schema"), bool):
        raise ValueError(f"{MEMBER}: schema 1 expected")
    db.kv_set(conn, f"probe_meta:{server['slug']}", json.dumps(dict(clean(doc), collected_at=collected_at)))


def view(conn, settings, server) -> dict | None:
    raw = db.kv_get(conn, f"probe_meta:{server['slug']}")
    try:
        v = json.loads(raw) if raw else None
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


meta.register(meta.Member(MEMBER, MAX, handle))
