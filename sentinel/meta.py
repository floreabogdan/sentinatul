"""The ingest registry of `meta/` bundle members (probe 2.0, design §8.2, ruling S8).

A module registers a Member per file (or per prefix ending in "/"); `probeapi.receive` hands the unpacked bundle to
`receive`, which runs each member's handler in its own transaction: one failing handler rolls back alone and never
undoes the audit ingest of the same upload. A member no handler claims is accepted and ignored (a newer probe's part).
Handlers write only with conn.execute / db.kv_set / hostaudit.add_event / deploys.record and never commit.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import db

DEFAULT_MAX = 256 << 10        # cap of a meta/ member no handler registered (a newer probe's part: accepted, ignored)
MAX_DEPTH = 12
ERRORS_KEEP = 50
RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

log = logging.getLogger("sentinel.meta")


@dataclass(frozen=True)
class Member:
    name: str                  # exact member name ("meta/probe.json") or a prefix ending in "/" ("meta/docs/")
    max_bytes: int
    handler: Callable          # handler(conn, settings, server, path: Path, name: str, collected_at: str) -> None


_MEMBERS: dict[str, Member] = {}


def register(member: Member) -> None:
    if not member.name.startswith("meta/") or member.name == "meta/":
        raise ValueError(f"meta member {member.name!r} is not under meta/")
    if member.name in _MEMBERS:
        raise ValueError(f"meta member {member.name!r} registered twice")
    _MEMBERS[member.name] = member


def caps() -> dict[str, int]:
    return {m.name: m.max_bytes for m in _MEMBERS.values()}


def _member(name: str) -> Member | None:
    """The exact registration first, then the longest registered prefix."""
    if name in _MEMBERS and not name.endswith("/"):
        return _MEMBERS[name]
    best = None
    for m in _MEMBERS.values():
        if m.name.endswith("/") and name.startswith(m.name) and (best is None or len(m.name) > len(best.name)):
            best = m
    return best


def cap_for(name: str) -> int:
    m = _member(name)
    return m.max_bytes if m else DEFAULT_MAX


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def receive(conn, settings, server, unpacked: Path, manifest: dict) -> dict[str, str]:
    """Run the handler of every meta/ member of the bundle; {name: "ok" | "no handler" | error text}. Never raises."""
    result: dict[str, str] = {}
    try:
        if not isinstance(manifest, dict):
            manifest = {}
        ident = manifest.get("identity")
        at = ident.get("collected_at") if isinstance(ident, dict) else None
        collected_at = at if isinstance(at, str) and at else _now()
        files = manifest.get("files") or []
        names = []
        for f in files if isinstance(files, list) else []:
            p = f.get("path") if isinstance(f, dict) else None
            if isinstance(p, str) and p.startswith("meta/") and ".." not in Path(p).parts and p not in names:
                names.append(p)
        key = f"meta_errors:{server['slug']}"
        db.kv_set(conn, key, "[]")
        conn.commit()                  # also commits whatever the 1.x ingest left open
        failed = []
        for n in names:
            m = _member(n)
            if m is None:
                result[n] = "no handler"
                continue
            path = Path(unpacked) / n
            if path.is_symlink() or not path.is_file():
                continue
            try:
                m.handler(conn, settings, server, path, n, collected_at)
                conn.commit()
                result[n] = "ok"
            except Exception as e:
                conn.rollback()
                result[n] = f"{type(e).__name__}: {e}"[:300]
                failed.append({"member": n, "msg": result[n]})
                log.warning("meta handler %s failed for %s: %s", n, server["slug"], result[n])
        if failed:
            try:
                errs = json.loads(db.kv_get(conn, key, "[]") or "[]")
            except ValueError:
                errs = []
            errs = (errs if isinstance(errs, list) else []) + failed
            db.kv_set(conn, key, json.dumps(errs[-ERRORS_KEEP:]))
            conn.commit()
    except Exception:
        log.exception("meta.receive failed")
    return result


def _depth(value) -> int:
    deepest, stack = 0, [(value, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, (list, dict)):
            deepest = max(deepest, d)
            if deepest > MAX_DEPTH:
                return deepest
            stack.extend((c, d + 1) for c in (v.values() if isinstance(v, dict) else v))
    return deepest


def load_json(path: Path, max_bytes: int) -> object:
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{path.name} over {max_bytes} bytes")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError(f"{path.name}: {e}") from None
    if _depth(value) > MAX_DEPTH:
        raise ValueError(f"{path.name}: nested deeper than {MAX_DEPTH}")
    return value


def s(v, n: int) -> str:
    """v when a str of at most n characters (control characters removed), else ""."""
    if not isinstance(v, str) or len(v) > n:
        return ""
    return "".join(ch for ch in v if unicodedata.category(ch) != "Cc")


def i(v, lo: int, hi: int) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def lst(v, n: int) -> list:
    return v[:n] if isinstance(v, list) else []


def name(v) -> str:
    return v if isinstance(v, str) and RE_NAME.match(v) else ""
