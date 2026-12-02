"""Back-scan (probe 2.0, plan 09, design §12.3): when the owner approves new traffic patterns, the stored web logs
of the last 30 days are read once more for them, newest day first, at most READ_MAX decompressed bytes per run.
It answers "did this new pattern hit us before?": traffic_hits rows and the attack_hit / catch-all events of
Task 16 (same refs, never twice), nothing else. Today's file is left to the live engine. One run at a time, in a
daemon thread; ids approved meanwhile wait in kv and run next."""
from __future__ import annotations

import datetime as dt
import gzip
import json
import logging
import threading
import zlib
from pathlib import Path
from typing import Iterator

from . import db, remotelogs, servers, traffic
from .db import kv_get, kv_set

log = logging.getLogger(__name__)

READ_MAX = 2 << 30          # design §12.3: ≤ 2 GiB read per run (decompressed bytes, so a gzip bomb is bounded too)
DAYS = 30                   # = remotelogs.KEEP_DAYS
KV_LAST = "backscan:last"   # JSON {"ids", "started", "finished", "files", "bytes", "lines", "hits", "stopped"}
KV_PENDING = "backscan:pending"   # JSON list of pattern ids approved while a run was busy

_LOCK = threading.Lock()


def files(settings, now: dt.datetime) -> list[tuple[str, Path, str]]:
    """(slug, path, day) of the stored web logs of the last DAYS days before today, newest day first."""
    base = remotelogs.logs_dir(settings)
    today = now.astimezone(dt.timezone.utc).date()
    first = today - dt.timedelta(days=DAYS)
    out = []
    for kind in traffic.WEB_TYPES:
        for p in [*base.glob(f"*/{kind}/*.log"), *base.glob(f"*/{kind}/archive/*.gz")]:
            m = remotelogs.RE_DAY_FILE.match(p.name)
            if not m:
                continue                                  # late-line chunks <name>.<ts>.gz have no day
            try:
                day = dt.date.fromisoformat(m["day"])
            except ValueError:
                continue
            if not first <= day < today:
                continue
            slug = (p.parent.parent if p.parent.name == "archive" else p.parent).parent.name
            out.append((slug, p, day.isoformat()))
    out.sort(key=lambda x: (x[2], x[0], str(x[1])), reverse=True)
    return out


def lines_of(path: Path, budget: list[int]) -> Iterator[str]:
    """Complete lines of a plain or .gz file, each at most MAX_LINE; a longer piece is dropped with the rest of its
    line. Every piece read is taken from budget[0]; stops when it is used up."""
    opener = gzip.open if path.name.endswith(".gz") else open
    with opener(path, "rb") as f:
        skipping = False
        while budget[0] > 0:
            piece = f.readline(traffic.MAX_LINE + 1)
            if not piece:
                return
            budget[0] -= len(piece)
            if not piece.endswith(b"\n"):
                skipping = True                           # too long (or the last piece with no end): dropped
                continue
            if skipping:
                skipping = False                          # the end of a dropped line
                continue
            yield piece.decode("utf-8", "replace").rstrip("\r\n")


def scan(settings, conn, ids: list[int], started: dt.datetime, read_max: int = READ_MAX) -> dict:
    out = {"files": 0, "bytes": 0, "lines": 0, "hits": 0, "errors": 0, "stopped": ""}
    q = ",".join("?" * len(ids)) or "NULL"
    rows = [dict(r) for r in conn.execute(
        f"SELECT id, kind, value, family, severity, state, label FROM traffic_patterns WHERE state = 'approved' "
        f"AND id IN ({q})", [int(i) for i in ids])]
    m = traffic.Matcher.of(rows)
    if not rows:
        return out
    budget = [int(read_max)]
    for slug, path, day in files(settings, started):
        if budget[0] <= 0:
            out["stopped"] = "budget"
            break
        server = servers.by_slug(conn, slug)
        if server is None or servers.is_archived(server):
            continue
        sid = server["id"]
        src = traffic.source_of(conn, settings, server, path)
        scopes = None
        hits: dict = {}
        before = budget[0]
        out["files"] += 1
        try:
            for text in lines_of(path, budget):
                out["lines"] += 1
                req = traffic.parse(text, src)
                if req is None or req.ua.lower().startswith(traffic.OWN_UA):
                    continue
                found = m.match(traffic.decoded(req.path), traffic.decoded(req.query), (req.ua or "").lower())
                if not found:
                    continue
                if scopes is None:
                    scopes = traffic.hostaudit.vhost_scope(conn, sid)
                rday, klass, line = req.ts.date().isoformat(), f"{req.status // 100}xx", traffic.sample_line(req)
                for pid in sorted({int(r["id"]) for r in found}):
                    h = hits.setdefault((req.site, pid, rday, klass),
                                        {"hits": 0, "ips": set(), "project": scopes.get(req.site, "")})
                    h["hits"] += 1
                    h["ips"].add(req.ip)
                    h.update(last_ip=req.ip, last_at=req.ts.isoformat(timespec="seconds"), sample=line)
                    out["hits"] += 1
        except (OSError, EOFError, zlib.error) as e:
            out["errors"] += 1
            log.warning("backscan %s: %s: %s", path.name, type(e).__name__, e)
        out["bytes"] += before - budget[0]
        for (site, pid, rday, klass), h in hits.items():
            conn.execute(
                "INSERT INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits, ips, "
                "last_ip, last_at, sample) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(server_id, site, pattern_id, day, status_class) DO UPDATE SET hits = hits + excluded.hits, "
                "ips = ips + excluded.ips, last_ip = excluded.last_ip, last_at = excluded.last_at, "
                "sample = excluded.sample", (sid, h["project"], site, pid, rday, klass, h["hits"], len(h["ips"]),
                                             h["last_ip"], h["last_at"], h["sample"]))
        for site, rday in sorted({(site, rday) for (site, _pid, rday, _k) in hits}):
            traffic.raise_attack_hits(conn, sid, site, rday, started)
        conn.commit()
    if budget[0] <= 0:
        out["stopped"] = "budget"
    return out


def _ids_json(raw) -> list[int]:
    try:
        v = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [int(i) for i in v if isinstance(i, int)] if isinstance(v, list) else []


def _run(settings, ids: list[int]) -> None:
    try:
        conn = db.connect(settings.db_path)
        try:
            while ids:
                started = dt.datetime.now(dt.timezone.utc)
                last = {"ids": ids, "started": started.isoformat(timespec="seconds"), "finished": "", "files": 0,
                        "bytes": 0, "lines": 0, "hits": 0, "stopped": ""}
                kv_set(conn, KV_LAST, json.dumps(last))
                conn.commit()
                try:
                    res = scan(settings, conn, ids, started)
                    last.update({k: res[k] for k in ("files", "bytes", "lines", "hits", "stopped")})
                except Exception as e:  # noqa: BLE001 - logged and shown on Admin → Intel
                    conn.rollback()
                    log.exception("backscan failed")
                    last["stopped"] = f"error: {type(e).__name__}"
                last["finished"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
                kv_set(conn, KV_LAST, json.dumps(last))
                ids = _ids_json(kv_get(conn, KV_PENDING))
                conn.execute("DELETE FROM kv WHERE k = ?", (KV_PENDING,))
                conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        log.exception("backscan run failed")
    finally:
        _LOCK.release()


def start(settings, ids: list[int], spawn=None) -> bool:
    """Starts the back-scan in a daemon thread; False when a run is busy (the ids wait in kv KV_PENDING)."""
    ids = sorted({int(i) for i in ids})
    if not _LOCK.acquire(blocking=False):
        conn = db.connect(settings.db_path)
        try:
            pending = _ids_json(kv_get(conn, KV_PENDING))
            kv_set(conn, KV_PENDING, json.dumps(sorted(set(pending) | set(ids))))
            conn.commit()
        finally:
            conn.close()
        return False
    try:
        (spawn or threading.Thread)(target=_run, args=(settings, ids), daemon=True, name="backscan").start()
    except Exception:
        _LOCK.release()
        raise
    return True


def last(conn) -> dict | None:
    """KV_LAST as a dict, for the Admin → Intel page."""
    try:
        v = json.loads(kv_get(conn, KV_LAST) or "null")
    except ValueError:
        return None
    return v if isinstance(v, dict) else None
