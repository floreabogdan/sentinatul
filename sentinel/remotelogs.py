"""Log lines shipped by root probes (logs-part5): parse, clean, store, account, nightly maintenance.

Storage: <data>/remote-logs/<slug>/<type>/<source_id>-<YYYY-MM-DD>.log (receive date, UTC). The path is built
only from the authenticated server's slug and validated fields; the probe never names a path here. CrowdSec
reads the *.log files (crowdsec/acquis.d/remote-*.yaml); archives go to <type>/archive/, which its globs skip.
Nothing here is served over HTTP and no page shows raw lines.
Exception (probe 2.0, design D8): the container log lines of a `tail` read (sentinel/readkinds.py) pass
clean_line before they are stored, and only those cleaned lines are shown on the project's Logs tab.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
import shutil
import sqlite3
import zlib
from pathlib import Path
from typing import Iterable

from . import probeapi
from .db import kv_get, kv_set

TYPES = ("nginx", "apache2", "syslog")
RE_SOURCE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
GAP_REASONS = ("run-budget", "day-budget", "spool-full", "rotated-away", "truncated")
MAX_GZ = 10 << 20          # one request, gzip bytes
MAX_RAW = 40 << 20         # one request, decompressed (gzip bomb)
MAX_LINE = 8192
MAX_RECORDS = 2000
MAX_FILE = 255
MIN_INTERVAL = 50          # seconds between two batches of one server
DAY_LIMIT_FACTOR = 2       # Alix 2026-11-25: accept up to 2x the daily budget with a warning, refuse above
BUDGET_MIN, BUDGET_MAX = 10, 1000   # MB of gzip a day, the owner sets it per server (default 100)
MIN_FREE = 5 << 30         # free bytes on data/ below which batches are refused (507)
KEEP_DAYS = 30             # archives
KEEP_META_DAYS = 90        # log_intake, log_gaps
SETTLE = 600               # a file untouched this long (s) may be archived
MAINTAIN_AFTER = dt.time(0, 30)

# Batch 17: a log an attacker would wipe shrinking in place (same inode, smaller than what was read) is one high
# event. Normal rotation changes the inode (probe gap "rotated-away", no event). auth / secure / wtmp by file name;
# every web access log (types nginx, apache2). A mute of event kind log_truncated hides it (mutes.py, on read).
TRUNC_KIND = "log_truncated"
RE_AUTH_LOG = re.compile(r"(?:^|/)(?:auth\.log|secure|wtmp|btmp)$")
TRUNC_REPEAT = dt.timedelta(hours=24)     # the same file again within this: no second event
# Batch 19: logrotate `copytruncate` also shrinks a file in place, every night. A truncation is taken as that
# rotation (no event) when it falls in the usual logrotate window AND the same file was not truncated in the last
# ROTATE_EVERY (nightly runs drift by up to an hour or two, so "once a day" is "not twice within 20 h"). Anything
# else alerts: a truncation in the day, or a second one the same night. The window is 00:00-07:30 server time;
# the probe does not report the server's time zone, so Sentinel never knows it and always uses the UTC window
# 22:00-06:30 (00:00-07:30 for servers on UTC+2/+3, and it still holds cron.daily at 06:25 on UTC servers).
ROTATE_WINDOW_UTC = (dt.time(22, 0), dt.time(6, 30))     # [from, to): wraps over midnight
ROTATE_EVERY = dt.timedelta(hours=20)


def watched_log(typ: str, file: str) -> bool:
    return typ in ("nginx", "apache2") or bool(RE_AUTH_LOG.search(file or ""))


def nightly_rotation(conn: sqlite3.Connection, server, source_id: str, now: dt.datetime) -> bool:
    """True: this truncation looks like the nightly logrotate copytruncate (see above). Call before its gap row
    is stored: a previous truncation of the source within ROTATE_EVERY makes it an alert."""
    t, (start, end) = now.astimezone(dt.timezone.utc).time(), ROTATE_WINDOW_UTC
    if not (t >= start or t < end):
        return False
    since = (now - ROTATE_EVERY).isoformat(timespec="seconds")
    return conn.execute("SELECT 1 FROM log_gaps WHERE server_id = ? AND source_id = ? AND reason = 'truncated'"
                        " AND at > ? LIMIT 1", (server["id"], source_id, since)).fetchone() is None


def truncation_event(conn: sqlite3.Connection, server, files: list[str], now: dt.datetime) -> bool:
    """One high event for the files of this batch that shrank outside rotation (not again for a file within 24 h,
    except auth / secure / wtmp / btmp: every truncation of those that is not the nightly rotation alerts)."""
    since = (now - TRUNC_REPEAT).isoformat(timespec="seconds")
    seen = " ".join(r[0] for r in conn.execute("SELECT detail FROM events WHERE server_id = ? AND kind = ? AND ts >= ?",
                                               (server["id"], TRUNC_KIND, since)))
    new = sorted({f for f in files if f and (f"[{f}]" not in seen or RE_AUTH_LOG.search(f))})
    if not new:
        return False
    from .hostaudit import add_event
    add_event(conn, "logs", TRUNC_KIND, "high",
              f"Log file truncated outside rotation: {new[0]}" + (f" (+{len(new) - 1} more)" if len(new) > 1 else ""),
              "The file got smaller without being rotated: someone may have wiped log lines (auth / access logs are"
              " what an intruder cleans). Files: " + " ".join(f"[{f}]" for f in new), "/settings#logs",
              ts=now.isoformat(timespec="seconds"), server_id=server["id"])
    return True


# the same rules run on the probe (probe/probe.py clean_log_line): an old or forged probe cannot skip them
RE_SECRET = re.compile(r"(?i)([?&;](?:password|pass|token|key|secret|code)=)[^&;\s\"]*")
RE_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
RE_HEADER = re.compile(r"(?i)^\s*(cookie|authorization):")


class Rejected(ValueError):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


def total_cap() -> int:
    gb = os.environ.get("SENTINEL_REMOTE_LOGS_GB", "")
    return int(float(gb) * (1 << 30)) if gb else 100 << 30


def logs_dir(settings) -> Path:
    return probeapi.data_dir(settings) / "remote-logs"


# ---- parse and clean --------------------------------------------------------------------------------------

def gunzip_capped(chunks: Iterable[bytes], limit: int = MAX_RAW) -> bytes:
    """Decompress gzip (several concatenated members allowed) without ever holding more than `limit` bytes."""
    out = bytearray()
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    pending = False                                    # a member started and not finished
    try:
        for chunk in chunks:
            data = chunk
            while data:
                pending = True
                out += d.decompress(data, limit + 1 - len(out))
                if len(out) > limit:
                    raise Rejected("batch larger than 40 MB when decompressed", 413)
                data = d.unconsumed_tail
                if d.eof:                              # next gzip member
                    pending = False
                    data = d.unused_data + data
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    except zlib.error:
        raise Rejected("bad gzip data") from None
    if pending:
        raise Rejected("truncated gzip data")
    return bytes(out)


def _ts(v) -> str | None:
    return str(v)[:40] if v not in (None, "") else None


def parse_batch(raw: bytes) -> list[dict]:
    """NDJSON records {source_id, type, file, lines} or {source_id, type, file, gap: {from, to, reason, bytes}}.
    Unknown keys are ignored; a bad record rejects the whole batch (the probe keeps it in its spool)."""
    out = []
    for i, line in enumerate(raw.splitlines()):
        if not line.strip():
            continue
        if len(out) >= MAX_RECORDS:
            raise Rejected(f"more than {MAX_RECORDS} records")
        try:
            r = json.loads(line)
        except ValueError:
            raise Rejected(f"record {i}: not JSON") from None
        if not isinstance(r, dict):
            raise Rejected(f"record {i}: not an object")
        sid, typ = r.get("source_id"), r.get("type")
        if not isinstance(sid, str) or not RE_SOURCE.match(sid):
            raise Rejected(f"record {i}: bad source_id")
        if typ not in TYPES:
            raise Rejected(f"record {i}: bad type")
        rec = {"source_id": sid, "type": typ, "file": str(r.get("file") or "")[:MAX_FILE]}
        if "gap" in r:
            g = r["gap"]
            if not isinstance(g, dict) or g.get("reason") not in GAP_REASONS:
                raise Rejected(f"record {i}: bad gap")
            b = g.get("bytes", 0)
            rec["gap"] = {"from": _ts(g.get("from")), "to": _ts(g.get("to")), "reason": g["reason"],
                          "bytes": b if isinstance(b, int) and b >= 0 else 0}
        else:
            lines = r.get("lines")
            if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
                raise Rejected(f"record {i}: lines must be a list of strings")
            rec["lines"] = lines
        out.append(rec)
    return out


def clean_line(line: str) -> str | None:
    line = line.rstrip("\r\n")[:MAX_LINE]
    if RE_HEADER.match(line):
        return None
    line = RE_SECRET.sub(r"\1***", RE_CTRL.sub("?", line))
    return line if line.strip() else None


# ---- limits -----------------------------------------------------------------------------------------------

def _day(now: dt.datetime) -> str:
    return now.astimezone(dt.timezone.utc).strftime("%Y-%m-%d")


def day_used(conn: sqlite3.Connection, server, now: dt.datetime) -> int:
    return conn.execute("SELECT COALESCE(SUM(bytes_gz), 0) FROM log_intake WHERE server_id = ? AND day = ?",
                        (server["id"], _day(now))).fetchone()[0]


def budget(server) -> int:
    return int(server["log_daily_mb"] or 100) << 20


def over_budget(conn, server, now) -> bool:
    return day_used(conn, server, now) > budget(server)


def day_limit_left(conn, server, now) -> int:
    return DAY_LIMIT_FACTOR * budget(server) - day_used(conn, server, now)


def too_soon(server, now: dt.datetime) -> bool:
    from .servers import parse_time
    last = parse_time(server["logs_received_at"])
    return last is not None and (now - last).total_seconds() < MIN_INTERVAL


def free_ok(settings) -> bool:
    d = probeapi.data_dir(settings)
    return shutil.disk_usage(d).free >= MIN_FREE


# ---- store ------------------------------------------------------------------------------------------------

def _open_append(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
    return os.fdopen(fd, "a", encoding="utf-8", newline="\n")


def server_dir(settings, slug: str) -> Path:
    base = logs_dir(settings)
    base.mkdir(mode=0o750, parents=True, exist_ok=True)
    d = base / slug
    for t in TYPES:
        (d / t).mkdir(mode=0o750, parents=True, exist_ok=True)
    return d


def store(settings, conn: sqlite3.Connection, server, records: list[dict], now: dt.datetime,
          bytes_gz: int = 0) -> dict:
    """Append the cleaned lines; account lines and gzip bytes per source and day; record gaps."""
    day, at = _day(now), now.isoformat(timespec="seconds")
    d = server_dir(settings, server["slug"])
    n_lines = n_gaps = 0
    per_source: dict[tuple[str, str], list] = {}
    web: list[tuple[str, list[str]]] = []        # access lines for the web shell rule (intel.webshells)
    cut: list[str] = []                           # watched files that shrank in place
    for r in records:
        key = (r["source_id"], r["type"])
        acc = per_source.setdefault(key, [0, r["file"]])
        if "gap" in r:
            g = r["gap"]
            if g["reason"] == "truncated" and watched_log(r["type"], r["file"]) \
                    and not nightly_rotation(conn, server, r["source_id"], now):
                cut.append(r["file"] or r["source_id"])
            conn.execute("INSERT INTO log_gaps(server_id, source_id, at, reason, from_ts, to_ts, bytes)"
                         " VALUES(?, ?, ?, ?, ?, ?, ?)",
                         (server["id"], r["source_id"], at, g["reason"], g["from"], g["to"], g["bytes"]))
            n_gaps += 1
            continue
        lines = [x for x in map(clean_line, r["lines"]) if x is not None]
        if r["type"] in ("nginx", "apache2") and lines:
            web.append((r["file"] or "", lines))
        if lines:
            with _open_append(d / r["type"] / f"{r['source_id']}-{day}.log") as f:
                f.write("\n".join(lines) + "\n")
        acc[0] += len(lines)
        acc[1] = r["file"] or acc[1]
        n_lines += len(lines)
    # the batch's gzip bytes go to its first source (the day budget is per server: only the sum matters)
    first = True
    for (sid, typ), (n, last_file) in per_source.items():
        conn.execute("INSERT INTO log_intake(server_id, source_id, type, day, lines, bytes_gz, last_at, last_file)"
                     " VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, source_id, day) DO UPDATE SET"
                     " lines = lines + excluded.lines, bytes_gz = bytes_gz + excluded.bytes_gz,"
                     " last_at = excluded.last_at, type = excluded.type,"
                     " last_file = CASE WHEN excluded.last_file != '' THEN excluded.last_file ELSE last_file END",
                     (server["id"], sid, typ, day, n, bytes_gz if first else 0, at, last_file))
        first = False
    if web:
        from . import intel
        intel.webshells(conn, server, web)
    if cut:
        truncation_event(conn, server, cut, now)
    conn.commit()
    return {"lines": n_lines, "gaps": n_gaps}


def refuse_day(conn, server, now: dt.datetime, bytes_: int) -> None:
    """Over 2x the day budget: Sentinel records the gap itself (the probe skips to the end of its files)."""
    conn.execute("INSERT INTO log_gaps(server_id, source_id, at, reason, bytes) VALUES(?, '*', ?, 'day-budget', ?)",
                 (server["id"], now.isoformat(timespec="seconds"), bytes_))
    conn.commit()


def set_error(conn, msg: str, now: dt.datetime) -> None:
    """kv remote_logs_error ("<when> <message>"), rewritten at most once per hour for the same message."""
    old = kv_get(conn, "remote_logs_error", "") or ""
    if old[26:] == msg:
        from .servers import parse_time
        t = parse_time(old[:25])
        if t is not None and (now - t).total_seconds() < 3600:
            return
    kv_set(conn, "remote_logs_error", f"{now.isoformat(timespec='seconds')} {msg}")
    conn.commit()


# ---- nightly maintenance -----------------------------------------------------------------------------------

RE_DAY_FILE = re.compile(r"^(?P<src>[a-z0-9][a-z0-9-]{0,31})-(?P<day>\d{4}-\d{2}-\d{2})\.log(?:\.gz)?$")


def _archives(base: Path):
    """(day, path, slug) of every archive, oldest day first."""
    out = []
    for p in base.glob("*/*/archive/*.log.gz"):
        if m := RE_DAY_FILE.match(p.name):
            out.append((m["day"], str(p), p.parts[-4]))
    return sorted(out)


def maintain(settings, conn: sqlite3.Connection, now: dt.datetime) -> dict:
    base = logs_dir(settings)
    out = {"archived": 0, "expired": 0, "trimmed": 0}
    today = _day(now)
    if base.is_dir():
        for p in base.glob("*/*/*.log"):
            m = RE_DAY_FILE.match(p.name)
            if not m or m["day"] >= today or p.is_symlink():
                continue
            st = p.stat()
            if now.timestamp() - st.st_mtime < SETTLE:
                continue
            arch = p.parent / "archive"
            arch.mkdir(mode=0o750, exist_ok=True)
            dest = arch / (p.name + ".gz")
            tmp = arch / (p.name + ".gz.tmp")
            with p.open("rb") as src, gzip.open(tmp, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.chmod(tmp, 0o640)
            if dest.exists():          # a late line after a first archive: keep both
                dest = arch / f"{p.name}.{int(now.timestamp())}.gz"
            os.replace(tmp, dest)
            p.unlink()
            out["archived"] += 1
        cut = (now - dt.timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
        for day, path, _slug in _archives(base):
            if day < cut:
                Path(path).unlink(missing_ok=True)
                out["expired"] += 1
        cap = total_cap()
        size = sum(f.stat().st_size for f in base.rglob("*") if f.is_file())
        trimmed: dict[str, str] = {}
        for day, path, slug in _archives(base):
            if size <= cap:
                break
            p = Path(path)
            size -= p.stat().st_size
            p.unlink()
            out["trimmed"] += 1
            trimmed[slug] = day
        if trimmed:
            kept = {slug: max(0, (now.date() - dt.date.fromisoformat(day)).days - 1) for slug, day in trimmed.items()}
            kv_set(conn, "remote_logs_trimmed", json.dumps(kept, sort_keys=True))
    meta_cut = (now - dt.timedelta(days=KEEP_META_DAYS))
    conn.execute("DELETE FROM log_gaps WHERE at < ?", (meta_cut.isoformat(timespec="seconds"),))
    conn.execute("DELETE FROM log_intake WHERE day < ?", (meta_cut.strftime("%Y-%m-%d"),))
    conn.commit()
    return out


def maintain_if_due(settings, conn: sqlite3.Connection, now: dt.datetime | None = None) -> dict | None:
    """Once per UTC day after 00:30: archive, expire, cap, and the 1-year purge of alerts and events."""
    from .db import purge_old
    now = now or dt.datetime.now(dt.timezone.utc)
    day = _day(now)
    if now.astimezone(dt.timezone.utc).time() < MAINTAIN_AFTER or kv_get(conn, "remote_logs_maintained") == day:
        return None
    kv_set(conn, "remote_logs_maintained", day)
    conn.commit()
    out = maintain(settings, conn, now)
    out.update(purge_old(conn, now))
    return out


# ---- what the pages show ------------------------------------------------------------------------------------

def summary(conn: sqlite3.Connection, server, now: dt.datetime | None = None) -> dict:
    """Server page "Logs": sources seen in 7 days, last received, gaps, over-budget days, probe status."""
    from .servers import probe_info
    now = now or dt.datetime.now(dt.timezone.utc)
    week = (now - dt.timedelta(days=7))
    rows = conn.execute("SELECT source_id, type, SUM(lines) n, SUM(bytes_gz) b, MAX(last_at) last,"
                        " MAX(last_file) f FROM log_intake WHERE server_id = ? AND day >= ?"
                        " GROUP BY source_id, type ORDER BY source_id",
                        (server["id"], week.strftime("%Y-%m-%d"))).fetchall()
    days = conn.execute("SELECT day, SUM(bytes_gz) b FROM log_intake WHERE server_id = ? AND day >= ?"
                        " GROUP BY day ORDER BY day DESC", (server["id"], week.strftime("%Y-%m-%d"))).fetchall()
    gaps = conn.execute("SELECT * FROM log_gaps WHERE server_id = ? AND at >= ? ORDER BY at DESC LIMIT 50",
                        (server["id"], week.isoformat(timespec="seconds"))).fetchall()
    mb = int(server["log_daily_mb"] or 100)
    over = [{"day": r["day"], "mb": round(r["b"] / (1 << 20), 1)} for r in days if r["b"] > mb << 20]
    try:
        kept = json.loads(kv_get(conn, "remote_logs_trimmed", "") or "{}").get(server["slug"])
    except ValueError:
        kept = None
    return {"sources": [dict(r) for r in rows], "gaps": [dict(g) for g in gaps], "over": over, "budget_mb": mb,
            "last": server["logs_received_at"], "probe": probe_info(server).get("logs"),
            "kept_days": kept, "today_mb": round(day_used(conn, server, now) / (1 << 20), 1)}


def digest_notes(conn: sqlite3.Connection, server, since: str) -> list[str]:
    """Lines for the server's digest (never a mail of their own): logs kept fewer days than usual, and every
    day since the last digest on which more than the budget arrived."""
    out = []
    label = server["name"] or server["slug"]
    try:
        kept = json.loads(kv_get(conn, "remote_logs_trimmed", "") or "{}").get(server["slug"])
    except ValueError:
        kept = None
    if kept:
        out.append(f"Logs of {label} are kept only {kept} days: the disk cap of all servers' logs was reached.")
    mb = int(server["log_daily_mb"] or 100)
    for r in conn.execute("SELECT day, SUM(bytes_gz) b FROM log_intake WHERE server_id = ? AND day >= ?"
                          " GROUP BY day HAVING SUM(bytes_gz) > ? ORDER BY day",
                          (server["id"], (since or "")[:10], mb << 20)):
        out.append(f"Logs of {label}: {r['b'] / (1 << 20):.0f} MB on {r['day']}, budget {mb} MB.")
    return out


def total_size(settings) -> int:
    base = logs_dir(settings)
    return sum(f.stat().st_size for f in base.rglob("*") if f.is_file()) if base.is_dir() else 0
