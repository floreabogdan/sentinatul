"""The 2.0 canary gates of design §17 for one server and one probe release, read-only (plan 11 Task 7).

`python -m sentinel canary SLUG --seq N [--hours H]` prints one line per gate. A gate that could not be measured
(no beat carried the value) is NOT MEASURED, and that is not a pass. Plan 04 keeps only the newest
live.KEEP_BEATS (300) beats per server, about 20 h, so one report covers at most that much: run it at 20 h, 40 h
and 48 h (runbook section 8)."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3

from . import probeupdates
from .servers import parse_time

LIMIT_RSS_KIB = 262144          # 256 MiB, the poll unit's MemoryMax
LIMIT_BEAT_SECONDS = 25.0       # the beat budget
FRESH_BEAT = 600                # seconds: the newest beat is at most this old
GATES = ("installed", "hours", "no_rollback", "no_probe_silent", "beats", "memory", "beat_time")


def _iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="seconds")


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _since(conn: sqlite3.Connection, sid: int, seq: int) -> dt.datetime | None:
    times = [parse_time(r[0]) for r in conn.execute(
        "SELECT recorded_at FROM probe_updates WHERE server_id = ? AND seq = ? AND state = 'confirmed'", (sid, seq))]
    times = [t for t in times if t is not None]
    return min(times) if times else None


def _beats(conn: sqlite3.Connection, sid: int, since: dt.datetime) -> list:
    """(at, probe dict or None) for each beat at or after since, oldest first; a row that does not parse has None."""
    out = []
    for at, data in conn.execute("SELECT at, data FROM probe_beats WHERE server_id = ? AND at >= ? ORDER BY at",
                                 (sid, int(since.timestamp()))):
        try:
            probe = json.loads(data).get("probe")
        except (TypeError, ValueError, AttributeError):
            probe = None
        out.append((at, probe if isinstance(probe, dict) else None))
    return out


def _peak(beats: list, key: str):
    vals = [_num(p.get(key)) for _at, p in beats if p is not None]
    vals = [v for v in vals if v is not None]
    return max(vals) if vals else None


def gates(conn: sqlite3.Connection, settings, server, seq: int, *, hours: int = 48,
          now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    sid, slug = server["id"], server["slug"]
    since = _since(conn, sid, seq)
    out = {"server": slug, "seq": seq, "since": _iso(since) if since else None, "covered_from": None, "beats": 0,
           "gates": [], "ok": False}

    def gate(name, ok, detail=""):
        out["gates"].append({"name": name, "ok": ok, "detail": detail})

    if since is None:
        gate("installed", False, f"seq {seq} is not confirmed on {slug}")
        for name in GATES[1:]:
            gate(name, None, "not installed")
        return out
    gate("installed", True, f"confirmed {_iso(since)}")

    h = (now - since).total_seconds() / 3600
    gate("hours", h >= hours, f"{h:.1f} h of {hours}")

    here = conn.execute("SELECT 1 FROM probe_updates WHERE server_id = ? AND seq = ? AND state = 'rolled_back'"
                        " LIMIT 1", (sid, seq)).fetchone() is not None
    anywhere = probeupdates.rolled_back_anywhere(conn, seq)
    detail = "rolled back on this server" if here else ("rolled back on another server" if anywhere else "none")
    gate("no_rollback", not (here or anywhere), detail)

    silent = 0
    for (ts,) in conn.execute("SELECT ts FROM events WHERE server_id = ? AND kind = 'probe_silent'", (sid,)):
        t = parse_time(ts)
        silent += t is not None and t >= since
    gate("no_probe_silent", silent == 0, f"{silent} probe_silent events since {_iso(since)}")

    newest = conn.execute("SELECT MAX(at) FROM probe_beats WHERE server_id = ?", (sid,)).fetchone()[0]
    if newest is None:
        gate("beats", False, "no beat yet")
    else:
        age = int(now.timestamp()) - int(newest)
        gate("beats", age <= FRESH_BEAT, f"newest beat {age} s ago")

    beats = _beats(conn, sid, since)
    out["beats"] = len(beats)
    if beats:
        out["covered_from"] = _iso(dt.datetime.fromtimestamp(beats[0][0], dt.timezone.utc))
    rss = _peak(beats, "rss_kib")
    gate("memory", None if rss is None else rss < LIMIT_RSS_KIB,
         "no beat carried rss_kib" if rss is None else f"peak {rss / 1024:.0f} MiB")
    secs = _peak(beats, "beat_seconds")
    gate("beat_time", None if secs is None else secs < LIMIT_BEAT_SECONDS,
         "no beat carried beat_seconds" if secs is None else f"slowest {secs:g} s")

    out["ok"] = all(g["ok"] is True for g in out["gates"])
    return out


def text(report: dict) -> str:
    word = {True: "PASS", False: "FAIL", None: "NOT MEASURED"}
    lines = [f"canary {report['server']} seq {report['seq']}: since {report['since'] or '-'}, "
             f"covers beats from {report['covered_from'] or '-'} ({report['beats']} beats)"]
    lines += [f"{word[g['ok']]:12} {g['name']:16} {g['detail']}" for g in report["gates"]]
    lines.append(f"canary {report['server']} seq {report['seq']}: {'PASS' if report['ok'] else 'FAIL'}")
    return "\n".join(lines)
