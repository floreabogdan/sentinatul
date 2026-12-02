"""Deploy awareness (research #14), the Sentinel side. The probe reports `deploys`:
[{"project": "...", "version": "...", "at": "ISO"}] (in indicators.json or the audit; the probe part reads
pub/static/deployed_version.txt). An event within ±30 min of one gets a "during deploy" label on the timeline and
in its mail. A label only: nothing is hidden, muted, held or lowered, critical events included.
"""
from __future__ import annotations

import datetime as dt
import sqlite3

WINDOW = dt.timedelta(minutes=30)
KEEP_DAYS = 90
MAX_ITEMS = 50


def _when(value) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def record(conn: sqlite3.Connection, server_id: int, items) -> int:
    """Store the markers of one upload (bad entries skipped; at most 50). Returns the new ones."""
    if not isinstance(items, list):
        return 0
    n = 0
    for d in items[:MAX_ITEMS]:
        if not isinstance(d, dict) or (at := _when(d.get("at") or d.get("composer_at"))) is None:
            continue
        project = str(d.get("project") or "")[:80].strip() or "?"
        version = str(d.get("version") or "")[:80].strip() or "?"
        n += conn.execute("INSERT OR IGNORE INTO deploys(server_id, project, version, at) VALUES(?, ?, ?, ?)",
                          (server_id, project, version, at.astimezone(dt.timezone.utc).isoformat(timespec="seconds"))
                          ).rowcount
    cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=KEEP_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM deploys WHERE server_id = ? AND at < ?", (server_id, cut))
    return n


def near(conn: sqlite3.Connection, server_id: int, ts) -> dict | None:
    """The deploy closest to `ts` within ±30 min, or None."""
    t = _when(ts) if not isinstance(ts, dt.datetime) else ts
    if t is None:
        return None
    lo, hi = ((t - WINDOW).isoformat(timespec="seconds"), (t + WINDOW).isoformat(timespec="seconds"))
    rows = conn.execute("SELECT project, version, at FROM deploys WHERE server_id = ? AND at BETWEEN ? AND ?",
                        (server_id, lo, hi)).fetchall()
    best = min(rows, key=lambda r: abs((_when(r["at"]) - t).total_seconds()), default=None)
    return dict(best) if best else None


def label(d: dict | None) -> str:
    return f"during deploy of {d['project']} {d['version']}" if d else ""
