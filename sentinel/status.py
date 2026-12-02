"""Is Sentinel itself healthy: per-server freshness (scans, probe uploads, polls) and the shared feeds.
Read only: database reads plus one directory listing of the scan queue."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

from . import probeupdates, servers
from .db import kv_get

RUN_STALE = dt.timedelta(hours=30)        # nightly scan / remote re-scan imported
UPLOAD_STALE = servers.AUDIT_STALE        # hourly audit upload (same limit as the Servers page)
INVENTORY_STALE = servers.INVENTORY_STALE
POLL_STALE = servers.POLL_STALE
FEED_STALE = dt.timedelta(hours=48)       # KEV / EPSS refresh
MAIL_STALE = dt.timedelta(hours=30)       # the digest runs daily (sent or "nothing new")
QUEUE_STALE = dt.timedelta(hours=2)       # a scan job waiting longer than this is stuck


def item(label: str, ts: str | None, limit: dt.timedelta | None, now: dt.datetime,
         applies: bool = True, note: str = "") -> dict:
    """One line: when it last happened, how long ago, and whether that is too long."""
    t = servers.parse_time(ts)
    age = now - t if t else None
    stale = applies and limit is not None and (age is None or age > limit)
    return {"label": label, "ts": ts or "", "age": age_text(age), "stale": stale, "applies": applies,
            "limit": age_text(limit) if limit else "", "note": note}


def age_text(d: dt.timedelta | None) -> str:
    if d is None:
        return "never"
    s = int(d.total_seconds())
    if s < 0:
        return "in the future"
    if s < 120:
        return f"{s}s"
    if s < 7200:
        return f"{s // 60}m"
    if s < 172800:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def server_rows(conn: sqlite3.Connection, visible: list, now: dt.datetime) -> list[dict]:
    out = []
    latest = probeupdates.latest_seq(conn)
    for s in visible:
        local = not servers.uses_probe(s)     # the old collector on this host: no probe uploads or polls
        run = conn.execute("SELECT MAX(collected_at) AS c, MAX(imported_at) AS i FROM runs WHERE server_id = ?",
                           (s["id"],)).fetchone()
        polls = bool(servers.json_list(s["actions"])) if not local else False
        info = servers.probe_info(s)
        items = [
            item("Last scan collected", run["c"], RUN_STALE, now),
            item("Last import", run["i"], RUN_STALE, now),
            item("Last probe upload", s["last_upload_at"], UPLOAD_STALE, now, applies=not local),
            item("Last inventory", s["last_inventory_at"], INVENTORY_STALE, now, applies=not local),
            item("Last poll", s["last_poll_at"], POLL_STALE, now, applies=polls,
                 note="" if polls or local else "no actions allowed, does not poll"),
            item("Last digest mail run", kv_get(conn, servers.kv_key("digest_last", s)), MAIL_STALE, now),
            item("Last event mail", kv_get(conn, servers.kv_key("events_mailed", s)), None, now),
        ]
        out.append({"s": s, "local": local, "checks": items, "stale": sum(i["stale"] for i in items),
                    "version": "local collector" if local else (s["probe_version"] or info.get("version") or "—"),
                    "outdated": servers.health(s, now, latest)["outdated"], "error": s["last_error"] or ""})
    return out


def scan_queue(data: Path, now: dt.datetime) -> dict:
    """Pending remote scan jobs (data/scan-queue/*.json): count and the oldest one's age."""
    q = data / "scan-queue"
    try:
        files = [p for p in q.iterdir() if p.is_file() and p.suffix == ".json"]
    except OSError:
        return {"exists": False, "n": 0, "oldest": None}
    oldest = None
    for p in files:
        try:
            m = dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc)
        except OSError:
            continue
        oldest = m if oldest is None or m < oldest else oldest
    return {"exists": True, "n": len(files), "oldest": oldest.isoformat(timespec="seconds") if oldest else None}


def feed_rows(conn: sqlite3.Connection, now: dt.datetime) -> list[dict]:
    """One line per downloaded feed (feed_state): last success, late after FEED_STALE, last attempt."""
    from . import feeds as feedmod
    every = {f.name: f.min_age for f in feedmod.registry() if f.min_age}   # weekly files are late after 8 days
    out = []
    for f in conn.execute("SELECT name, fetched_at, ok, error, rows, ok_at FROM feed_state ORDER BY name"):
        tried = servers.parse_time(f["fetched_at"])
        note = f"{f['rows'] or 0} rows"
        if f["fetched_at"]:
            refused = "refused:" in (f["error"] or "")      # the sanity guard (feeds.check_sane) kept the old rows
            note += f", last try {age_text(now - tried) if tried else '?'} ago " + (
                "ok" if f["ok"] else "refused by the sanity guard" if refused else "failed")
        if not f["ok"] and f["error"]:
            note += f": {f['error'][:120]}"
        limit = max(FEED_STALE, every[f["name"]] + dt.timedelta(hours=28)) if f["name"] in every else FEED_STALE
        row = item(f"Feed {f['name']}", f["ok_at"], limit, now, note=note)
        row["failed"] = not f["ok"] and bool(f["fetched_at"])
        out.append(row)
    return out


def remote_logs(conn: sqlite3.Connection, data: Path, now: dt.datetime) -> dict:
    """logs-part5: the logs other servers' probes send (size on disk, retention trims, the last error)."""
    last = conn.execute("SELECT MAX(logs_received_at) FROM servers").fetchone()[0]
    base = data / "remote-logs"
    size = sum(f.stat().st_size for f in base.rglob("*") if f.is_file()) if base.is_dir() else 0
    notes = [f"{size / (1 << 30):.1f} GB on disk"]
    try:
        trimmed = json.loads(kv_get(conn, "remote_logs_trimmed") or "{}")
    except ValueError:
        trimmed = {}
    if trimmed:
        notes.append("kept less than 30 days (disk cap): " + ", ".join(f"{k} {v} d" for k, v in sorted(trimmed.items())))
    if err := kv_get(conn, "remote_logs_error"):
        notes.append(err[:160])
    return item("Remote logs received", last, None, now, applies=bool(last), note="; ".join(notes))


def intel_checks(conn: sqlite3.Connection, settings, now: dt.datetime) -> list[dict]:
    """Checks that depend on a key or a host tool: Spamhaus DNSBL (DQS key), YARA on samples (yara installed)."""
    from . import dnsbl, yarascan
    applies, note = dnsbl.status_note(conn, settings.spamhaus_dqs_key)
    row = item("Spamhaus DNSBL of our addresses", kv_get(conn, "dnsbl_checked") if applies else None,
               FEED_STALE, now, applies=applies, note=note)
    has, ynote = yarascan.status_note()
    last = conn.execute("SELECT MAX(scanned_at) FROM yara_results").fetchone()[0] if has else None
    return [row, item("YARA on captured samples", last, None, now, applies=has, note=ynote)]


def feeds(conn: sqlite3.Connection, data: Path, now: dt.datetime, settings=None) -> list[dict]:
    meta = conn.execute("SELECT MAX(updated) AS u, SUM(kev = 1) AS kev, SUM(epss IS NOT NULL) AS epss"
                        " FROM vuln_meta").fetchone()
    ai = conn.execute("SELECT SUM(status IN ('pending', 'running')) AS q, SUM(status = 'error') AS err,"
                      " MAX(CASE WHEN status = 'done' THEN done_at END) AS last FROM ai_notes").fetchone()
    sq = scan_queue(data, now)
    cs_err = kv_get(conn, "crowdsec_error") or ""
    rows = [
        item("KEV / EPSS feeds updated", meta["u"], FEED_STALE, now,
             note=f"{meta['kev'] or 0} KEV, {meta['epss'] or 0} with EPSS"),
        *feed_rows(conn, now),
        item("Last AI note", ai["last"], None, now,
             note=f"{ai['q'] or 0} queued" + (f", {ai['err']} failed" if ai["err"] else "")),
        item("CrowdSec polled", kv_get(conn, "crowdsec_polled"), None, now, note=cs_err[:120]),
        remote_logs(conn, data, now),
        *(intel_checks(conn, settings, now) if settings is not None else []),
    ]
    if sq["exists"]:
        rows.append(item("Scan queue, oldest job", sq["oldest"], QUEUE_STALE if sq["n"] else None, now,
                         note=f"{sq['n']} pending"))
        if not sq["n"]:
            rows[-1]["age"] = "empty"
    else:
        rows.append(item("Scan queue", None, None, now, applies=False, note="no scan-queue directory"))
    rows[-1]["queue"] = sq["n"]
    return rows
