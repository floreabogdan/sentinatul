"""All servers a user can see on one page, worst first. Built from what the other pages already compute:
insights.snapshot (P1/P2 and KEV, accepted-risk aware, cached per server and warmed by the watcher),
hostaudit.summary (failed host checks) and the freshness limits of the Status page. The history (sparklines,
30-day trend) of a whole server comes from the daily rows of sentinel/stats.py; a user who sees only part
of a server gets it replayed live for that part (history())."""
from __future__ import annotations

import datetime as dt
import sqlite3
import threading

from . import accepted, access, coverage, health, hostaudit, insights, servers, stats
from . import status as selfstatus
from .config import Settings

SPARK_RUNS = 14             # imports drawn in a card's sparkline
TREND_DAYS = 30
# a server's history as one scope sees it (sparkline + 30-day trend) never changes while its imports, the
# KEV/EPSS data and the acceptances stay the same: read it once (one query, insights.counts_over) and cache it
_history: dict[tuple, dict] = {}
_history_lock = threading.Lock()


def _meta_key(conn: sqlite3.Connection) -> tuple:
    """What the cached counts depend on besides the imports: the database (tests open many), KEV/EPSS data and
    the acceptances."""
    db_file = conn.execute("PRAGMA database_list").fetchone()[2]
    return (db_file, conn.execute("SELECT MAX(updated) FROM vuln_meta").fetchone()[0]) + accepted.cache_key(conn)


def _dates(today: dt.date | None, days: int = TREND_DAYS) -> list[str]:
    today = today or dt.datetime.now(dt.timezone.utc).date()
    return [(today - dt.timedelta(days=days - 1 - i)).isoformat() for i in range(days)]


def history(conn: sqlite3.Connection, sid: int, scope: access.Scope, meta: tuple | None = None,
            today: dt.date | None = None) -> dict:
    """{"spark": open P1+P2 at each of the last SPARK_RUNS imports (oldest first), "days": P1..P4 per day of the
    last TREND_DAYS (the day's last import, carried forward over days without one)}, as `scope` sees them."""
    dates = _dates(today)
    if scope.tids == frozenset():
        return {"spark": [0], "days": [{1: 0, 2: 0, 3: 0, 4: 0} for _ in dates]}
    last = conn.execute("SELECT MAX(id) FROM runs WHERE server_id = ?", (sid,)).fetchone()[0]
    meta = meta if meta is not None else _meta_key(conn)
    key = (sid, None if scope.tids is None else tuple(sorted(scope.tids)), last, dates[0], meta)
    with _history_lock:
        hit = _history.get(key)
    if hit is not None:
        return hit
    spark_runs = conn.execute("SELECT imported_at FROM runs WHERE server_id = ? ORDER BY id DESC LIMIT ?",
                              (sid, SPARK_RUNS)).fetchall()[::-1]
    day_runs = conn.execute(
        "SELECT imported_at, substr(imported_at, 1, 10) AS d FROM runs WHERE id IN (SELECT MAX(id) FROM runs"
        " WHERE server_id = ? AND imported_at >= ? GROUP BY substr(imported_at, 1, 10))", (sid, dates[0])).fetchall()
    before = conn.execute("SELECT imported_at FROM runs WHERE server_id = ? AND imported_at < ?"
                          " ORDER BY id DESC LIMIT 1", (sid, dates[0])).fetchone()
    stamps = sorted({r["imported_at"] for r in spark_runs} | {r["imported_at"] for r in day_runs}
                    | ({before["imported_at"]} if before else set()))
    at = dict(zip(stamps, insights.counts_over(conn, sid, stamps, scope.tids)))
    of_day = {r["d"]: at[r["imported_at"]] for r in day_runs}
    cur = at[before["imported_at"]] if before else {1: 0, 2: 0, 3: 0, 4: 0}
    days = []
    for d in dates:
        cur = of_day.get(d, cur)
        days.append(dict(cur))
    hit = {"spark": [at[r["imported_at"]][1] + at[r["imported_at"]][2] for r in spark_runs], "days": days}
    with _history_lock:
        if len(_history) > 2000:
            _history.clear()
        _history[key] = hit
    return hit


def spark(conn: sqlite3.Connection, sid: int, scope: access.Scope, meta: tuple | None = None) -> list[int]:
    """Open P1+P2 at each of the server's last SPARK_RUNS imports, oldest first, as `scope` sees them."""
    return list(history(conn, sid, scope, meta)["spark"])


def row(conn: sqlite3.Connection, settings: Settings, s, now: dt.datetime, scope: access.Scope) -> dict:
    """One server's numbers as `scope` sees them (host checks only with the host)."""
    sid, local = s["id"], not servers.uses_probe(s)      # the local server on the old collector: no probe
    snap = insights.snapshot(conn, sid).restrict(scope)
    counts = dict(snap.total.counts)
    kev = sum(1 for v in snap.total.vulns if v in snap.kev)
    run = conn.execute("SELECT MAX(collected_at) FROM runs WHERE server_id = ?", (sid,)).fetchone()[0]
    polls = not local and bool(servers.json_list(s["actions"]))
    host = (hostaudit.summary(hostaudit.load(settings, s), settings, s) if scope.host
            else {"bad": 0, "warn": 0, "data": None})
    fresh = {
        "scan": selfstatus.item("Last scan", run, selfstatus.RUN_STALE, now),
        "upload": selfstatus.item("Last upload", s["last_upload_at"], selfstatus.UPLOAD_STALE, now, applies=not local),
        "poll": selfstatus.item("Last poll", s["last_poll_at"], selfstatus.POLL_STALE, now, applies=polls),
    }
    stale = sum(1 for i in fresh.values() if i["stale"])
    return {"s": s, "local": local, "kind": "local collector" if local else
            ("local probe" if servers.is_local(s) else f"{s['variant']} probe"),
            "p1": counts[1], "p2": counts[2], "kev": kev, "targets": len(snap.targets),
            "counts": {p: counts.get(p, 0) for p in (1, 2, 3, 4)},
            "spark": (stats.spark(conn, sid, SPARK_RUNS, counts[1] + counts[2]) if scope.tids is None
                      else spark(conn, sid, scope)),
            "host_bad": host["bad"], "host_warn": host["warn"], "audited": host["data"] is not None,
            "hardening": host.get("hardening") if host["data"] is not None else None,
            "lights": health.card(conn, s, host["data"], now) if host["data"] is not None else None,
            "fresh": fresh, "stale": stale, "attention": bool(counts[1] or kev or host["bad"] or stale),
            "error": s["last_error"] or "", "scanned": snap.run is not None,
            # staging-on-probe coverage: what was looked at (never looked != clean), whole-server viewers only
            "coverage": coverage.of_server(conn, settings, s, snap, now) if coverage.sees_all(scope) else None}


def rows(conn: sqlite3.Connection, settings: Settings, visible: list, scopes: dict,
         now: dt.datetime | None = None) -> list[dict]:
    """`scopes`: server id -> access.Scope of the user (a server missing from it shows nothing)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    stats.backfill(conn)            # once per database; the watcher normally did it already
    out = [row(conn, settings, s, now, scopes.get(s["id"], access.NOTHING)) for s in visible]
    # worst first: open P1, then P2, exploited-in-the-wild, failed host checks, stale feeds
    out.sort(key=lambda r: (-r["p1"], -r["p2"], -r["kev"], -r["host_bad"], -r["stale"], r["s"]["name"] or ""))
    return out


def summary(rows: list[dict]) -> dict:
    """The numbers above the cards: open P1 and P2, KEV, servers that need attention, servers."""
    return {"p1": sum(r["p1"] for r in rows), "p2": sum(r["p2"] for r in rows), "kev": sum(r["kev"] for r in rows),
            "attention": sum(1 for r in rows if r["attention"]), "servers": len(rows)}


def trend(conn: sqlite3.Connection, visible: list, scopes: dict, days: int = TREND_DAYS,
          today: dt.date | None = None, live: dict | None = None) -> list[dict]:
    """[{"ts": "YYYY-MM-DD", "counts": {1..4}}] for the last `days` days (today last): per server the last import
    of each day as `scopes` sees it, carried forward over days without an import, summed over the servers.
    A whole server reads its stats rows; `live` (server id -> today's counts, from rows()) replaces today's."""
    dates = _dates(today)[-days:]
    total = [{1: 0, 2: 0, 3: 0, 4: 0} for _ in dates]
    meta = None
    for s in visible:
        scope = scopes.get(s["id"], access.NOTHING)
        if scope.tids == frozenset():
            continue
        if scope.tids is None:
            per_day = stats.series(conn, s["id"], days, dates[-1])
            if live and s["id"] in live:
                per_day[-1] = live[s["id"]]
        else:
            meta = meta if meta is not None else _meta_key(conn)
            per_day = history(conn, s["id"], scope, meta, today)["days"][-days:]
        for t, c in zip(total, per_day):
            for p in (1, 2, 3, 4):
                t[p] += c[p]
    return [{"ts": d, "counts": t} for d, t in zip(dates, total)]


def distinct_totals(conn: sqlite3.Connection, visible: list, scopes: dict) -> dict:
    """P1, P2 and KEV counted once per CVE across servers (summary() adds the per-server numbers, so a CVE on
    two servers counts twice there), plus on how many servers each one sits. Read from the cached snapshots
    (a CVE's priority on a server is its best one there, as in the per-server numbers)."""
    sets = {"p1": set(), "p2": set(), "kev": set()}
    on = {"p1": set(), "p2": set(), "kev": set()}
    for s in visible:
        scope = scopes.get(s["id"], access.NOTHING)
        if scope.tids == frozenset():
            continue
        snap = insights.snapshot(conn, s["id"]).restrict(scope)
        for v, p in snap.total.vulns.items():
            for key, hit in (("p1", p == 1), ("p2", p == 2), ("kev", v in snap.kev)):
                if hit:
                    sets[key].add(v)
                    on[key].add(s["id"])
    return {k: len(v) for k, v in sets.items()} | {f"{k}_on": len(v) for k, v in on.items()}
