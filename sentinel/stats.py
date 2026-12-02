"""Per-server daily numbers (table server_stats): what the Fleet trend and sparklines read instead of
replaying every finding of every import (insights.counts_over) on each page view.

A row holds the open distinct CVEs of one server by priority at the end of one UTC day, as whole-server
viewers see them (accepted risks excluded). It is written at the end of each import and rewritten after a
KEV/EPSS feed update and after a risk is accepted or revoked; older days keep the numbers of their time.
Days without a row carry the previous one forward. Users who see only some targets still get live,
scoped numbers (fleet.history); these rows are never split by target."""
from __future__ import annotations

import bisect
import datetime as dt
import sqlite3

from .db import kv_get, kv_set

COLS = ("p1", "p2", "p3", "p4", "kev", "fixable", "new_urgent", "fixed")
BACKFILL_KEY = "server_stats_backfill"
ZERO = {1: 0, 2: 0, 3: 0, 4: 0}


def _today() -> str:
    return dt.datetime.now(dt.timezone.utc).date().isoformat()


def _put(conn: sqlite3.Connection, sid: int, day: str, run_id, vals: dict, replace: bool = True) -> None:
    conn.execute(f"INSERT OR {'REPLACE' if replace else 'IGNORE'} INTO server_stats(server_id, day, run_id, "
                 + ", ".join(COLS) + ") VALUES(?, ?, ?" + ", ?" * len(COLS) + ")",
                 (sid, day, run_id, *(vals.get(c, 0) or 0 for c in COLS)))


def write_day(conn: sqlite3.Connection, server_id: int, run_id: int | None = None, day: str | None = None) -> None:
    """(Re)write the server's row for `day` (default today, UTC) from its open findings now. Does not commit."""
    day = day or _today()
    if run_id is None:
        run_id = conn.execute("SELECT MAX(id) FROM runs WHERE server_id = ?", (server_id,)).fetchone()[0]
    if run_id is None:
        return                                   # never imported: nothing to show yet
    row = conn.execute(
        "SELECT SUM(p = 1) AS p1, SUM(p = 2) AS p2, SUM(p = 3) AS p3, SUM(p = 4) AS p4, SUM(k) AS kev,"
        " SUM(fx) AS fixable, SUM(p <= 2 AND fs >= :day) AS new_urgent FROM ("
        " SELECT MIN(priority) AS p, MAX(kev) AS k, MAX(fixed <> '') AS fx, MIN(first_seen) AS fs"
        " FROM v_findings_due WHERE server_id = :s GROUP BY vuln_id)", {"s": server_id, "day": day}).fetchone()
    fixed = conn.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings_all WHERE server_id = ?"
                         " AND resolved_at >= ? AND resolved_at < ?",
                         (server_id, day, _next(day))).fetchone()[0]
    _put(conn, server_id, day, run_id, {**dict(row), "fixed": fixed})


def write_all(conn: sqlite3.Connection) -> None:
    """Today's row of every server (after a KEV/EPSS update: priorities moved). Commits."""
    for (sid,) in conn.execute("SELECT DISTINCT server_id FROM runs").fetchall():
        write_day(conn, sid)
    conn.commit()


def _next(day: str) -> str:
    return (dt.date.fromisoformat(day) + dt.timedelta(days=1)).isoformat()


def backfill(conn: sqlite3.Connection, force: bool = False) -> int:
    """One row per server and day with an import, replayed from the findings history (current KEV/EPSS
    rules, acceptances ignored as in insights.counts_over). Runs once per database (kv guard); never
    overwrites a row an import already wrote. Returns the rows written."""
    if not force and kv_get(conn, BACKFILL_KEY):
        return 0
    n = 0
    for (sid,) in conn.execute("SELECT DISTINCT server_id FROM runs").fetchall():
        n += _backfill_server(conn, sid)
    kv_set(conn, BACKFILL_KEY, _today())
    conn.commit()
    return n


def _backfill_server(conn: sqlite3.Connection, sid: int) -> int:
    runs = conn.execute("SELECT id, imported_at FROM runs WHERE id IN (SELECT MAX(id) FROM runs WHERE server_id = ?"
                        " GROUP BY substr(imported_at, 1, 10)) ORDER BY imported_at", (sid,)).fetchall()
    if not runs:
        return 0
    stamps = [r["imported_at"] for r in runs]
    days = [s[:10] for s in stamps]
    n = len(stamps)
    spans: dict[str, list] = {}       # vuln -> [(lo, hi, priority, kev, fixable)]: open at stamps lo..hi-1
    first: dict[str, str] = {}        # vuln -> first seen
    fixed = [set() for _ in range(n)]
    for r in conn.execute(
            "SELECT vuln_id, MIN(priority) AS p, MAX(kev) AS k, MAX(fixed <> '') AS fx, first_seen, resolved_at,"
            " CASE WHEN active = 1 THEN NULL ELSE last_seen END AS gone FROM v_findings_all WHERE server_id = ?"
            " GROUP BY vuln_id, first_seen, resolved_at, gone", (sid,)):
        v = r["vuln_id"]
        if r["first_seen"] and (v not in first or r["first_seen"] < first[v]):
            first[v] = r["first_seen"]
        if r["resolved_at"]:
            i = bisect.bisect_left(days, r["resolved_at"][:10])
            if i < n and days[i] == r["resolved_at"][:10]:
                fixed[i].add(v)
        if r["p"] not in (1, 2, 3, 4) or not r["first_seen"]:
            continue
        lo = bisect.bisect_left(stamps, r["first_seen"])
        hi = n
        if r["resolved_at"] is not None:
            hi = min(hi, bisect.bisect_left(stamps, r["resolved_at"]))
        if r["gone"] is not None:
            hi = min(hi, bisect.bisect_right(stamps, r["gone"]))
        if lo < hi:
            spans.setdefault(v, []).append((lo, hi, r["p"], r["k"], r["fx"]))
    # difference arrays (+1 where a CVE starts counting, -1 where it stops) of: open at priority <= t
    # (t = 1..4), in KEV, fixable, new urgent. A CVE open on several targets counts once: its intervals merge.
    keys = ("le1", "le2", "le3", "le4", "kev", "fixable", "new_urgent")
    diff = {c: [0] * (n + 1) for c in keys}

    def union(key: str, ivs: list, d=diff) -> list:
        merged: list = []
        for lo, hi in sorted(ivs):
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        for lo, hi in merged:
            d[key][lo] += 1
            d[key][hi] -= 1
        return merged

    for v, sp in spans.items():
        for t in (1, 2, 3, 4):
            le = [(lo, hi) for lo, hi, p, _, _ in sp if p <= t]
            if le:
                urgent = union(f"le{t}", le)
                if t == 2:
                    new = bisect.bisect_left(days, first[v][:10])
                    if new < n and days[new] == first[v][:10] and any(lo <= new < hi for lo, hi in urgent):
                        diff["new_urgent"][new] += 1
                        diff["new_urgent"][new + 1] -= 1
        if k := [(lo, hi) for lo, hi, _, kev, _ in sp if kev]:
            union("kev", k)
        if fx := [(lo, hi) for lo, hi, _, _, f in sp if f]:
            union("fixable", fx)
    acc = {c: 0 for c in keys}
    out = []
    for i in range(n):
        for c in keys:
            acc[c] += diff[c][i]
        out.append({"p1": acc["le1"], "p2": acc["le2"] - acc["le1"], "p3": acc["le3"] - acc["le2"],
                    "p4": acc["le4"] - acc["le3"], "kev": acc["kev"], "fixable": acc["fixable"],
                    "new_urgent": acc["new_urgent"]})
    for i, r in enumerate(runs):
        out[i]["fixed"] = len(fixed[i])
        _put(conn, sid, days[i], r["id"], out[i], replace=False)
    return n


def _dates(days: int, today: str | None) -> list[str]:
    end = dt.date.fromisoformat(today or _today())
    return [(end - dt.timedelta(days=days - 1 - i)).isoformat() for i in range(days)]


def series(conn: sqlite3.Connection, server_id: int, days: int, today: str | None = None) -> list[dict]:
    """P1..P4 of one server for each of the last `days` days (today last), carried forward."""
    dates = _dates(days, today)
    rows = conn.execute("SELECT * FROM server_stats WHERE server_id = ? AND day <= ? AND day >= COALESCE("
                        "(SELECT MAX(day) FROM server_stats WHERE server_id = ? AND day < ?), ?) ORDER BY day",
                        (server_id, dates[-1], server_id, dates[0], dates[0])).fetchall()
    out, cur, i = [], dict(ZERO), 0
    for d in dates:
        while i < len(rows) and rows[i]["day"] <= d:
            cur = {p: rows[i][f"p{p}"] for p in (1, 2, 3, 4)}
            i += 1
        out.append(dict(cur))
    return out


def trend(conn: sqlite3.Connection, server_ids, days: int, today: str | None = None) -> list[dict]:
    """[{"ts": day, "counts": {1..4}}] summed over the servers (each carried forward), today last."""
    dates = _dates(days, today)
    total = [dict(ZERO) for _ in dates]
    for sid in server_ids:
        for t, c in zip(total, series(conn, sid, days, today)):
            for p in (1, 2, 3, 4):
                t[p] += c[p]
    return [{"ts": d, "counts": t} for d, t in zip(dates, total)]


def latest(conn: sqlite3.Connection, server_ids) -> dict[int, dict]:
    """server id -> its newest row (as a dict); servers without one are missing."""
    ids = [int(s) for s in server_ids]
    if not ids:
        return {}
    return {r["server_id"]: dict(r) for r in conn.execute(
        f"SELECT * FROM server_stats s WHERE server_id IN ({','.join('?' * len(ids))}) AND day ="
        " (SELECT MAX(day) FROM server_stats WHERE server_id = s.server_id)", ids)}


def spark(conn: sqlite3.Connection, server_id: int, n: int, today_value: int, today: str | None = None) -> list[int]:
    """P1+P2 at the server's last `n` days with a row before today, then `today_value` (the live number)."""
    rows = conn.execute("SELECT p1 + p2 FROM server_stats WHERE server_id = ? AND day < ? ORDER BY day DESC"
                        " LIMIT ?", (server_id, today or _today(), n - 1)).fetchall()
    return [r[0] for r in reversed(rows)] + [today_value]
