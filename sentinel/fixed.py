"""Fixed in the last 90 days (U16): the vulnerabilities that went away on a server, from the findings history
(first_seen / resolved_at), limited to the viewer's scope (his projects' targets). One row per vulnerability."""
from __future__ import annotations

import datetime as dt
import sqlite3
import statistics

from . import access

DAYS = 90


def _date(s: str | None) -> dt.date | None:
    try:
        return dt.date.fromisoformat((s or "")[:10])
    except ValueError:
        return None


def view(conn: sqlite3.Connection, srv, scope: access.Scope, days: int = DAYS, today: dt.date | None = None) -> dict:
    today = today or dt.datetime.now(dt.timezone.utc).date()
    since = (today - dt.timedelta(days=days)).isoformat()
    rows = []
    for r in conn.execute(
            "SELECT vuln_id, MIN(priority) AS priority, MAX(severity) AS severity, MAX(title) AS title,"
            " GROUP_CONCAT(DISTINCT target) AS targets, GROUP_CONCAT(DISTINCT pkg) AS pkgs, MIN(first_seen) AS first_seen,"
            " MAX(resolved_at) AS resolved_at, COUNT(*) AS n FROM v_findings_all"
            f" WHERE server_id = ? AND resolved_at >= ? AND {access.tid_sql(scope)}"
            " GROUP BY vuln_id ORDER BY MAX(resolved_at) DESC, vuln_id", (srv["id"], since)):
        d = dict(r)
        a, b = _date(d["first_seen"]), _date(d["resolved_at"])
        d["days_open"] = (b - a).days if a and b else None
        rows.append(d)
    month = today.replace(day=1).isoformat()
    took = [r["days_open"] for r in rows if r["days_open"] is not None]
    # fixed per week, oldest first: (Monday of the week, how many); the week of `today` is the last one
    monday = today - dt.timedelta(days=today.weekday())
    weeks = [(monday - dt.timedelta(weeks=i)).isoformat() for i in range(-(-days // 7), -1, -1)]
    per_week = dict.fromkeys(weeks, 0)
    for r in rows:
        d = _date(r["resolved_at"])
        if d is not None:
            wk = (d - dt.timedelta(days=d.weekday())).isoformat()
            if wk in per_week:
                per_week[wk] += 1
    return {"rows": rows, "days": days, "since": since, "total": len(rows), "weeks": list(per_week.items()),
            "month": sum(1 for r in rows if (r["resolved_at"] or "") >= month),
            "urgent": sum(1 for r in rows if r["priority"] in (1, 2)),
            "median_days": int(statistics.median(took)) if took else None}
