"""Fleet path templates (plan 09, design §12.3): every scored request that matched no approved pattern counts
under its path template; a template requested on AUTO_SERVERS servers, AUTO_HITS times in AUTO_DAYS days and never
answered (2xx or 3xx) becomes an `auto` dictionary row (family scanner, P_AUTO points, never an event). A template
is attacker text: it becomes a literal only when it passes trafficdict.valid; no regex is ever built."""
from __future__ import annotations

import datetime as dt
import sqlite3

from . import trafficdict

AUTO_SERVERS = 3          # design §12.3
AUTO_HITS = 50            # requests in AUTO_DAYS
AUTO_DAYS = 7
KEEP_DAYS = 8             # traffic_template_days
KEEP_NEW_DAYS = 30        # a `new` template not seen for 30 days is deleted
TEMPLATES_MAX = 50_000    # rows of traffic_templates; past it only templates of unanswered requests are added
AUTO_LABEL = "auto: requested on {servers} servers, {hits} times in 7 days, never answered"


def literal_of(template: str):
    """("path", template) without placeholders, ("prefix", up to the last "/") when only the last segment has
    one and the prefix keeps two segments; None otherwise or when the value is not a valid literal."""
    t = template or ""
    if "{" not in t:
        out = ("path", t)
    else:
        cut = t.rindex("/") + 1
        prefix = t[:cut]
        if "{" in prefix or len([x for x in prefix.split("/") if x]) < 2:
            return None
        out = ("prefix", prefix)
    return out if trafficdict.valid(*out) else None


def flush(conn: sqlite3.Connection, counts: dict, days: dict, now: dt.datetime) -> int:
    """Adds the round's counters; returns how many new templates were dropped (table full)."""
    ts = now.isoformat(timespec="seconds")
    room = TEMPLATES_MAX - conn.execute("SELECT COUNT(*) FROM traffic_templates").fetchone()[0]
    dropped = 0
    for t, (hits, s2, s4, sample) in counts.items():
        cur = conn.execute("UPDATE traffic_templates SET hits = hits + ?, s2 = s2 + ?, s4 = s4 + ?, last_seen = ? "
                           "WHERE template = ?", (hits, s2, s4, ts, t))
        if cur.rowcount:
            continue
        if room > 0 or s2 == 0:
            conn.execute("INSERT INTO traffic_templates(template, hits, s2, s4, servers, sites, first_seen, last_seen, "
                         "sample) VALUES(?, ?, ?, ?, 1, 1, ?, ?, ?)", (t, hits, s2, s4, ts, ts, sample))
            room -= 1
        else:
            dropped += 1
    for (t, day, sid, site), n in days.items():
        conn.execute("INSERT INTO traffic_template_days(template, day, server_id, site, hits) VALUES(?, ?, ?, ?, ?) "
                     "ON CONFLICT(template, day, server_id, site) DO UPDATE SET hits = hits + excluded.hits",
                     (t, day, sid, site, n))
    return dropped


def _answered(conn, kind: str, value: str) -> bool:
    if kind == "path":
        return conn.execute("SELECT 1 FROM traffic_templates WHERE template = ? AND s2 > 0", (value,)).fetchone() is not None
    rows = conn.execute("SELECT template FROM traffic_templates WHERE s2 > 0 AND substr(template, 1, ?) = ?",
                        (len(value), value)).fetchall()
    return any(literal_of(r[0]) == (kind, value) for r in rows)


def refresh(conn: sqlite3.Connection, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now - dt.timedelta(days=AUTO_DAYS)).date().isoformat()
    out = {"auto_added": 0, "auto_dropped": 0, "pruned": 0}
    for r in conn.execute("SELECT template, COUNT(DISTINCT server_id) n, COUNT(DISTINCT server_id || '/' || site) s "
                          "FROM traffic_template_days WHERE day >= ? GROUP BY template", (since,)).fetchall():
        conn.execute("UPDATE traffic_templates SET servers = ?, sites = ? WHERE template = ?", (r["n"], r["s"], r["template"]))
    rows = conn.execute(
        "SELECT d.template, d.h, d.n FROM (SELECT template, SUM(hits) h, COUNT(DISTINCT server_id) n "
        "FROM traffic_template_days WHERE day >= ? GROUP BY template HAVING n >= ? AND h >= ?) d "
        "JOIN traffic_templates t ON t.template = d.template WHERE t.s2 = 0 ORDER BY d.template",
        (since, AUTO_SERVERS, AUTO_HITS)).fetchall()
    for r in rows:
        lit = literal_of(r["template"])
        if lit is None:
            continue
        if trafficdict.propose(conn, lit[0], lit[1], "scanner", AUTO_LABEL.format(servers=r["n"], hits=r["h"]),
                               "auto", severity="low", state="auto") is not None:
            out["auto_added"] += 1
    for r in conn.execute("SELECT id, kind, value FROM traffic_patterns WHERE state = 'auto' AND source = 'auto'").fetchall():
        if _answered(conn, r["kind"], r["value"]):
            conn.execute("DELETE FROM traffic_patterns WHERE id = ?", (r["id"],))
            out["auto_dropped"] += 1
    if out["auto_added"] or out["auto_dropped"]:
        trafficdict.bump(conn)
    conn.execute("DELETE FROM traffic_template_days WHERE day < ?",
                 ((now - dt.timedelta(days=KEEP_DAYS)).date().isoformat(),))
    out["pruned"] = conn.execute("DELETE FROM traffic_templates WHERE state = 'new' AND last_seen < ?",
                                 ((now - dt.timedelta(days=KEEP_NEW_DAYS)).isoformat(timespec="seconds"),)).rowcount
    return out
