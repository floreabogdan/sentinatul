"""Project reports (probe 2.0, plan 08): weekly and monthly periods and the project_reports rows.

A period is 'W2026-48' (ISO week, Monday 00:00 to the next Monday, Bucharest time) or 'M2026-11'
(day 1 00:00 to the next day 1). The data of a row is built by code; the model only words it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass

from . import ai, db, insights, projecthub, projfix, servers

log = logging.getLogger("sentinel.projreports")

RE_PERIOD = re.compile(r"^(?:W(\d{4})-(0[1-9]|[1-4]\d|5[0-3])|M(\d{4})-(0[1-9]|1[0-2]))$")
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December")


def _week(y: int, w: int) -> dt.date:
    return dt.date.fromisocalendar(y, w, 1)             # ValueError for a week the year does not have


def bounds(period: str) -> tuple[dt.datetime, dt.datetime]:
    m = RE_PERIOD.match(period) if isinstance(period, str) else None
    if not m:
        raise ValueError(f"bad period {period!r}")
    if m.group(1):
        a = _week(int(m.group(1)), int(m.group(2)))
        b = a + dt.timedelta(days=7)
    else:
        y, mo = int(m.group(3)), int(m.group(4))
        a = dt.date(y, mo, 1)
        b = dt.date(y + (mo == 12), mo % 12 + 1, 1)
    return (dt.datetime(a.year, a.month, a.day, tzinfo=ai.TZ), dt.datetime(b.year, b.month, b.day, tzinfo=ai.TZ))


def utc_bounds(period: str) -> tuple[str, str, int, int]:
    a, b = (x.astimezone(dt.timezone.utc) for x in bounds(period))
    return a.strftime("%Y-%m-%dT%H:%M:%SZ"), b.strftime("%Y-%m-%dT%H:%M:%SZ"), int(a.timestamp()), int(b.timestamp())


def _wname(d: dt.date) -> str:
    y, w, _ = d.isocalendar()
    return f"W{y}-{w:02d}"


def previous(period: str) -> str:
    a, _ = bounds(period)
    if period[0] == "W":
        return _wname(a.date() - dt.timedelta(days=7))
    d = a.date() - dt.timedelta(days=1)
    return f"M{d.year}-{d.month:02d}"


def last_complete(kind: str, local: dt.datetime) -> str:
    d = local.astimezone(ai.TZ).date() if local.tzinfo else local.date()
    if kind == "W":
        return _wname(d - dt.timedelta(days=7))
    if kind == "M":
        p = d.replace(day=1) - dt.timedelta(days=1)
        return f"M{p.year}-{p.month:02d}"
    raise ValueError(f"bad kind {kind!r}")


def label(period: str) -> str:
    a, b = bounds(period)
    if period[0] == "W":
        last = b - dt.timedelta(days=1)
        return f"Week {int(period[6:])}, {period[1:5]} ({a.day} {MONTHS[a.month - 1][:3]} – {last.day} {MONTHS[last.month - 1][:3]})"
    return f"{MONTHS[a.month - 1]} {a.year}"


def store(conn: sqlite3.Connection, sid: int, pkey: str, period: str, data: dict) -> None:
    bounds(period)
    conn.execute("INSERT OR REPLACE INTO project_reports (server_id, project_key, period, built_at, data) "
                 "VALUES (?,?,?,?,?)", (sid, pkey, period, db.now(), json.dumps(data, sort_keys=True)))
    conn.commit()


def _row(r) -> dict | None:
    if not r:
        return None
    try:
        d = json.loads(r[2])
    except (TypeError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    d["period"], d["built_at"] = r[0], r[1]
    return d


def get(conn: sqlite3.Connection, sid: int, pkey: str, period: str) -> dict | None:
    return _row(conn.execute("SELECT period, built_at, data FROM project_reports WHERE server_id=? AND "
                             "project_key=? AND period=?", (sid, pkey, period)).fetchone())


def latest(conn: sqlite3.Connection, sid: int, pkey: str) -> dict | None:
    for k in ("W", "M"):
        r = conn.execute("SELECT period, built_at, data FROM project_reports WHERE server_id=? AND project_key=? "
                         "AND period LIKE ? ORDER BY period DESC LIMIT 1", (sid, pkey, k + "%")).fetchone()
        if r:
            return _row(r)
    return None


def periods(conn: sqlite3.Connection, sid: int, pkey: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"W": [], "M": []}
    for (p,) in conn.execute("SELECT period FROM project_reports WHERE server_id=? AND project_key=? "
                             "ORDER BY period DESC", (sid, pkey)):
        if p[:1] in out:
            out[p[:1]].append(p)
    return out


# ---------- report blocks: numbers and short labels only, built by code ----------
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
STATE_BLOCKS = ("eol", "config")        # today only: their prev is the stored previous report's now


@dataclass(frozen=True)
class Ctx:
    conn: sqlite3.Connection
    settings: object
    srv: object
    pkey: str
    area: dict | None
    prow: sqlite3.Row | None


def ctx_for(conn: sqlite3.Connection, settings, srv, pkey: str) -> Ctx:
    area = insights.snapshot(conn, srv["id"]).areas_by_key.get(pkey)
    prow = conn.execute("SELECT * FROM projects WHERE server_id = ? AND key = ?", (srv["id"], pkey)).fetchone()
    return Ctx(conn, settings, srv, pkey, area, prow)


def _sev(s) -> str:
    s = (s or "").lower()
    return s if s in SEVERITIES else "unknown"


def b_vulns(ctx: Ctx, period: str) -> dict | None:
    if ctx.area is None:
        return None
    a, b, _, _ = utc_bounds(period)
    tids = [int(t) for t in ctx.area.get("tids") or []]
    out = {f"open_{s}": 0 for s in SEVERITIES} | {"opened": 0, "closed": 0, "fixable": 0, "kev": 0, "top_new": []}
    if not tids:
        return out
    q = ",".join("?" * len(tids))
    rows = ctx.conn.execute(
        f"SELECT vuln_id, pkg, fixed, severity, kev, first_seen, resolved_at FROM v_findings_all "
        f"WHERE target_id IN ({q}) AND first_seen < ?", (*tids, b)).fetchall()
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    open_: dict[str, dict] = {}
    opened: dict[str, dict] = {}
    closed: set[str] = set()
    for r in rows:
        vid, sev = r["vuln_id"], _sev(r["severity"])
        if r["resolved_at"] is None or r["resolved_at"] >= b:
            o = open_.setdefault(vid, {"sev": sev, "fixable": False, "kev": False})
            if rank[sev] < rank[o["sev"]]:
                o["sev"] = sev
            o["fixable"] |= bool(r["fixed"])
            o["kev"] |= bool(r["kev"])
        elif a <= r["resolved_at"] < b:
            closed.add(vid)
        if r["first_seen"] >= a:
            n = opened.setdefault(vid, {"id": vid, "pkg": r["pkg"], "severity": sev})
            if rank[sev] < rank[n["severity"]]:
                n["severity"] = sev
    for o in open_.values():
        out[f"open_{o['sev']}"] += 1
    out["opened"], out["closed"] = len(opened), len(closed - set(open_))
    out["fixable"] = sum(o["fixable"] for o in open_.values())
    out["kev"] = sum(o["kev"] for o in open_.values())
    out["top_new"] = sorted(opened.values(), key=lambda x: (rank[x["severity"]], x["id"]))[:10]
    return out


def b_eol(ctx: Ctx, period: str) -> dict | None:
    from . import eol
    if ctx.area is None:
        return None
    rows = [r for r in eol.items(ctx.conn, insights.snapshot(ctx.conn, ctx.srv["id"]), dt.date.today())
            if r.get("project") == ctx.area.get("name")]
    out = {k: sum(r.get("status") == k for r in rows) for k in ("eol", "ending", "unknown")}
    out["items"] = [{"item": r.get("item"), "version": r.get("version"), "status": r.get("status")}
                    for r in rows if r.get("status") != "supported"][:10]
    return out


def b_config(ctx: Ctx, period: str) -> dict | None:
    from . import aiproj
    try:
        from . import configrules
    except ImportError:
        return None
    hub = aiproj._hub(ctx.conn, ctx.settings, ctx.srv, ctx.pkey)
    if hub is None:
        return None
    c = configrules.counts(configrules.evaluate(hub))
    return {k: c.get(k, 0) for k in ("high", "medium", "low")}


def b_errors(ctx: Ctx, period: str) -> dict | None:
    a, b, _, _ = utc_bounds(period)
    sid = ctx.srv["id"]
    new = ctx.conn.execute("SELECT source, count, sample FROM error_sigs WHERE server_id = ? AND project_key = ? "
                           "AND first_seen >= ? AND first_seen < ? ORDER BY count DESC, sig",
                           (sid, ctx.pkey, a, b)).fetchall()
    seen = ctx.conn.execute("SELECT COUNT(*) FROM error_sigs WHERE server_id = ? AND project_key = ? "
                            "AND first_seen < ? AND last_seen >= ?", (sid, ctx.pkey, b, a)).fetchone()[0]
    return {"new": len(new), "seen": seen,
            "top": [{"source": projfix._clean(r["source"]), "count": r["count"],
                     "sample": projfix._clean(ai.clean(r["sample"] or ""))[:120]} for r in new[:5]]}


def b_containers(ctx: Ctx, period: str) -> dict | None:
    _, _, a, b = utc_bounds(period)
    sid = ctx.srv["id"]
    ev = ctx.conn.execute("SELECT at, action, container, image, exit_code FROM docker_events WHERE server_id = ? "
                          "AND project_key = ? AND at < ? ORDER BY at", (sid, ctx.pkey, b)).fetchall()
    inside = [e for e in ev if e["at"] >= a]
    n = {k: sum(e["action"] == k for e in inside) for k in ("start", "create", "oom")}
    last: dict[str, str] = {}
    changes: set[tuple[str, str]] = set()
    for e in ev:
        if e["action"] != "create":
            continue
        if e["at"] >= a and e["container"] in last and last[e["container"]] != e["image"]:
            changes.add((e["container"], e["image"]))
        last[e["container"]] = e["image"]
    running = ctx.conn.execute("SELECT COUNT(*) FROM containers WHERE server_id = ? AND project_key = ? "
                               "AND gone_at IS NULL", (sid, ctx.pkey)).fetchone()[0]
    return {"restarts": max(0, n["start"] - n["create"]),
            "died": sum(e["action"] == "die" and e["exit_code"] not in (None, 0) for e in inside),
            "oom": n["oom"], "image_changes": len(changes), "running": running}


def b_uptime(ctx: Ctx, period: str) -> dict | None:
    _, _, a, b = utc_bounds(period)
    try:
        sites = json.loads(ctx.prow["facts"] or "{}").get("sites") if ctx.prow else None
    except (TypeError, ValueError, AttributeError):
        sites = None
    out = []
    for site in [s for s in sites or [] if isinstance(s, str)]:
        r = ctx.conn.execute("SELECT SUM(n), SUM(ok), SUM(ms_avg * n) FROM site_hours WHERE server_id = ? "
                             "AND site = ? AND hour >= ? AND hour < ?", (ctx.srv["id"], site, a, b)).fetchone()
        if r[0]:
            out.append({"site": site, "ok_pct": round(100 * r[1] / r[0], 1),
                        "ms_avg": round((r[2] or 0) / r[0])})
    if not out:
        return None
    return {"sites": out, "worst_ok_pct": min(x["ok_pct"] for x in out)}


def b_git(ctx: Ctx, period: str) -> dict | None:
    a, b, _, _ = utc_bounds(period)
    rows = ctx.conn.execute("SELECT at, head, dirty, behind FROM project_git WHERE server_id = ? AND key = ? "
                            "AND at < ? ORDER BY at", (ctx.srv["id"], ctx.pkey, b)).fetchall()
    if not rows:
        return None
    deploys = sum(1 for i, r in enumerate(rows) if i and r["at"] >= a and r["head"] != rows[i - 1]["head"])
    return {"deploys": deploys, "dirty": rows[-1]["dirty"] or 0, "behind": rows[-1]["behind"] or 0}


def b_traffic(ctx: Ctx, period: str) -> dict | None:
    if not ctx.conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'traffic_site_hours'").fetchone():
        return None
    _, _, a, b = utc_bounds(period)
    sites = [s for s in (_facts(ctx).get("sites") or []) if isinstance(s, str)]
    if not sites:
        return None
    q = ",".join("?" * len(sites))
    r = ctx.conn.execute(f"SELECT SUM(reqs), SUM(suspicious), SUM(attack_hits) FROM traffic_site_hours "
                         f"WHERE server_id = ? AND site IN ({q}) AND hour >= ? AND hour < ?",
                         (ctx.srv["id"], *sites, a, b)).fetchone()
    if r[0] is None:                  # no traffic row in the period (no shipped web logs): no block, not zeros
        return None
    if not r[0]:
        return {"requests": 0, "suspicious_pct": 0.0, "attack_hits": r[2] or 0}
    return {"requests": r[0], "suspicious_pct": round(100 * (r[1] or 0) / r[0], 1), "attack_hits": r[2] or 0}


def b_actions(ctx: Ctx, period: str) -> dict | None:
    a, b, _, _ = utc_bounds(period)
    rows = ctx.conn.execute("SELECT status, COUNT(*) FROM actions WHERE server_id = ? AND "
                            "json_valid(params) AND json_extract(params, '$.project') = ? AND done_at >= ? "
                            "AND done_at < ? GROUP BY status", (ctx.srv["id"], ctx.pkey, a, b)).fetchall()
    n = dict(tuple(r) for r in rows)
    return {"done": n.get("done", 0), "failed": n.get("failed", 0)}


def b_events(ctx: Ctx, period: str) -> dict | None:
    a, b, _, _ = utc_bounds(period)
    base = f"/s/{ctx.srv['slug']}/project/{ctx.pkey}"
    rows = ctx.conn.execute("SELECT kind, COUNT(*) FROM events WHERE server_id = ? AND ts >= ? AND ts < ? AND "
                            "(ref = ? OR substr(ref, 1, ?) = ?) GROUP BY kind ORDER BY kind",
                            (ctx.srv["id"], a, b, base, len(base) + 1, base + "/")).fetchall()
    by_kind = {r[0]: r[1] for r in rows}
    return {"total": sum(by_kind.values()), "by_kind": by_kind}


def b_datastore(ctx: Ctx, period: str) -> dict | None:
    sid = ctx.srv["id"]
    if not ctx.conn.execute("SELECT 1 FROM datastore_plans WHERE server_id = ? AND project_key = ?",
                            (sid, ctx.pkey)).fetchone():
        return None
    a, b, _, _ = utc_bounds(period)
    r = ctx.conn.execute("SELECT COUNT(DISTINCT check_id), SUM(status = 'finding') FROM datastore_results "
                         "WHERE server_id = ? AND project_key = ? AND at >= ? AND at < ?", (sid, ctx.pkey, a, b)).fetchone()
    return {"checks_run": r[0] or 0, "findings": r[1] or 0}


def _facts(ctx: Ctx) -> dict:
    try:
        f = json.loads(ctx.prow["facts"] or "{}") if ctx.prow else {}
    except (TypeError, ValueError):
        f = {}
    return f if isinstance(f, dict) else {}


BLOCKS = {"vulns": b_vulns, "eol": b_eol, "config": b_config, "errors": b_errors, "containers": b_containers,
          "uptime": b_uptime, "git": b_git, "traffic": b_traffic, "actions": b_actions, "events": b_events,
          "datastore": b_datastore}
NOT_CHANGE = ("running", "dirty", "behind")
WEEKLY_AT = "02:00"         # Monday: the week before
MONTHLY_AT = "02:30"        # day 1: the month before


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def build(conn: sqlite3.Connection, settings, srv, pkey: str, period: str) -> dict:
    ctx = ctx_for(conn, settings, srv, pkey)
    before = previous(period)
    stored = get(conn, srv["id"], pkey, before)
    blocks: dict[str, dict] = {}
    for name, fn in BLOCKS.items():
        now_ = fn(ctx, period)
        if now_ is None:
            continue
        if name in STATE_BLOCKS:
            prev = (((stored or {}).get("blocks") or {}).get(name) or {}).get("now")
        else:
            prev = fn(ctx, before)
        delta = ({k: now_[k] - prev[k] for k in now_ if k in prev and _num(now_[k]) and _num(prev[k])}
                 if isinstance(prev, dict) else None)
        blocks[name] = {"now": now_, "prev": prev, "delta": delta}
    if any(b["prev"] is not None for b in blocks.values()):
        changed = any(v != 0 for b in blocks.values() for k, v in (b["delta"] or {}).items() if k not in NOT_CHANGE)
    else:
        changed = any(_num(v) and v != 0 for n, b in blocks.items() if n not in STATE_BLOCKS
                      for k, v in b["now"].items() if k not in NOT_CHANGE)
    a, b_ = bounds(period)
    data = {"version": 1, "period": period, "label": label(period), "from": a.isoformat(), "to": b_.isoformat(),
            "blocks": blocks, "changed": bool(changed),
            "data_hash": hashlib.sha256(json.dumps(blocks, sort_keys=True).encode()).hexdigest()[:16]}
    store(conn, srv["id"], pkey, period, data)
    return data


def build_due(conn: sqlite3.Connection, settings, at: dt.datetime | None = None) -> int:
    from . import aiproj
    local = (at or dt.datetime.now(dt.timezone.utc)).astimezone(ai.TZ)
    built = 0
    for kind, sch in (("W", ai.Schedule("reports-w", WEEKLY_AT, lambda *a: [], weekday=0)),
                      ("M", ai.Schedule("reports-m", MONTHLY_AT, lambda *a: [], monthly=True))):
        sl = ai.slot(sch, local)
        if sl is None or local - sl > dt.timedelta(hours=ai.CATCH_UP_HOURS):
            continue
        period = last_complete(kind, sl)
        mark = f"projreports:built:{period}"
        if db.kv_get(conn, mark):
            continue
        start = utc_bounds(period)[0]
        for srv in servers.enabled(conn):
            if servers.is_archived(srv):
                continue
            keys = [r[0] for r in conn.execute("SELECT key FROM projects WHERE server_id = ? AND (gone_at IS NULL "
                                               "OR gone_at >= ?) ORDER BY key", (srv["id"], start))]
            for pkey in keys:
                if not aiproj.RE_PKEY.match(pkey):
                    continue
                try:
                    data = build(conn, settings, srv, pkey, period)
                    built += 1
                    if data["changed"] and settings.ai_url and ai.use_on(conn, "preport"):
                        ai.enqueue(conn, settings, aiproj.preport_key(srv, pkey, period), "report_built",
                                   prio=ai.PRIO_LOW)
                except Exception as e:  # noqa: BLE001 - one bad project never stops the others
                    conn.rollback()
                    log.warning("project report %s %s/%s failed: %s", period, srv["slug"], pkey, e)
        db.kv_set(conn, mark, db.now())
        conn.commit()
    return built


RE_FIRST = re.compile(r"^(.*?[.!?])(?:\s|$)", re.S)


def first_sentence(text: str) -> str:
    """Up to the first '.', '!' or '?' followed by a space or the end; at most 300 characters."""
    t = (text or "").strip()
    m = RE_FIRST.match(t)
    return (m.group(1) if m else t)[:300]


def paragraph(conn: sqlite3.Connection, settings, srv, pkey: str, period: str) -> str | None:
    """The plain text of a done, not stale preport note; never queues, never waits."""
    from . import aiproj, report
    n = ai.note(conn, aiproj.preport_key(srv, pkey, period))
    if not n or n["status"] != "done" or not n.get("text") or ai.stale(conn, settings, n):
        return None
    return report.plain(n["text"]).strip() or None


# ---------------------------------------------------------------- Reports tab (plan 08 Task 17)
TILES = (("vulns", "open_critical", "Critical open", "down"), ("vulns", "open_high", "High open", "down"),
         ("vulns", "opened", "New vulnerabilities", "down"), ("vulns", "closed", "Fixed", "up"),
         ("errors", "new", "New error signatures", "down"), ("containers", "died", "Container crashes", "down"),
         ("uptime", "worst_ok_pct", "Worst site uptime %", "up"), ("git", "deploys", "Deploys", "up"),
         ("events", "total", "Events", "down"))
BLOCK_LABELS = {"vulns": "Vulnerabilities", "eol": "End of life", "config": "Configuration", "errors": "Log errors",
                "containers": "Containers", "uptime": "Site uptime", "git": "Git", "traffic": "Traffic",
                "actions": "Actions", "events": "Events", "datastore": "Data stores"}


def tiles(data: dict | None) -> list[dict]:
    """{"label", "value", "delta", "dir"} per tile whose block is present; delta "+1" / "-2.5" or None."""
    out = []
    blocks = (data or {}).get("blocks") or {}
    for block, field, lbl, _better in TILES:
        b = blocks.get(block)
        if not b or field not in (b.get("now") or {}):
            continue
        d = (b.get("delta") or {}).get(field)
        out.append({"label": lbl, "value": b["now"][field], "delta": f"{d:+g}" if _num(d) and d != 0 else None,
                    "dir": "up" if _num(d) and d > 0 else "down"})
    return out


def _pick(conn, sid: int, pkey: str, want: str | None) -> tuple[dict[str, list[str]], str | None]:
    ps = periods(conn, sid, pkey)
    if want and RE_PERIOD.match(want) and want in ps[want[0]]:
        return ps, want
    return ps, (ps["W"] or ps["M"] or [None])[0]


def tab_build(request, hub) -> dict:
    key, srv = hub.area["key"], hub.srv
    ps, period = _pick(hub.conn, srv["id"], key, request.query_params.get("period"))
    r = get(hub.conn, srv["id"], key, period) if period else None
    akey = None
    if r is not None:
        from . import aiproj
        akey = aiproj.preport_key(srv, key, period)
    v = ai.view(hub.conn, hub.settings, akey) if akey and hub.settings and hub.settings.ai_url else None
    return {"periods": ps, "period": period, "r": r, "tiles": tiles(r), "ai": v, "labels": BLOCK_LABELS,
            "period_labels": {p: label(p) for k in ps for p in ps[k]}, "has_project": hub.conn.execute("SELECT 1 FROM projects WHERE server_id = ? AND key = ?",
                                            (srv["id"], key)).fetchone() is not None}


TAB = projecthub.Tab(id="reports", label="Reports", icon="file-text", order=110, build=tab_build,
                     template="project/reports.html", parent="more")
projecthub.register_tab(TAB)


# ---------------------------------------------------------------- weekly mail (plan 08 Task 18)
MAIL_AT = "08:00"           # Monday: the week before, after the 02:00 build and the night's AI texts
MAIL_SENT = "weekly_projects_sent:{period}:{addr}"
MAIL_FOOTER = "Change this mail on your account page (Mail: Weekly project report)."


def _weekly(conn: sqlite3.Connection, settings, srv, pkey: str, period: str) -> tuple[list[str], bool] | None:
    from . import links
    row = get(conn, srv["id"], pkey, period)
    if not row or not row.get("changed"):
        return None
    p = conn.execute("SELECT name FROM projects WHERE server_id = ? AND key = ?", (srv["id"], pkey)).fetchone()
    lines = [f"{(p and p['name']) or pkey} ({srv['name']})"]
    text = paragraph(conn, settings, srv, pkey, period)
    if text:
        lines.append("  " + first_sentence(text))
    else:
        nums = "; ".join(f"{t['label']} {t['value']} ({t['delta']})" for t in tiles(row) if t["delta"])
        if nums:
            lines.append("  " + nums)
    lines.append("  " + (settings.base_url or "").rstrip("/") + links.report(srv["slug"], pkey, period))
    return lines, bool(text)


def weekly_lines(conn: sqlite3.Connection, settings, srv, pkey: str, period: str) -> list[str] | None:
    """The mail lines of one project: name (server), the AI's first sentence or the changed numbers, the link.
    None when the report is missing or nothing changed."""
    w = _weekly(conn, settings, srv, pkey, period)
    return w[0] if w else None


def send_weekly(conn: sqlite3.Connection, settings, at: dt.datetime | None = None) -> list[str]:
    """Monday 08:00 (catch-up 72 h): one mail per address with the projects it follows whose numbers changed.
    Never waits for an AI text. Returns the addresses mailed, plus "held: <reason>" when the cap stopped it."""
    from . import mailer, mailkinds, report
    local = (at or dt.datetime.now(dt.timezone.utc)).astimezone(ai.TZ)
    sl = ai.slot(ai.Schedule("weekly-mail", MAIL_AT, lambda *a: [], weekday=0), local)
    if sl is None or local - sl > dt.timedelta(hours=ai.CATCH_UP_HOURS):
        return []
    period = last_complete("W", sl)
    who: dict[str, tuple[str, list]] = {}
    for srv in servers.enabled(conn):
        if servers.is_archived(srv) or mailer._quiet(srv):
            continue
        keys = [r[0] for r in conn.execute("SELECT project_key FROM project_reports WHERE server_id = ? AND period = ?"
                                           " ORDER BY project_key", (srv["id"], period))]
        if not keys:
            continue
        for addr, scopes in mailer.recipients(conn, settings, srv):
            if mailkinds.for_address(conn, addr, srv["id"]).get("weekly_projects") != "on":
                continue
            mine = [(srv, k) for k in keys if "*" in scopes or "server" in scopes or k in scopes]
            if mine:
                who.setdefault(addr.lower(), (addr, []))[1].extend(mine)
    out: list[str] = []
    now_utc = local.astimezone(dt.timezone.utc)
    hour_ago = (now_utc - dt.timedelta(hours=1)).isoformat()
    for low in sorted(who):
        addr, items = who[low]
        mark = MAIL_SENT.format(period=period, addr=low)
        tried = db.kv_get(conn, mark + ":tried")
        if db.kv_get(conn, mark) or (tried and tried > hour_ago):
            continue
        lines, used_ai = [], False
        for srv, pkey in items:
            w = _weekly(conn, settings, srv, pkey, period)
            if w:
                lines.extend(w[0])
                used_ai = used_ai or w[1]
        if not lines:
            continue
        if reason := mailer.capped(conn, settings, month_only=True):
            log.info("weekly project mail held: %s", reason)
            return out + [f"held: {reason}"]
        if used_ai:
            lines.insert(0, report.AI_LABEL)
        subject = f"Weekly project report — {label(period)}"
        text = "\n".join(lines) + "\n\n" + MAIL_FOOTER
        try:
            mailer.post(conn, settings, "weekly_projects", addr, subject, text, server_id=None)
        except Exception as e:  # noqa: BLE001 - one bad address never stops the others
            log.warning("weekly project mail to %s failed: %s", addr, e)
            db.kv_set(conn, mark + ":tried", now_utc.isoformat())
            conn.commit()
            continue
        db.kv_set(conn, mark, db.now())
        conn.commit()
        out.append(addr)
    return out
