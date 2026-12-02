"""Monthly client report (item 9 / F8): one month of one server, cut to the reader's scope.

build() gathers the numbers (risk then and now, fixed in the month, still open urgent, accepted risks, attacks,
hardening, exposure, coverage notes); routes/report.py shows it as a printable page; send_monthly() mails the
previous month's report on the first days of a month to the server's clients (members without the "Redwood staff"
tick), its managers and the owner, each with his own scope. The AI paragraph (page: staff who see the whole server)
goes into the mail too when it was written (Batch 17), labelled "AI text — check before acting", and only to who
sees the whole server; the mail waits for it at most AI_GRACE and never on an AI error.

Who sees what: the vulnerability sections use the scope's targets (access.tid_sql); attacks and hardening are
the host's (scope.host); exposure is the scope's sites; coverage only for who sees all of the server."""
from __future__ import annotations

import datetime as dt
import logging
import re
import sqlite3

from . import access, accepted, auth, coverage, exposure, fixplan, hostaudit, insights, mailer, posture
from . import servers as servers_mod
from .config import SUPERADMIN_EMAIL, Settings
from .db import kv_get, kv_set, now

log = logging.getLogger("sentinel.report")

RE_MONTH = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")
SEND_DAYS = 3                 # the monthly mail goes out on days 1..SEND_DAYS (a watcher down on the 1st catches up)
LIST_MAX = 25
SWITCH_KEY = "report_mail:{sid}"          # 'off' = no monthly mail for this server (default on)
SENT_KEY = "report_sent:{sid}:{month}:{addr}"


def _today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def previous_month(today: dt.date | None = None) -> str:
    first = (today or _today()).replace(day=1)
    return (first - dt.timedelta(days=1)).strftime("%Y-%m")


def parse_month(value: str | None, today: dt.date | None = None) -> str:
    """A YYYY-MM not after the current month; anything else is the previous month."""
    today = today or _today()
    v = (value or "").strip()
    if RE_MONTH.match(v) and v <= today.strftime("%Y-%m") and v >= "2020-01":
        return v
    return previous_month(today)


def bounds(month: str) -> tuple[dt.date, dt.date]:
    """(first day, first day of the next month)."""
    y, m = int(month[:4]), int(month[5:])
    start = dt.date(y, m, 1)
    return start, (dt.date(y + 1, 1, 1) if m == 12 else dt.date(y, m + 1, 1))


def risk(counts: dict) -> float:
    """The risk score of P1..P4 counts (fixplan.WEIGHT: P1 10, P2 3, P3 0.5)."""
    return round(sum(fixplan.WEIGHT.get(p, 0.0) * counts.get(p, 0) for p in (1, 2, 3, 4)), 1)


# ---------------------------------------------------------------- vulnerabilities
def open_at(conn: sqlite3.Connection, sid: int, scope: access.Scope, day: dt.date) -> dict:
    """Distinct CVEs open at the end of `day` (from the findings history), by best priority, in the scope.
    Accepted ones count here: the history does not keep when an acceptance started."""
    nxt = (day + dt.timedelta(days=1)).isoformat()
    out = {1: 0, 2: 0, 3: 0, 4: 0}
    for (p,) in conn.execute(
            "SELECT MIN(priority) FROM v_findings_all WHERE server_id = ? AND first_seen < ?"
            " AND (resolved_at >= ? OR (resolved_at IS NULL AND active = 1))"
            f" AND {access.tid_sql(scope)} GROUP BY vuln_id",
            (sid, nxt, nxt)):
        out[p] = out.get(p, 0) + 1
    return out


def _stats_at(conn: sqlite3.Connection, sid: int, day: dt.date) -> dict | None:
    """P1..P4 of the server's daily stats row on or before `day` (carried forward), None without one."""
    r = conn.execute("SELECT p1, p2, p3, p4 FROM server_stats WHERE server_id = ? AND day <= ? ORDER BY day DESC"
                     " LIMIT 1", (sid, day.isoformat())).fetchone()
    return {p: r[f"p{p}"] for p in (1, 2, 3, 4)} if r else None


def risk_trend(conn: sqlite3.Connection, sid: int, scope: access.Scope, month: str, today: dt.date) -> dict:
    """Risk at the start of the month (end of the day before) and at its end (today for the running month).
    Whole server: the daily stats (what Fleet's trend shows); a limited scope: the findings history of its
    targets (the stats are per server)."""
    start, nxt = bounds(month)
    before, end = start - dt.timedelta(days=1), min(nxt - dt.timedelta(days=1), today)
    src = "stats"
    a = b = None
    if not scope.limited:
        a, b = _stats_at(conn, sid, before), _stats_at(conn, sid, end)
    if a is None or b is None:
        a, b, src = open_at(conn, sid, scope, before), open_at(conn, sid, scope, end), "history"
    ra, rb = risk(a), risk(b)
    return {"start": a, "end": b, "start_day": before.isoformat(), "end_day": end.isoformat(), "risk_start": ra,
            "risk_end": rb, "delta": round(rb - ra, 1), "source": src,
            "direction": "down" if rb < ra else ("up" if rb > ra else "same")}


def fixed_in(conn: sqlite3.Connection, sid: int, scope: access.Scope, month: str) -> dict:
    start, nxt = bounds(month)
    rows = [dict(r) for r in conn.execute(
        "SELECT vuln_id, MIN(priority) AS priority, GROUP_CONCAT(DISTINCT pkg) AS pkgs, COUNT(DISTINCT target_id) AS"
        " targets, MAX(resolved_at) AS resolved_at FROM v_findings_all WHERE server_id = ? AND resolved_at >= ?"
        f" AND resolved_at < ? AND {access.tid_sql(scope)} GROUP BY vuln_id ORDER BY MIN(priority), vuln_id",
        (sid, start.isoformat(), nxt.isoformat()))]
    by = {p: sum(1 for r in rows if r["priority"] == p) for p in (1, 2, 3, 4)}
    return {"total": len(rows), "urgent": by[1] + by[2], "by_prio": by, "rows": rows[:LIST_MAX]}


URGENT_COLS = ("SELECT vuln_id, MIN(priority) AS priority, MAX(kev) AS kev, GROUP_CONCAT(DISTINCT pkg) AS pkgs,"
               " COUNT(DISTINCT target_id) AS targets, MAX(fixed <> '') AS has_fix, MIN(first_seen) AS first_seen")
URGENT_ORDER = " GROUP BY vuln_id ORDER BY MIN(priority), MAX(kev) DESC, MIN(first_seen), vuln_id"


def open_urgent(conn: sqlite3.Connection, sid: int, scope: access.Scope, month: str | None = None,
                today: dt.date | None = None) -> dict:
    """P1/P2 CVEs open and not accepted: now for the running month (or month=None), at the end of the month for
    a past one (from the findings history; acceptances as they stand today)."""
    today = today or _today()
    nxt = bounds(month)[1] if month else None
    if nxt is None or nxt > today:
        sql, args = (f"{URGENT_COLS} FROM v_findings_due WHERE server_id = ? AND priority <= 2"
                     f" AND {access.tid_sql(scope)}{URGENT_ORDER}"), (sid,)
    else:
        sql = (f"{URGENT_COLS} FROM v_findings_all f WHERE server_id = ? AND priority <= 2 AND first_seen < ?"
               " AND (resolved_at >= ? OR (resolved_at IS NULL AND active = 1))"
               f" AND {access.tid_sql(scope, 'f.target_id')}"
               " AND NOT EXISTS (SELECT 1 FROM accepted_risks a WHERE a.server_id = f.server_id"
               " AND a.vuln_id = f.vuln_id AND (a.target_id IS NULL OR a.target_id = f.target_id)"
               f" AND a.revoked_at IS NULL AND a.expires >= date('now')){URGENT_ORDER}")
        args = (sid, nxt.isoformat(), nxt.isoformat())
    rows = [dict(r) for r in conn.execute(sql, args)]
    return {"total": len(rows), "p1": sum(1 for r in rows if r["priority"] == 1),
            "kev": sum(1 for r in rows if r["kev"]), "fixable": sum(1 for r in rows if r["has_fix"]),
            "rows": rows[:LIST_MAX]}


def accepted_now(conn: sqlite3.Connection, sid: int, scope: access.Scope) -> list[dict]:
    """Active acceptances (CVE, target, reason, until); who accepted them is left out (no staff names)."""
    rows = accepted.listing(conn, sid, tids=scope.tids)
    return [{"vuln_id": r["vuln_id"], "target": r["target"] or "every target", "reason": r["reason"] or "",
             "expires": r["expires"], "open": r["open"], "target_id": r["target_id"]} for r in rows][:LIST_MAX]


def next_steps(conn: sqlite3.Connection, sid: int, scope: access.Scope, n: int = 3) -> list[dict]:
    """The first remedies of the fix plan in the scope."""
    plan = fixplan.build(conn, sid, tids=None if scope.tids is None else set(scope.tids))
    return [{"target": r["target"], "action": r["action"], "cves": r["cves"],
             "p1": (r.get("by_prio") or {}).get(1, 0)} for r in plan["remedies"][:n]]


# ---------------------------------------------------------------- host
def attacks(conn: sqlite3.Connection, sid: int, month: str) -> dict:
    """CrowdSec alerts of the month on the server; blocked = alerts with a ban decision + IP blocks done."""
    start, nxt = bounds(month)
    w, args = "server_id = ? AND created_at >= ? AND created_at < ?", (sid, start.isoformat(), nxt.isoformat())
    by = {r[0]: r[1] for r in conn.execute(f"SELECT severity, COUNT(*) FROM cs_alerts WHERE {w} GROUP BY severity",
                                           args)}
    total = sum(by.values())
    blocked = conn.execute(f"SELECT COUNT(*) FROM cs_alerts WHERE {w} AND decision LIKE 'ban%'", args).fetchone()[0]
    bans = conn.execute("SELECT COUNT(*) FROM actions WHERE server_id = ? AND kind = 'ban_ip' AND status = 'done'"
                        " AND done_at >= ? AND done_at < ?", args).fetchone()[0]
    ips = conn.execute(f"SELECT COUNT(DISTINCT ip) FROM cs_alerts WHERE {w}", args).fetchone()[0]
    top = [dict(r) for r in conn.execute(
        f"SELECT label, severity, COUNT(*) AS n FROM cs_alerts WHERE {w} GROUP BY label ORDER BY n DESC LIMIT 5",
        args)]
    return {"total": total, "by_sev": {s: by.get(s, 0) for s in ("high", "medium", "low")}, "ips": ips,
            "blocked": blocked, "bans": bans, "top": top}


def hardening(settings: Settings, srv) -> dict | None:
    data = hostaudit.load(settings, srv)
    if not data:
        return None
    cs = posture.controls(data, settings, srv)
    sc = posture.score(cs)
    sc["pct"] = round(100 * sc["passed"] / sc["total"]) if sc["total"] else None
    sc["failed_titles"] = [c["title"] for c in cs if c["status"] == "fail"][:6]
    return sc


def exposure_of(conn: sqlite3.Connection, srv, scope: access.Scope, month: str) -> dict | None:
    """Open exposure findings of the scope's sites, and how many were closed in the month."""
    if scope.host:
        sites = None
    else:
        keys = scope.projects or frozenset()
        sites = {s for s, k in hostaudit.vhost_scope(conn, srv["id"]).items() if k in keys}
        if not sites:
            return None
    rows = exposure.open_findings(conn, srv["id"], sites)
    start, nxt = bounds(month)
    closed = [r for r in conn.execute("SELECT site FROM exposure_findings WHERE server_id = ? AND resolved_at >= ?"
                                      " AND resolved_at < ?", (srv["id"], start.isoformat(), nxt.isoformat()))
              if sites is None or r[0] in sites]
    last = exposure.last_run(conn, srv["id"])
    if not rows and not closed and not last:
        return None
    return {"counts": exposure.counts(rows), "rows": [{"site": r["site"], "severity": r["severity"],
                                                       "title": r["title"]} for r in rows[:LIST_MAX]],
            "total": len(rows), "closed": len(closed), "last": (last or {}).get("started_at") or ""}


def coverage_notes(conn: sqlite3.Connection, settings: Settings, srv, scope: access.Scope) -> list[dict] | None:
    if not coverage.sees_all(scope):
        return None
    return [{"label": i.label, "value": i.value, "hint": i.hint, "state": i.state}
            for i in coverage.of_server(conn, settings, srv) if i.state != coverage.OK]


# ---------------------------------------------------------------- the report
def build(conn: sqlite3.Connection, settings: Settings, srv, scope: access.Scope, month: str,
          today: dt.date | None = None) -> dict:
    today = today or _today()
    start, nxt = bounds(month)
    sid = srv["id"]
    snap = insights.snapshot(conn, sid).restrict(scope)
    projects = None if scope.projects is None else sorted(a["name"] for a in snap.areas)
    return {
        "month": month, "label": start.strftime("%B %Y"), "start": start.isoformat(),
        "end": (nxt - dt.timedelta(days=1)).isoformat(), "running": nxt > today,
        "server": servers_mod.label(srv), "slug": srv["slug"], "projects": projects, "whole": not scope.limited,
        "risk": risk_trend(conn, sid, scope, month, today),
        "fixed": fixed_in(conn, sid, scope, month),
        "urgent": open_urgent(conn, sid, scope, month, today),
        "accepted": accepted_now(conn, sid, scope),
        "next": next_steps(conn, sid, scope),
        "attacks": attacks(conn, sid, month) if scope.host else None,
        "hardening": hardening(settings, srv) if scope.host else None,
        "exposure": exposure_of(conn, srv, scope, month),
        "coverage": coverage_notes(conn, settings, srv, scope),
        "generated": now(),
    }


# ---------------------------------------------------------------- AI paragraph (page: staff; mail: whole-server readers, labelled)
RE_AI_KEY = re.compile(r"^report:([a-z0-9][a-z0-9-]{1,39}):(\d{4}-(?:0[1-9]|1[0-2]))$")


def ai_key(srv, month: str) -> str:
    return f"report:{srv['slug']}:{month}"


def ai_key_ok(conn: sqlite3.Connection, user, key: str) -> bool:
    """The report's AI text is drawn from the whole server: Redwood staff who see all of it."""
    m = RE_AI_KEY.match(key)
    if not m or not auth.is_staff(user):
        return False
    srv = next((s for s in servers_mod.visible(conn, user) if s["slug"] == m.group(1)), None)
    return srv is not None and coverage.sees_all(access.view_scope(conn, user, srv, show_all=True))


def ai_server_id(conn: sqlite3.Connection, key: str) -> int | None:
    m = RE_AI_KEY.match(key)
    r = conn.execute("SELECT id FROM servers WHERE slug = ?", (m.group(1),)).fetchone() if m else None
    return r[0] if r else None


def ai_prompt(conn: sqlite3.Connection, settings: Settings, key: str) -> str | None:
    """Aggregates only (no names of people, no other server): the H3 narrative for the client."""
    m = RE_AI_KEY.match(key)
    if not m:
        return None
    srv = conn.execute("SELECT * FROM servers WHERE slug = ?", (m.group(1),)).fetchone()
    if srv is None:
        return None
    r = build(conn, settings, srv, access.FULL, m.group(2))
    facts = {
        "month": r["label"], "risk_start": r["risk"]["risk_start"], "risk_end": r["risk"]["risk_end"],
        "fixed_cves": r["fixed"]["total"], "fixed_urgent": r["fixed"]["urgent"],
        "open_urgent": r["urgent"]["total"], "open_p1": r["urgent"]["p1"], "open_kev": r["urgent"]["kev"],
        "open_urgent_with_fix": r["urgent"]["fixable"],
        "accepted": [{"cve": a["vuln_id"], "reason": a["reason"][:160]} for a in r["accepted"][:8]],
        "attacks": {k: r["attacks"][k] for k in ("total", "by_sev", "blocked", "bans")} if r["attacks"] else None,
        "attack_types": [t["label"] for t in (r["attacks"] or {}).get("top", [])],
        "hardening": {k: r["hardening"][k] for k in ("passed", "total")} if r["hardening"] else None,
        "exposure_open": r["exposure"]["counts"] if r["exposure"] else None,
        "next_steps": [s["action"] for s in r["next"]],
    }
    from .ai import Prompt, _data
    return Prompt("Write a short monthly security summary for the client who owns this server, in plain English, "
            "for a non-technical reader: what was watched, what was fixed, which vulnerabilities stay open and why "
            "(accepted risks with their reason), attacks seen and blocked, hardening and exposure, and end with "
            "three concrete recommendations. Do not name people. Use only these numbers:\n"
            + _data(facts),
            [{"label": "monthly report", "month": m.group(2), "fixed": facts["fixed_cves"],
              "open_urgent": facts["open_urgent"]},
             {"label": "attacks", "total": (facts["attacks"] or {}).get("total", 0)}])


# ---------------------------------------------------------------- the AI paragraph of the mail (Batch 17 #3)
AI_WAIT_DAYS = 1        # day 1: a mail waits for its AI paragraph; from day 2 it goes out without one


def ai_paragraph(conn: sqlite3.Connection, settings: Settings, srv, month: str) -> tuple[str | None, bool]:
    """(plain text, wait): the written, current AI summary of the month, or None. wait=True while the text
    is still coming (queued or running, AI on) so the caller may hold the mail a little."""
    from . import ai
    key = ai_key(srv, month)
    n = ai.note(conn, key)
    if not settings.ai_url or not ai.use_on(conn, "report"):
        return None, False
    if n and n["status"] == "done" and n["text"] and not ai.stale(conn, settings, n):
        return plain(n["text"]), False
    if n and n["status"] == "error":
        return None, False                 # the model failed: the mail goes without it
    if not n or n["status"] == "done":     # not asked yet (the mail ran before the 03:00 batch) or out of date
        n = ai.enqueue(conn, settings, key, "report_mail", prio=ai.PRIO_LOW)
    return None, bool(n and n["status"] in ("pending", "running"))


def plain(md: str) -> str:
    """The Markdown of a model text as plain mail text (no markup, no headings)."""
    out = []
    for line in md.splitlines():
        line = re.sub(r"^#{1,6}\s*", "", line).replace("**", "").replace("`", "")
        if not line.strip().startswith("```"):
            out.append(line.rstrip())
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()


AI_LABEL = ("AI text — check before acting: written by Sentinel's local model from the numbers above; "
            "the numbers are the reference.")


# ---------------------------------------------------------------- monthly mail
def mail_on(conn: sqlite3.Connection, sid: int) -> bool:
    return kv_get(conn, SWITCH_KEY.format(sid=sid), "on") != "off"


def set_mail(conn: sqlite3.Connection, sid: int, on: bool) -> None:
    kv_set(conn, SWITCH_KEY.format(sid=sid), "on" if on else "off")


def recipients(conn: sqlite3.Connection, srv) -> list[dict]:
    """[{address, user, client, kind}]: the server's members without the staff tick (clients) that have an
    e-mail, its managers (Batch 17: staff too), and the owner (SUPERADMIN_EMAIL). Other staff do not get it:
    they read it in Sentinel. kind: 'client', 'manager' or 'owner'."""
    out: dict[str, dict] = {}
    for u in conn.execute("SELECT u.*, m.role AS member_role FROM users u JOIN server_members m ON m.user_id = u.id"
                          " WHERE m.server_id = ? AND u.email IS NOT NULL AND trim(u.email) <> ''"
                          " ORDER BY u.username", (srv["id"],)):
        client = not auth.is_staff(u)
        if client or u["member_role"] == "manager":
            out.setdefault(u["email"].strip().lower(), {"address": u["email"].strip(), "user": u, "client": client,
                                                        "kind": "manager" if u["member_role"] == "manager" else "client"})
    owner = conn.execute("SELECT * FROM users WHERE lower(trim(email)) = ?", (SUPERADMIN_EMAIL,)).fetchone()
    out.setdefault(SUPERADMIN_EMAIL, {"address": SUPERADMIN_EMAIL, "user": owner, "client": False, "kind": "owner"})
    return list(out.values())


def scope_for(conn: sqlite3.Connection, srv, rcpt: dict) -> access.Scope:
    """The scope a recipient's report is cut to: the owner (or an address without an account) sees the whole
    server, a client or manager what Sentinel shows him (a manager: the whole server)."""
    u = rcpt["user"]
    if rcpt["kind"] == "owner" or u is None:
        return access.FULL
    return access.view_scope(conn, u, srv)


def mail_parts(settings: Settings, srv, r: dict, ai_text: str | None = None) -> tuple[str, str, str]:
    """(subject, text, html) of one report mail; ai_text: the AI paragraph, labelled as such (Batch 17 #3)."""
    link = f"{settings.base_url}/s/{srv['slug']}/report?month={r['month']}"
    subject = f"{mailer.subject_prefix(srv)} Security report {r['label']}"
    rk = r["risk"]
    lines = [f"Security report for {r['server']}, {r['label']}" + (f" (projects: {', '.join(r['projects'])})"
                                                                   if r["projects"] is not None else ""),
             f"Risk score: {rk['risk_start']} at the start of the month, {rk['risk_end']} at its end.",
             f"Vulnerabilities fixed this month: {r['fixed']['total']} ({r['fixed']['urgent']} urgent).",
             f"Urgent open at the end of the month: {r['urgent']['total']} ({r['urgent']['p1']} P1, {r['urgent']['kev']} exploited in the wild).",
             f"Accepted risks: {len(r['accepted'])}."]
    if r["attacks"]:
        lines.append(f"Attacks seen: {r['attacks']['total']}, blocked: {r['attacks']['blocked'] + r['attacks']['bans']}.")
    if r["hardening"] and r["hardening"]["total"]:
        lines.append(f"Hardening: {r['hardening']['passed']} of {r['hardening']['total']} controls pass.")
    if r["exposure"]:
        lines.append(f"Seen from the internet: {r['exposure']['total']} open finding(s).")
    if ai_text:
        lines += ["", "Summary (" + AI_LABEL + ")", ai_text]
    lines += ["", f"The full report (printable): {link}"]
    html = mailer.render("report.html", r=r, base_url=settings.base_url, report_link=link, subject=subject,
                         ai_paras=[p for p in (ai_text or "").split("\n\n") if p.strip()], ai_label=AI_LABEL)
    return subject, "\n".join(lines), html


def send_monthly(conn: sqlite3.Connection, settings: Settings, today: dt.date | None = None, send=None) -> list[str]:
    """On days 1..SEND_DAYS: the previous month's report to each recipient of each enabled server, once per
    (server, month, address): a kv mark is written right after each mail, so a crash never mails twice."""
    today = today or _today()
    if today.day > SEND_DAYS:
        return []
    send = send or mailer.send
    month = previous_month(today)
    done = []
    for srv in servers_mod.enabled(conn):
        if mailer._quiet(srv) or not mail_on(conn, srv["id"]):
            continue
        if conn.execute("SELECT 1 FROM runs WHERE server_id = ? LIMIT 1", (srv["id"],)).fetchone() is None:
            continue                       # never scanned: nothing to report
        ai_text, wait = ai_paragraph(conn, settings, srv, month)
        if wait and today.day <= AI_WAIT_DAYS:
            continue                       # the paragraph is being written (03:00 batch): the mail waits for it
        for rc in recipients(conn, srv):
            key = SENT_KEY.format(sid=srv["id"], month=month, addr=rc["address"].lower())
            if kv_get(conn, key):
                continue
            tried = kv_get(conn, key + ":tried")       # a failed address is retried once an hour, not every round
            if tried and tried > (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat():
                continue
            scope = scope_for(conn, srv, rc)
            if scope.tids is not None and not scope.tids and not scope.host:
                continue                   # a client who sees nothing on this server
            if why := mailer.capped(conn, settings, month_only=True):
                log.info("monthly reports held: %s", why)    # no mark is written: they leave once there is room
                return done + [f"held: {why}"]
            r = build(conn, settings, srv, scope, month, today)
            # the paragraph is drawn from the whole server: only for who sees all of it (the owner, a client
            # whose scope is the whole server); never a text about projects the recipient does not see
            subject, text, html = mail_parts(settings, srv, r, ai_text if coverage.sees_all(scope) else None)
            try:
                send(settings, subject, text, html, to=[rc["address"]])
            except Exception as e:      # noqa: BLE001 - one bad address must not stop the others
                log.warning("monthly report to %s failed: %s", rc["address"], e)
                mailer.record(conn, "report", rc["address"], srv["id"], subject, ok=False)
                kv_set(conn, key + ":tried", dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
                conn.commit()
                continue
            mailer.record(conn, "report", rc["address"], srv["id"], subject)
            kv_set(conn, key, now())
            conn.commit()
            done.append(f"{srv['slug']} → {rc['address']}")
    return done
