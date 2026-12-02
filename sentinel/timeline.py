"""What happened on one server, newest first: one list merged from tables that already exist
(runs, events, actions, accepted_risks, probe_updates, audit, cs_alerts). Read only; no table of its own.

Who sees what mirrors the existing pages, through the user's access.Scope: findings, events,
actions and accepted risks of the scope's targets/projects only; host events, host actions, probe
updates and CrowdSec (local server only) only with the host; audit rows only for who may act on the host
(owner, manager)."""
from __future__ import annotations

import datetime as dt
import re
import json
import sqlite3

from . import accepted, access, links, mutes, nav, triage

DEFAULT_DAYS = 7
MAX_DAYS = 90
SOURCE_LIMIT = 5000      # per source and window: a runaway table cannot make the page slow

# type key -> chip label, in chip order
TYPES = {"scan": "Scans", "event": "Events", "action": "Actions", "risk": "Accepted risks",
         "probe": "Probe updates", "audit": "Audit", "attacks": "CrowdSec"}

SEV_TAG = {"critical": "red", "high": "red", "medium": "orange"}
PROBE_TAG = {"confirmed": "green", "rolled_back": "red", "refused": "red", "swapped": "orange", "downloaded": "blue"}
ACTION_TAG = {"done": "green", "failed": "red", "rejected": "", "expired": "", "approved": "orange",
              "proposed": "orange"}


def clamp_days(days: int) -> int:
    return min(max(int(days or DEFAULT_DAYS), 1), MAX_DAYS)


def since_iso(days: int, now: dt.datetime) -> str:
    return (now - dt.timedelta(days=days)).isoformat(timespec="seconds")


def types_for(srv, admin: bool, host: bool = True) -> list[str]:
    return [t for t in TYPES if (t != "audit" or admin) and (t != "probe" or host)
            and (t != "attacks" or host)]


def utc_iso(ts) -> str:
    """One format for every source ('…Z', naive or '+02:00' all become '…+00:00') so the merged
    list sorts right as strings; unparsable values are kept as they are."""
    if not ts:
        return ""
    try:
        t = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return str(ts)
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def with_server(href: str | None, slug: str) -> str | None:
    """Pin a server-page link to this server (/s/<slug>/...); other links (admin pages) stay as they are."""
    if not href or not nav.is_server_page(href):
        return href
    return nav.server_path(slug, href)


def _row(ts, typ, title, tag="", label="", detail="", href=None, who="", ip="") -> dict:
    return {"ts": utc_iso(ts), "type": typ, "title": title, "tag": tag, "label": label or typ,
            "detail": detail or "", "href": href, "who": who or "", "ip": ip or ""}


def _local_link(ref) -> str | None:
    """Event refs are in-app paths ("/access", "/check/..."); anything else is not linked."""
    ref = ref or ""
    return ref if ref.startswith("/") and ref[1:2] not in ("/", "\\") and "\\" not in ref else None


def _scans(conn, sid, since, scope) -> list[dict]:
    mine = access.tid_sql(scope, "f.target_id")
    new = {r[0]: r[1] for r in conn.execute(
        "SELECT f.first_seen, COUNT(*) FROM findings f JOIN targets t ON t.id = f.target_id"
        f" WHERE t.server_id = ? AND f.first_seen >= ? AND {mine} GROUP BY f.first_seen", (sid, since))}
    gone = {r[0]: r[1] for r in conn.execute(
        "SELECT f.resolved_at, COUNT(*) FROM findings f JOIN targets t ON t.id = f.target_id"
        f" WHERE t.server_id = ? AND f.resolved_at >= ? AND {mine} GROUP BY f.resolved_at", (sid, since))}
    out = []
    for r in conn.execute("SELECT id, hostname, collected_at, imported_at FROM runs WHERE server_id = ?"
                          " AND imported_at >= ? ORDER BY imported_at DESC LIMIT ?", (sid, since, SOURCE_LIMIT)):
        # findings are stamped with the import time (sentinel/importer.py), so these are this run's changes
        n, g = new.get(r["imported_at"], 0), gone.get(r["imported_at"], 0)
        out.append(_row(r["imported_at"], "scan", f"Scan imported ({r['hostname'] or 'unknown host'})",
                        "blue", "scan", f"collected {(r['collected_at'] or '?')[:16].replace('T', ' ')}"
                        f" · {n} new finding(s) · {g} resolved",
                        "/findings?sort=first&dir=desc" if n else None))
    return out


def _events(conn, sid, since, scope, slug) -> list[dict]:
    allowed = None if not scope.limited else set(scope.projects or ()) | ({"server"} if scope.host else set())
    return [dict(_row(r["ts"], "event", r["title"], SEV_TAG.get(r["severity"] or "", "blue"), r["severity"] or "event",
                      (r["detail"] or "")[:200], links.event(slug, r)), eid=r["id"], kind=r["kind"])
            for r in conn.execute("SELECT id, kind, ts, severity, title, detail, ref, scope FROM events WHERE server_id = ?"
                                  " AND ts >= ? ORDER BY ts DESC LIMIT ?", (sid, since, SOURCE_LIMIT))
            if allowed is None or allowed & set((r["scope"] or "server").split(","))]


def _params(raw) -> dict:
    try:
        p = json.loads(raw or "{}")
    except ValueError:
        return {}
    return p if isinstance(p, dict) else {}


def _actions(conn, sid, since, scope, slug) -> list[dict]:
    out, names = [], access.scope_containers(conn, sid, scope)
    for a in conn.execute("SELECT id, kind, summary, status, proposed_by, proposed_at, decided_by, decided_at,"
                          " done_at, result, params, CASE WHEN json_valid(params) THEN json_extract(params, '$.ip') END AS ip FROM actions WHERE server_id = ? AND (proposed_at >= ? OR"
                          " decided_at >= ? OR done_at >= ?) ORDER BY proposed_at DESC LIMIT ?",
                          (sid, since, since, since, SOURCE_LIMIT)):
        if not access.sees_action(scope, a["kind"], _params(a["params"]), names):
            continue
        href, what = links.action(slug, a["id"]), a["summary"] or a["kind"]
        steps = [(a["proposed_at"], "proposed", a["proposed_by"], "")]
        if a["decided_at"]:
            st = a["status"] if a["status"] in ("rejected", "expired") else "approved"
            steps.append((a["decided_at"], st, a["decided_by"] if st != "expired" else "", ""))
        if a["done_at"] and a["status"] in ("done", "failed"):
            steps.append((a["done_at"], a["status"], "", (a["result"] or "")[:200]))
        ip = a["ip"] if isinstance(a["ip"], str) and "/" not in a["ip"] else ""   # a single IP gets a dossier link
        out += [_row(ts, "action", f"Action {st}: {what}", ACTION_TAG.get(st, ""), st, detail, href, who, ip)
                for ts, st, who, detail in steps if ts and ts >= since]
    return out


def _risks(conn, sid, since, now, scope, slug) -> list[dict]:
    """Acceptances of the scope's targets, and those for every target (NULL) of the server."""
    out, day0 = [], since[:10]
    mine = accepted.in_tids_sql(scope.tids)
    for a in conn.execute(
            "SELECT a.*, t.name AS target FROM accepted_risks a LEFT JOIN targets t ON t.id = a.target_id"
            f" WHERE a.server_id = ? AND {mine} AND (a.created_at >= ? OR a.revoked_at >= ?"
            " OR (a.revoked_at IS NULL AND a.expires >= ? AND a.expires < ?))"
            " ORDER BY a.id DESC LIMIT ?", (sid, since, since, day0, now.date().isoformat(), SOURCE_LIMIT)):
        href, scope = links.cve(slug, a["vuln_id"]), a["target"] or "all targets"
        steps = [(a["created_at"], "accepted", a["created_by"], f"{scope} until {a['expires']}: {a['reason']}")]
        if a["revoked_at"]:
            steps.append((a["revoked_at"], "revoked", a["revoked_by"], scope))
        else:     # accepted through the `expires` day (inclusive): it counts again from the next midnight UTC
            end = dt.date.fromisoformat(a["expires"]) + dt.timedelta(days=1)
            ts = f"{end.isoformat()}T00:00:00+00:00"
            if ts <= now.isoformat(timespec="seconds"):
                steps.append((ts, "expired", "", scope))
        out += [_row(ts, "risk", f"Risk {st}: {a['vuln_id']}", "blue" if st == "accepted" else "", st,
                     detail[:200], href, who) for ts, st, who, detail in steps if ts and ts >= since]
    return out


def _probe_updates(conn, sid, since, link: bool) -> list[dict]:
    """What the server's probe reported about its self-updates (probe_updates, sentinel/probeupdates.py)."""
    return [_row(r["recorded_at"], "probe", f"probe {r['state'].replace('_', ' ')} seq {r['seq']}"
                 + (f" ({r['version']})" if r["version"] else ""), PROBE_TAG.get(r["state"], ""), r["state"],
                 (r["reason"] or "")[:200], f"/admin/servers/{sid}#probe" if link else None)
            for r in conn.execute("SELECT u.*, p.version FROM probe_updates u LEFT JOIN probe_releases p ON p.seq = u.seq"
                                  " WHERE u.server_id = ? AND u.recorded_at >= ? ORDER BY u.id DESC LIMIT ?",
                                  (sid, since, SOURCE_LIMIT))]


def _audit(conn, srv, since) -> list[dict]:
    """Entries about this server (audit.server_id), plus old rows without a server whose detail names
    this server's slug as a word (written before the column; the back-fill keeps NULL when unsure)."""
    slug = srv["slug"]
    word = re.compile(rf"(?<![\w-]){re.escape(slug)}(?![\w-])")
    return [_row(r["ts"], "audit", r["action"], "", "audit", r["detail"], f"/audit?on={srv['id']}", r["username"])
            for r in conn.execute("SELECT ts, username, action, detail, server_id FROM audit WHERE ts >= ?"
                                  " AND (server_id = ? OR (server_id IS NULL AND instr(detail, ?) > 0))"
                                  " ORDER BY id DESC LIMIT ?", (since, srv["id"], slug, SOURCE_LIMIT))
            if r["server_id"] is not None or word.search(r["detail"] or "")]


def _attacks(conn, since, server_id) -> list[dict]:
    """CrowdSec alerts of this server, one row per day."""
    out = []
    for r in conn.execute("SELECT substr(created_at, 1, 10) AS d, COUNT(*) AS n, MAX(created_at) AS last,"
                          " SUM(severity = 'high') AS high, COUNT(DISTINCT ip) AS ips FROM cs_alerts"
                          " WHERE created_at >= ? AND server_id = ? GROUP BY d ORDER BY d DESC", (since, server_id)):
        out.append(_row(r["last"], "attacks", f"{r['n']} CrowdSec alert(s) on {r['d']}",
                        "red" if r["high"] else "orange", "crowdsec",
                        f"{r['high']} high · {r['ips']} IP(s) · last at {r['last'][11:16]} UTC",
                        f"/threats?day={r['d']}#alerts"))
    return out


def build(conn: sqlite3.Connection, srv, scope: access.Scope, can_host_act: bool, days: int,
          now: dt.datetime | None = None, probe_link: bool = False) -> dict:
    """All entries of the window for this server that `scope` covers; audit rows only with
    can_host_act; probe updates only with the host, linked to the server page only with probe_link
    (who may open it). The caller filters by type and pages."""
    now = now or dt.datetime.now(dt.timezone.utc)
    since, sid = since_iso(days, now), srv["id"]
    allowed = types_for(srv, can_host_act, scope.host)
    rows: list[dict] = []
    if "scan" in allowed:
        rows += _scans(conn, sid, since, scope)
    if "event" in allowed:
        rows += _events(conn, sid, since, scope, srv["slug"])
    if "action" in allowed:
        rows += _actions(conn, sid, since, scope, srv["slug"])
    if "risk" in allowed:
        rows += _risks(conn, sid, since, now, scope, srv["slug"])
    if "probe" in allowed:
        rows += _probe_updates(conn, sid, since, probe_link)
    if "audit" in allowed:
        rows += _audit(conn, srv, since)
    if "attacks" in allowed:
        rows += _attacks(conn, since, srv["id"])
    for r in rows:
        r["href"] = with_server(r["href"], srv["slug"])
    rows.sort(key=lambda r: r["ts"], reverse=True)
    counts = {t: sum(1 for r in rows if r["type"] == t) for t in allowed}
    return {"rows": rows, "counts": counts, "types": allowed, "since": since, "triage": _triage(conn, sid, rows)}


def _triage(conn: sqlite3.Connection, sid: int, rows: list[dict]) -> dict[str, int] | None:
    """Event rows get their triage status (`triage`) and `muted` (sentinel/mutes.py); the counts per status for
    the status bar, None without events."""
    ev = [r for r in rows if r.get("eid")]
    if not ev:
        return None
    got, quiet = triage.states(conn, "event", [r["eid"] for r in ev]), mutes.muted_kinds(conn, sid)
    from . import deploys
    any_deploy = conn.execute("SELECT 1 FROM deploys WHERE server_id = ? LIMIT 1", (sid,)).fetchone() is not None
    for r in ev:
        r["triage"] = got.get(str(r["eid"]), {}).get("status", "new")
        r["muted"] = r["kind"] in quiet
        # a label only (research #14): nothing is hidden, a critical event stays critical
        r["deploy"] = deploys.label(deploys.near(conn, sid, r["ts"])) if any_deploy else ""
    return triage.counts(conn, "event", [r["eid"] for r in ev])
