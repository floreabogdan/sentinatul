"""Data-store checks (plan 05 Tasks 20-22, design §14): the fixed catalogue of read-only MySQL and Redis checks a
probe runs for a project, the approved plan per (server, project, store), the results Sentinel keeps (newest 20 per
check) and the findings it draws from them (new admins, scripts in settings, a Redis dump pointed at cron...).
Sentinel never sends SQL or Redis commands: a read names catalogue ids only; the probe holds the same catalogue."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

from . import db, hostaudit, reads, remotelogs, servers

CATALOGUE: dict = {c["id"]: c for c in json.loads(
    (Path(__file__).with_name("data") / "datastore_checks.json").read_text())["checks"]}
STORES = ("mysql", "redis")
MAX_CHECKS = 20
KEEP_RESULTS = 20
TTL = 300                            # the datastore read kind's answer window (20 checks x 10 s)
CRON_DIRS = ("/var/spool/cron", "/etc/cron.d", "/root/.ssh")
DICT_HOOKS: list = []                # plan 09 appends fn(conn, kind: "host" | "gtm" | "email", value: str) -> bool
TARGET_MAX = 128
ERROR_MAX = 300
VALUE_MAX = 200
LIST_MAX = 5
LIST_COLUMNS = ("hosts", "flags")
RESULT_KEYS = frozenset({"id", "status", "rows", "error"})
RESULT_STATES = ("ok", "error", "denied")
SCRIPT_CHECKS = {"magento.config_scripts": 0, "magento.cms_scripts": 1, "wordpress.options_scripts": 0}
DUMP_FILES = ("root", "authorized_keys")
HIDDEN = "(hidden)"


def checks_for(kind: str, store: str) -> list:
    return [c for c in CATALOGUE.values() if c["store"] == store and ("*" in c["kinds"] or kind in c["kinds"])]


def project_of(conn: sqlite3.Connection, server_id: int, key: str) -> dict | None:
    r = conn.execute("SELECT * FROM projects WHERE server_id = ? AND key = ? AND gone_at IS NULL",
                     (server_id, key)).fetchone()
    return _project(r)


def _project(r) -> dict | None:
    if r is None:
        return None
    p = dict(r)
    try:
        facts = json.loads(p.get("facts") or "{}")
    except ValueError:
        facts = {}
    p["facts"] = facts if isinstance(facts, dict) else {}
    return p


def stores_of(project: dict) -> list:
    rows = (project or {}).get("facts", {}).get("stores") or []
    have = {s.get("store") for s in rows if isinstance(s, dict)}
    return [s for s in STORES if s in have]


def clean_checks(project: dict, store: str, checks) -> list:
    if store not in stores_of(project):
        raise ValueError(f"no {store} store in this project")
    if not isinstance(checks, list) or not 0 < len(checks) <= MAX_CHECKS or len(set(map(str, checks))) != len(checks):
        raise ValueError("pick 1 to 20 checks")
    fit = [c["id"] for c in checks_for(project.get("kind") or "", store)]
    for i in checks:
        if not isinstance(i, str) or i not in fit:
            raise ValueError(f"unknown check: {str(i)[:64]}")
    return [i for i in fit if i in checks]


# ---- findings ------------------------------------------------------------------------------------------------

def _hook(conn, kind: str, value) -> bool:
    return isinstance(value, str) and any(fn(conn, kind, value) for fn in DICT_HOOKS)


def _under(path: str, dirs) -> bool:
    p = str(path or "").rstrip("/")
    return any(p == d or p.startswith(d + "/") for d in dirs)


def findings(conn: sqlite3.Connection, check_id: str, rows: list, previous: list | None) -> list:
    out = []
    if check_id == "mysql.accounts":
        for r in rows:
            if r[0] == "":
                out.append(f"anonymous account @{r[1]}")
            elif r[1] == "%" and r[4] == "yes":
                out.append(f"{r[0]}@% has no password")
    elif check_id == "magento.admins":
        before = {r[0] for r in previous} if previous is not None else None
        for r in rows:
            if before is not None and r[0] not in before:
                out.append(f"new admin {r[0]}")
            if _hook(conn, "email", r[1]):
                out.append(f"admin email on the watch list: {r[1]}")
    elif check_id == "wordpress.admins":
        if previous is not None:
            before = {r[0] for r in previous}
            out += [f"new administrator {r[0]}" for r in rows if r[0] not in before]
    elif check_id in SCRIPT_CHECKS:
        where = SCRIPT_CHECKS[check_id]
        for r in rows:
            hosts, flags = r[-2] or [], r[-1] or []
            out += [f"{f} in {r[where]}" for f in flags]
            out += [f"watch-list host {h} in {r[where]}" for h in hosts if _hook(conn, "host", h)]
    elif check_id == "magento.payment_changes":
        out += [f"payment setting changed: {r[0]} ({r[1]})" for r in rows]
    elif check_id == "redis.config":
        for r in rows:
            if r[0] == "dir" and _under(r[1], CRON_DIRS):
                out.append(f"dump directory is {r[1]}")
            elif r[0] == "dbfilename" and r[1] in DUMP_FILES:
                out.append(f"dump file is named {r[1]}")
    elif check_id == "redis.suspicious":
        out += [f"suspicious key {r[0]} ({r[2]})" for r in rows]
    return out


# ---- the read kind -------------------------------------------------------------------------------------------

def _live_by_name(conn, server_id: int, name) -> dict | None:
    r = conn.execute("SELECT * FROM projects WHERE server_id = ? AND name = ? AND gone_at IS NULL"
                     " ORDER BY key LIMIT 1", (server_id, str(name))).fetchone()
    return _project(r)


def _validate(conn, server, params: dict) -> dict:
    p = _live_by_name(conn, server["id"], params.get("project"))
    if p is None:
        raise ValueError("unknown project")
    store = params.get("store")
    return {"project": p["name"], "store": store, "checks": clean_checks(p, store, params.get("checks"))}


def _value_ok(v, listed: bool) -> bool:
    if listed:
        return isinstance(v, list) and len(v) <= LIST_MAX and all(isinstance(x, str) and len(x) <= VALUE_MAX
                                                                  for x in v)
    if v is None:
        return True
    if isinstance(v, bool):
        return False
    return isinstance(v, int) or (isinstance(v, str) and len(v) <= VALUE_MAX)


def _clean_value(v):
    if isinstance(v, list):
        return [x for x in (remotelogs.clean_line(x) or HIDDEN for x in v)]
    if isinstance(v, str):
        return remotelogs.clean_line(v) or HIDDEN if v else v
    return v


def _check_result(res, cid: str) -> list:
    """The clean rows of one probe result; ValueError("bad result: <id>") for anything off the catalogue shape."""
    c = CATALOGUE[cid]
    bad = ValueError(f"bad result: {cid}")
    if not isinstance(res, dict) or set(res) != RESULT_KEYS or res["id"] != cid:
        raise bad
    if res["status"] not in RESULT_STATES or not isinstance(res["error"], str) or len(res["error"]) > ERROR_MAX:
        raise bad
    rows, cols = res["rows"], list(c["columns"])
    if not isinstance(rows, list) or len(rows) > int(c["max_rows"]):
        raise bad
    for r in rows:
        if not isinstance(r, list) or len(r) != len(cols):
            raise bad
        if not all(_value_ok(v, col in LIST_COLUMNS) for v, col in zip(r, cols)):
            raise bad
    return [[_clean_value(v) for v in r] for r in rows]


def _previous(conn, server_id, key, store, cid, at) -> list | None:
    r = conn.execute("SELECT data FROM datastore_results WHERE server_id = ? AND project_key = ? AND store = ?"
                     " AND check_id = ? AND at < ? AND status IN ('ok', 'finding') ORDER BY at DESC LIMIT 1",
                     (server_id, key, store, cid, at)).fetchone()
    if r is None:
        return None
    try:
        return json.loads(r["data"]).get("rows") or []
    except (ValueError, AttributeError):
        return None


def _on_result(conn, settings, server, row, data: dict) -> str:
    params = json.loads(row["params"])
    key, store, asked = row["project_key"], params["store"], list(params["checks"])
    if not isinstance(data, dict) or set(data) != {"target", "results"}:
        raise ValueError("bad result")
    target, results = data["target"], data["results"]
    if not isinstance(target, str) or len(target) > TARGET_MAX or not isinstance(results, list):
        raise ValueError("bad result")
    if [r.get("id") if isinstance(r, dict) else None for r in results] != asked:
        raise ValueError("bad result: the checks are not the ones asked")
    clean = [(r, _check_result(r, r["id"])) for r in results]          # all checked before anything is stored
    target = remotelogs.clean_line(target) or HIDDEN if target else ""
    at, sid, total = row["requested_at"], server["id"], 0
    for res, rows in clean:
        cid = res["id"]
        found = findings(conn, cid, rows, _previous(conn, sid, key, store, cid, at)) if res["status"] == "ok" else []
        status = "finding" if found else res["status"]
        err = remotelogs.clean_line(res["error"]) or "" if res["error"] else ""
        conn.execute("INSERT OR REPLACE INTO datastore_results(server_id, project_key, store, check_id, at, status,"
                     " data) VALUES(?, ?, ?, ?, ?, ?, ?)",
                     (sid, key, store, cid, at, status,
                      json.dumps({"rows": rows, "error": err, "findings": found, "target": target,
                                  "columns": list(CATALOGUE[cid]["columns"])})))
        conn.execute("DELETE FROM datastore_results WHERE server_id = ? AND project_key = ? AND store = ?"
                     " AND check_id = ? AND at NOT IN (SELECT at FROM datastore_results WHERE server_id = ?"
                     " AND project_key = ? AND store = ? AND check_id = ? ORDER BY at DESC LIMIT ?)",
                     (sid, key, store, cid, sid, key, store, cid, KEEP_RESULTS))
        if found:
            total += 1
            hostaudit.add_event(conn, "datastore", "datastore_finding",
                                "medium" if cid == "magento.payment_changes" else "high",
                                f"{key}: {CATALOGUE[cid]['title']}: {found[0]}", "\n".join(found),
                                ref=f"/project/{key}/data", scope=key, server_id=sid)
    return json.dumps({"target": target, "checks": len(clean), "findings": total})


reads.register(reads.ReadKind("datastore", "datastore", _validate, _on_result, ttl=TTL))


# ---- plans, runs, results ------------------------------------------------------------------------------------

def save_plan(conn, server, project_key, store, checks, weekly, user, ip="") -> list:
    p = project_of(conn, server["id"], project_key)
    if p is None:
        raise ValueError("unknown project")
    ids = clean_checks(p, store, checks)
    conn.execute("INSERT INTO datastore_plans(server_id, project_key, store, checks, weekly, approved_by,"
                 " approved_at) VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server_id, project_key, store) DO UPDATE"
                 " SET checks = excluded.checks, weekly = excluded.weekly, approved_by = excluded.approved_by,"
                 " approved_at = excluded.approved_at",
                 (server["id"], project_key, store, json.dumps(ids), 1 if weekly else 0, user["username"],
                  dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")))
    conn.commit()
    db.audit(conn, user["username"], ip, "datastore plan",
             f"{project_key} {store}: {','.join(ids)} weekly={1 if weekly else 0}", server_id=server["id"])
    return ids


def plan_of(conn, server_id, project_key, store) -> dict | None:
    r = conn.execute("SELECT * FROM datastore_plans WHERE server_id = ? AND project_key = ? AND store = ?",
                     (server_id, project_key, store)).fetchone()
    if r is None:
        return None
    try:
        checks = json.loads(r["checks"])
    except ValueError:
        checks = []
    return {"checks": checks if isinstance(checks, list) else [], "weekly": bool(r["weekly"]),
            "approved_by": r["approved_by"], "approved_at": r["approved_at"]}


def run(conn, settings, server, project_key, store, checks, user, *, now=None) -> str:
    """Queue one datastore read; PermissionError (perm datastore, project=), ValueError (checks, project)."""
    if servers.is_archived(server):
        raise PermissionError("the server is archived")
    p = project_of(conn, server["id"], project_key)
    if p is None:
        raise ValueError("unknown project")
    params = {"project": p["name"], "store": store, "checks": list(checks) if isinstance(checks, list) else checks}
    return reads.request(conn, settings, server, "datastore", params, user, project_key=project_key, now=now)


def can_check(server) -> bool:
    """The probe answers datastore reads: word `reads`, "datastore" in its reads list, not a plain user."""
    info = servers.probe_info(server)
    return (servers.supports(info, "reads") and "datastore" in servers.probe_reads(server)
            and info.get("mode", "root") != "user")


def week_start(now: dt.datetime) -> dt.datetime:
    """Monday 03:00 of now's week, in now's zone (the previous Monday's before 03:00 on a Monday)."""
    day = (now - dt.timedelta(days=now.weekday())).replace(hour=3, minute=0, second=0, microsecond=0)
    return day if day <= now else day - dt.timedelta(days=7)


def run_weekly(conn, settings, now=None) -> int:
    """Ask for the weekly plans' checks once a week from Monday 03:00 (Sentinel host's local time); a probe that
    never answers is asked again once its reads row is trimmed (reads.KEEP), so at most once an hour."""
    now = now if now is not None else dt.datetime.now().astimezone()
    if now.weekday() == 0 and now.hour < 3:
        return 0
    since = reads._iso(week_start(now))
    n = 0
    for p in conn.execute("SELECT * FROM datastore_plans WHERE weekly = 1 ORDER BY server_id, project_key, store"
                          ).fetchall():
        server = servers.get(conn, p["server_id"])
        if server is None or servers.is_archived(server) or not can_check(server):
            continue
        key, store = p["project_key"], p["store"]
        if project_of(conn, server["id"], key) is None:
            continue
        if conn.execute("SELECT 1 FROM datastore_results WHERE server_id = ? AND project_key = ? AND store = ?"
                        " AND at >= ? LIMIT 1", (server["id"], key, store, since)).fetchone():
            continue
        if conn.execute("SELECT 1 FROM reads WHERE server_id = ? AND kind = 'datastore' AND project_key = ?"
                        " AND json_extract(params, '$.store') = ? AND requested_at >= ? LIMIT 1",
                        (server["id"], key, store, since)).fetchone():
            continue
        plan = plan_of(conn, server["id"], key, store)
        try:
            run(conn, settings, server, key, store, plan["checks"], None, now=now)
        except (PermissionError, ValueError):
            continue
        n += 1
    return n


def _result(r) -> dict:
    c = CATALOGUE[r["check_id"]]
    try:
        d = json.loads(r["data"])
    except ValueError:
        d = {}
    return {"id": c["id"], "title": c["title"], "why": c["why"], "columns": list(c["columns"]), "status": r["status"],
            "at": r["at"], "rows": d.get("rows") or [], "error": d.get("error") or "",
            "findings": d.get("findings") or [], "target": d.get("target") or ""}


def latest(conn, server_id, project_key, check_id) -> dict | None:
    if check_id not in CATALOGUE:
        return None
    r = conn.execute("SELECT * FROM datastore_results WHERE server_id = ? AND project_key = ? AND check_id = ?"
                     " ORDER BY at DESC LIMIT 1", (server_id, project_key, check_id)).fetchone()
    return _result(r) if r is not None else None


def results(conn, server_id, project_key, store) -> list:
    out = []
    for c in CATALOGUE.values():
        if c["store"] != store:
            continue
        r = conn.execute("SELECT * FROM datastore_results WHERE server_id = ? AND project_key = ? AND store = ?"
                         " AND check_id = ? ORDER BY at DESC LIMIT 1",
                         (server_id, project_key, store, c["id"])).fetchone()
        if r is not None:
            out.append(_result(r))
    return out


from . import iocmatch  # noqa: E402,F401  plan 09: appends its dictionary hook to DICT_HOOKS (circular imports: here, last)
