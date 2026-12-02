"""Probe 2.0 live data on the project pages (plan 04): the Overview live strip, the Containers and Sites tabs.
Everything reads the server-scoped live tables for the hub's project only (no other project's names leak)."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from . import live, projecthub

WORD = "beat"
MAX_SITES = 200
SITE_FRESH = 3600
ATTACK_WINDOW = 86400


def key_of(hub) -> str:
    return (hub.project["key"] or "") if hub.project is not None else ""


def sites_of(hub) -> list[str]:
    """The project's sites (projects.facts["sites"]), valid names only, first MAX_SITES."""
    key = key_of(hub)
    if not key:
        return []
    row = hub.conn.execute("SELECT facts FROM projects WHERE server_id = ? AND key = ?",
                           (hub.srv["id"], key)).fetchone()
    try:
        sites = json.loads(row["facts"] or "{}").get("sites") if row else None
    except (ValueError, AttributeError):
        return []
    out: list[str] = []
    for s in sites if isinstance(sites, list) else []:
        if isinstance(s, str) and len(s) <= 253 and live.RE_SITE.fullmatch(s) and s not in out:
            out.append(s)
            if len(out) == MAX_SITES:
                break
    return out


def names_of(hub) -> list[str]:
    key = key_of(hub)
    if not key:
        return []
    return [r["name"] for r in hub.conn.execute(
        "SELECT name FROM containers WHERE server_id = ? AND project_key = ? AND gone_at IS NULL ORDER BY name",
        (hub.srv["id"], key))]


def _targets(text) -> set[str]:
    """cs_alerts.targets: a JSON list of names, else names split on commas and spaces; lowercased, cut 253."""
    if not isinstance(text, str) or not text:
        return set()
    try:
        v = json.loads(text)
    except ValueError:
        v = None
    items = v if isinstance(v, list) else re.split(r"[,\s]+", text)
    return {x.strip().lower()[:253] for x in items if isinstance(x, str) and x.strip()}


def _newest_site(conn, sid: int, site: str, since: int):
    return conn.execute("SELECT status, error FROM site_samples WHERE server_id = ? AND site = ? AND at >= ?"
                        " ORDER BY at DESC LIMIT 1", (sid, site, since)).fetchone()


def site_up(row) -> bool:
    return row is not None and row["status"] is not None and 200 <= row["status"] < 400 and not row["error"]


def strip(hub) -> dict:
    def build():
        conn, sid, key = hub.conn, hub.srv["id"], key_of(hub)
        out = {"on": False, "word": WORD, "sites_up": 0, "sites_total": 0, "up": 0, "total": 0, "deploy": "",
               "errors": 0, "attacks": 0}
        if not key or live.last_beat(conn, sid) is None:
            return out
        now = int(time.time())
        sites, names = sites_of(hub), names_of(hub)
        states = live.container_states(conn, sid)
        out["on"] = True
        out["sites_total"] = len(sites)
        out["sites_up"] = sum(site_up(_newest_site(conn, sid, s, now - SITE_FRESH)) for s in sites)
        out["total"] = len(names)
        out["up"] = sum(1 for n in names if isinstance(states.get(n), dict) and states[n].get("state") == "running")
        at = conn.execute("SELECT MAX(at) FROM docker_events WHERE server_id = ? AND project_key = ?"
                          " AND action IN ('create', 'start')", (sid, key)).fetchone()[0]
        if at is not None:
            out["deploy"] = dt.datetime.fromtimestamp(at, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
        out["errors"] = conn.execute("SELECT COUNT(*) FROM error_sigs WHERE server_id = ? AND project_key = ?"
                                     " AND state = 'new'", (sid, key)).fetchone()[0]
        mine, since = set(sites), live.iso(now - ATTACK_WINDOW)
        if mine:
            out["attacks"] = sum(1 for r in conn.execute(
                "SELECT targets FROM cs_alerts WHERE server_id = ? AND created_at >= ?", (sid, since))
                if _targets(r["targets"]) & mine)
        return out
    return projecthub.memo(hub, "live_strip", build)


# ---- Containers tab: sparklines; Sites tab: response-time chart (Task 14) ----

SPARK_SECONDS = 86400
CHART_HOURS = 168
RAW_SPARK = 300            # raw samples drawn when there are fewer than 2 hourly points


def _off() -> dict:
    return {"on": False, "word": WORD, "rows": []}


def _on(hub) -> bool:
    return bool(key_of(hub)) and live.last_beat(hub.conn, hub.srv["id"]) is not None


def containers(hub) -> dict:
    def build():
        if not _on(hub):
            return _off()
        from . import links, svg
        conn, sid, key, slug = hub.conn, hub.srv["id"], key_of(hub), hub.srv["slug"]
        now = int(time.time())
        states, rows = live.container_states(conn, sid), []
        for name in names_of(hub):
            st = states.get(name) if isinstance(states.get(name), dict) else {}
            samples = conn.execute("SELECT cpu, mem, mem_limit FROM container_samples WHERE server_id = ?"
                                   " AND container = ? AND at >= ? ORDER BY at", (sid, name, now - SPARK_SECONDS)
                                   ).fetchall()
            last = samples[-1] if samples else conn.execute(
                "SELECT cpu, mem, mem_limit FROM container_samples WHERE server_id = ? AND container = ?"
                " ORDER BY at DESC LIMIT 1", (sid, name)).fetchone()
            restarts = conn.execute("SELECT COUNT(*) FROM docker_events WHERE server_id = ? AND container = ?"
                                    " AND action = 'die' AND at >= ?", (sid, name, now - 86400)).fetchone()[0]
            rows.append({"name": name, "state": st.get("state") or "", "health": st.get("health") or "",
                         "cpu": last["cpu"] if last else None, "mem": last["mem"] if last else None,
                         "mem_limit": last["mem_limit"] if last else None, "restarts": restarts,
                         "cpu_spark": svg.spark([r["cpu"] for r in samples if r["cpu"] is not None], cls="p1"),
                         "mem_spark": svg.spark([r["mem"] for r in samples if r["mem"] is not None], cls="p2"),
                         "href": links.container(slug, key, name)})
        return {"on": True, "word": WORD, "rows": rows}
    return projecthub.memo(hub, "live_containers", build)


def _ok(status, error) -> bool:
    return status is not None and 200 <= status < 400 and not error


def sites(hub) -> dict:
    def build():
        if not _on(hub):
            return _off()
        from . import links, svg
        conn, sid, slug = hub.conn, hub.srv["id"], hub.srv["slug"]
        now = int(time.time())
        since = now - now % 3600 - CHART_HOURS * 3600
        rows = []
        checked = {r[0] for r in conn.execute("SELECT site FROM exposure_sites WHERE server_id = ?", (sid,))}
        for site in sites_of(hub):
            last = conn.execute("SELECT status, ms, tls_days, error FROM site_samples WHERE server_id = ? AND site = ?"
                                " ORDER BY at DESC LIMIT 1", (sid, site)).fetchone()
            hours = conn.execute("SELECT hour, n, ok, ms_avg FROM site_hours WHERE server_id = ? AND site = ?"
                                 " AND hour >= ? ORDER BY hour", (sid, site, since)).fetchall()
            after = hours[-1]["hour"] + 3600 if hours else since
            raw = conn.execute("SELECT at, status, ms, error FROM site_samples WHERE server_id = ? AND site = ?"
                               " AND at >= ? ORDER BY at", (sid, site, after)).fetchall()
            n = sum(h["n"] for h in hours) + len(raw)
            ok = sum(h["ok"] for h in hours) + sum(_ok(r["status"], r["error"]) for r in raw)
            points = {h["hour"]: h["ms_avg"] for h in hours if h["ms_avg"] is not None}
            open_hours: dict[int, list[int]] = {}
            for r in raw:
                if r["ms"] is not None:
                    open_hours.setdefault(r["at"] - r["at"] % 3600, []).append(r["ms"])
            for h, ms in open_hours.items():
                points[h] = round(sum(ms) / len(ms))
            if len(points) >= 2:
                hs = sorted(points)
                chart = svg.lines([{"values": [points[h] for h in hs], "cls": "p1", "name": "ms"}],
                                  [dt.datetime.fromtimestamp(h, dt.timezone.utc).strftime("%d %H:00") for h in hs],
                                  aria=f"Response time of {site}")
            else:
                chart = svg.spark([r["ms"] for r in raw[-RAW_SPARK:] if r["ms"] is not None], cls="p1")
            rows.append({"site": site, "status": last["status"] if last else None, "ms": last["ms"] if last else None,
                         "tls_days": last["tls_days"] if last else None, "error": last["error"] if last else "",
                         "uptime": round(100 * ok / n) if n else None, "chart": chart, "href": links.site(slug, site) if site in checked else ""})
        return {"on": True, "word": WORD, "rows": rows}
    return projecthub.memo(hub, "live_sites", build)
