"""Traffic pages (probe 2.0, plan 09, design §10): the Project → Traffic tab and the server page /s/<slug>/traffic.
Both read the hourly roll-ups of sentinel/traffic.py (traffic_site_hours, traffic_ip_hours, traffic_hits) for the
sites the user may see: a site belongs to the project its vhost belongs to; a site of no project (the server's own
or an unknown one) is shown only to users who see the host. Charts are server-side SVG, no script."""
from __future__ import annotations

import datetime as dt
import sqlite3
import time
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import access, exposure, hostaudit, links, projecthub, svg, traffic

PERIODS = {"24h": (24, 1), "7d": (168, 6), "30d": (720, 24)}   # (hours, hours per bar): 24, 28, 30 bars
TOP = 10
PAGE = "/traffic"


def period_of(raw: str | None) -> str:
    return raw if raw in PERIODS else "24h"


def sites_for(conn, user, srv) -> dict[str, str]:
    """site → project key ("" = host) of the sites of srv the user may see."""
    scope = access.view_scope(conn, user, srv)
    if scope == access.NOTHING:
        return {}
    vh = hostaudit.vhost_scope(conn, srv["id"]) or {}
    all_sites = dict(vh)
    for (site,) in conn.execute("SELECT DISTINCT site FROM traffic_site_hours WHERE server_id = ?", (srv["id"],)):
        all_sites.setdefault(site, "")
    out = {}
    for site, key in all_sites.items():
        key = key or ""
        if (key == "" and scope.host) or (key != "" and (scope.projects is None or key in scope.projects)):
            out[site] = key
    return out


def _now_hour() -> int:
    return int(time.time()) // 3600


def _label(hour: int, per: int) -> str:
    t = dt.datetime.fromtimestamp(hour * 3600, dt.timezone.utc)
    return t.strftime("%d %b %H:00") if per < 24 else t.strftime("%d %b")


def summary(conn, server_id: int, sites: list[str], period: str, now_hour: int, slug: str,
            ip_links: bool = True) -> dict:
    """ip_links: link each address to its dossier (only for users with host_view, who may open /ip/<addr>)."""
    hours, per = PERIODS[period_of(period)]
    start = now_hour - hours + 1
    n = hours // per
    q = ",".join("?" * len(sites)) or "NULL"
    args = (server_id, *sites, start, now_hour)
    where = f"server_id = ? AND site IN ({q}) AND hour >= ? AND hour <= ?"
    reqs = [0] * n
    susp = [0] * n
    hot = set()
    total = {"reqs": 0, "suspicious": 0, "attack_hits": 0}
    for r in conn.execute(f"SELECT hour, reqs, suspicious, attack_hits, wave FROM traffic_site_hours WHERE {where}",
                          args):
        i = min(n - 1, max(0, (r["hour"] - start) // per))
        reqs[i] += r["reqs"]
        susp[i] += r["suspicious"]
        if r["wave"]:
            hot.add(i)
        total["reqs"] += r["reqs"]
        total["suspicious"] += r["suspicious"]
        total["attack_hits"] += r["attack_hits"]
    soft = sorted(set(sites) & exposure.soft404_sites(conn, server_id))          # next6 plan 04
    if soft:        # a site that answers 200 for any address: its attack hits mean nothing
        q2 = ",".join("?" * len(soft))
        total["attack_hits"] -= conn.execute(
            f"SELECT COALESCE(SUM(attack_hits), 0) FROM traffic_site_hours WHERE server_id = ? AND site IN ({q2}) "
            f"AND hour >= ? AND hour <= ?", (server_id, *soft, start, now_hour)).fetchone()[0]
    labels = [_label(start + i * per, per) for i in range(n)]
    first_day = dt.datetime.fromtimestamp(start * 3600, dt.timezone.utc).date().isoformat()
    patterns = [dict(r) for r in conn.execute(
        f"SELECT p.value, p.family, p.severity, SUM(h.hits) AS hits, "
        f"SUM(CASE WHEN h.status_class = '2xx' THEN h.hits ELSE 0 END) AS answered "
        f"FROM traffic_hits h JOIN traffic_patterns p ON p.id = h.pattern_id "
        f"WHERE h.server_id = ? AND h.site IN ({q}) AND h.day >= ? GROUP BY p.id ORDER BY hits DESC, p.value LIMIT ?",
        (server_id, *sites, first_day, TOP))]
    addresses = []
    for r in conn.execute(
            f"SELECT ip, SUM(reqs) AS reqs, MAX(score_max) AS score_max, GROUP_CONCAT(flags) AS flags "
            f"FROM traffic_ip_hours WHERE {where} GROUP BY ip ORDER BY MAX(score_max) DESC, SUM(reqs) DESC, ip LIMIT ?",
            (*args, TOP)):
        flags = sorted({f for f in (r["flags"] or "").split(",") if f})
        addresses.append({"ip": r["ip"], "url": links.ip(slug, r["ip"]) if ip_links else "", "reqs": r["reqs"],
                          "score_max": r["score_max"], "flags": flags})
    g = conn.execute(
        f"SELECT COALESCE(SUM(reqs), 0), COALESCE(SUM(CASE WHEN ',' || flags || ',' LIKE '%,good,%' THEN reqs "
        f"ELSE 0 END), 0) FROM traffic_ip_hours WHERE {where}", args).fetchone()
    waves = []
    for r in conn.execute(f"SELECT hour, site, ips, new_ips, top_tpl FROM traffic_site_hours WHERE {where} AND wave = 1 "
                          f"ORDER BY hour DESC, site", args):
        waves.append({"hour": dt.datetime.fromtimestamp(r["hour"] * 3600, dt.timezone.utc).isoformat(timespec="minutes"),
                      "site": r["site"], "site_url": links.site(slug, r["site"]), "ips": r["ips"],
                      "new": round(100 * (r["new_ips"] or 0) / r["ips"]) if r["ips"] else 0, "top_tpl": r["top_tpl"]})
    return {**total,
            "share": round(100 * total["suspicious"] / total["reqs"], 1) if total["reqs"] else 0.0,
            "chart": svg.bars(reqs, labels, "Requests per bar", hot=hot),
            "chart_susp": svg.bars(susp, labels, "Suspicious requests per bar"),
            "patterns": patterns, "addresses": addresses,
            "good_share": round(100 * g[1] / g[0], 1) if g[0] else 0.0,
            "waves": waves,
            "soft_sites": soft, "not_counted": bool(soft) and len(soft) == len(set(sites)),      # next6 plan 04
            "retention": "address rows keep 14 days" if period == "30d" else "",
            "rule": {"ips": traffic.WAVE_IPS, "new": round(traffic.WAVE_NEW * 100),
                     "single": round(traffic.WAVE_SINGLE * 100), "growth": traffic.WAVE_GROWTH}}


def _has_rows(conn, server_id: int, sites: list[str]) -> bool:
    if not sites:
        return False
    q = ",".join("?" * len(sites))
    return conn.execute(f"SELECT 1 FROM traffic_site_hours WHERE server_id = ? AND site IN ({q}) LIMIT 1",
                        (server_id, *sites)).fetchone() is not None


def build_tab(request, hub) -> dict:
    period = period_of(request.query_params.get("period"))
    key = hub.area["key"]
    sites = sorted(s for s, k in sites_for(hub.conn, hub.user, hub.srv).items() if k == key)
    t = None
    if _has_rows(hub.conn, hub.srv["id"], sites):
        t = summary(hub.conn, hub.srv["id"], sites, period, _now_hour(), hub.srv["slug"],
                    access.can(hub.conn, hub.user, hub.srv, "host_view"))
    return {"t": t, "period": period, "sites": sites, "periods": list(PERIODS),
            "all_url": links._sp(hub.srv["slug"], PAGE + "?" + urlencode({"period": period}))}


def register(app: FastAPI, h) -> None:
    @app.get(PAGE, response_class=HTMLResponse)
    def traffic_page(request: Request, period: str = "", site: str = "", user=Depends(h.current_user),
                     conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        if not srv or access.view_scope(conn, user, srv) == access.NOTHING:
            raise HTTPException(404, "Not found.")
        period = period_of(period)
        visible = sites_for(conn, user, srv)
        if site and site not in visible:      # an unknown or hidden site: drop the filter, never echo it
            return RedirectResponse(links._sp(srv["slug"], PAGE) + "?" + urlencode({"period": period}), status_code=303)
        chosen = [site] if site else sorted(visible)
        slug = srv["slug"]
        now_hour = _now_hour()
        t = (summary(conn, srv["id"], chosen, period, now_hour, slug, access.can(conn, user, srv, "host_view"))
             if _has_rows(conn, srv["id"], chosen) else None)
        hours, _per = PERIODS[period]
        start = now_hour - hours + 1
        soft_set = exposure.soft404_sites(conn, srv["id"])          # next6 plan 04
        per_site = []
        for s in sorted(visible):
            r = conn.execute("SELECT COALESCE(SUM(reqs), 0), COALESCE(SUM(suspicious), 0), "
                             "COALESCE(SUM(attack_hits), 0), COALESCE(SUM(wave), 0) FROM traffic_site_hours "
                             "WHERE server_id = ? AND site = ? AND hour >= ? AND hour <= ?",
                             (srv["id"], s, start, now_hour)).fetchone()
            if not r[0] and not r[2]:
                continue
            per_site.append({"site": s, "url": links.site(slug, s), "reqs": r[0],
                             "share": round(100 * r[1] / r[0], 1) if r[0] else 0.0, "attack_hits": r[2], "soft404": s in soft_set,
                             "waves": r[3], "filter": links._sp(slug, PAGE) + "?" + urlencode({"period": period, "site": s})})
        period_links = [(p, links._sp(slug, PAGE) + "?" + urlencode({"period": p, **({"site": site} if site else {})}))
                        for p in PERIODS]
        return h.render(request, "traffic.html", user, conn=conn, srv=srv, slug=slug, t=t, period=period,
                        site=site, per_site=per_site, period_links=period_links,
                        all_link=links._sp(slug, PAGE) + "?" + urlencode({"period": period}))
