"""The project hub (design §9.2): /project/{key} and its path tabs. Each tab is a real link rendered on the server
(no JavaScript needed); only the requested tab is built. Later plans add one Tab under `# ---- project tabs ----`."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import access as useraccess
from .. import accepted, ai, hostaudit, insights, links, magentoadv, projecthub, projfix, timeline
from .. import logsview, projectactions, projectview
from .. import dataview
from .. import configtab
from .. import aiproj
from .. import livepages, verdict  # next6 plan 05: the verdict line of the Overview
from .. import live as livedata  # final review: sites down = live.site_states, as the site page
from ..projecthub import Tab
from .. import trafficpages  # plan 09
from sentinel import fixorders, projectlinks
from sentinel import nav, servers  # plan 10: fix-order route
from . import exposure as exposure_routes
from . import indicators as indicator_routes

_H = None                     # the h namespace, set by register()


def hub_for(request: Request, key: str, user, conn: sqlite3.Connection, srv) -> projecthub.Hub:
    """The hub of one project, as this user may see it; 404 when the project is unknown or not his (a developer
    may open any project of his server, his toggle only filters lists)."""
    snap = insights.snapshot(conn, srv["id"]).restrict(useraccess.perm_scope(conn, user, srv))
    a = snap.areas_by_key.get(key)
    if a is None:       # outside the user's projects looks the same as a project that does not exist
        raise HTTPException(404, "Unknown project on this server.")
    hub = projecthub.Hub(conn, _H.settings if _H else None, user, srv, snap, a)
    hub.project = projectview.project_of(hub)
    hub.links = projectlinks.view(conn, user, srv, key)                         # plan 10
    hub.area = {**hub.area, "links": hub.links}                                 # plan 10: a copy, never the cache
    hub.fix_order = fixorders.view(conn, user, srv, key, hub.links)             # plan 10
    return hub


def _marks(hub) -> str:
    return ",".join("?" * len(hub.area["tids"]))


def area_rows(hub) -> list:
    """Grouped P1-P3 findings of the project's targets, most urgent first (at most 60)."""
    def rows():
        if not hub.area["tids"]:
            return []
        from ..web import grouped
        return hub.conn.execute(grouped(f"server_id = ? AND priority <= 3 AND target_id IN ({_marks(hub)})", 60),
                                (hub.srv["id"], *hub.area["tids"])).fetchall()
    return projecthub.memo(hub, "rows", rows)


def n_accepted(hub) -> int:
    """Distinct vulnerabilities with an active accepted risk on the project's targets."""
    def count():
        if not hub.area["tids"] or not accepted.count_active(hub.conn, hub.srv["id"]):
            return 0
        return hub.conn.execute(
            f"SELECT COUNT(DISTINCT vuln_id) FROM v_findings f WHERE server_id = ? AND target_id IN ({_marks(hub)})"
            f" AND EXISTS (SELECT 1 FROM accepted_risks a WHERE a.server_id = f.server_id"
            f" AND a.vuln_id = f.vuln_id AND (a.target_id IS NULL OR a.target_id = f.target_id)"
            f" AND a.{accepted.ACTIVE})",
            (hub.srv["id"], *hub.area["tids"])).fetchone()[0]
    return projecthub.memo(hub, "n_accepted", count)


def fix_data(hub) -> dict:
    """{"fix_text", "upd_pkgs", "ai_v"}: the fix prompt, the packages to update and the AI summary view."""
    def build():
        key, slug = hub.area["key"], hub.srv["slug"]
        pf = projfix.gather(hub.conn, hub.settings, hub.srv, hub.snap, hub.area)
        tids_of: dict[str, set] = {}       # insertion order kept, as the old dict.fromkeys
        for f in pf["fixes"]:
            for c in f["changes"]:
                tids_of.setdefault(c["pkg"], set()).update(f["tids"])
        upd_pkgs = [{"pkg": p, "tid": next(iter(t)) if len(t) == 1 else None} for p, t in tids_of.items()]
        fix_text = projfix.render(pf, hub.settings.base_url + links.findings(slug, area=key, p=4, fix=1))
        akey = ai.project_key(hub.srv, key)
        ai_v = ai.view(hub.conn, hub.settings, akey) if ai.RE_KEY.match(akey) else None
        return {"fix_text": fix_text, "upd_pkgs": upd_pkgs, "ai_v": ai_v}
    return projecthub.memo(hub, "fix", build)


def tab_context(request: Request, hub, tab: Tab) -> dict:
    a, key, srv = hub.area, hub.area["key"], hub.srv
    bar = projecthub.bar(hub, tab.id)          # next6 plan 05: the 8 entries; `tabs` stays for project/actions.html
    base = {"hub": hub, "a": a, "key": key, "tab": tab,
            "tabs": [(t, projecthub.badge_of(hub, t)) for t in projecthub.visible(hub)],
            "bar": bar, "sub": projecthub.sub_of(bar),
            "slug": srv["slug"],
            "ind": indicator_routes.section(hub.conn, hub.settings, hub.user, srv, key),
            "exp": exposure_routes.section(hub.conn, hub.user, srv, key),
            "urgent": (a["counts"][1] or 0) + (a["counts"][2] or 0)}
    return base | tab.build(request, hub)


def container_of(hub, name: str) -> dict | None:
    """The container of this project called `name`, or None."""
    found = next((c for c in hub.area["containers"] if c.get("name") == name), None)
    if found is None:       # a stopped container only meta/topology.json knows (plan 03)
        row = hub.conn.execute("SELECT image, state FROM containers WHERE server_id = ? AND name = ?"
                               " AND project_key = ? AND gone_at IS NULL", (hub.srv["id"], name, hub.area["key"])).fetchone()
        if row is not None:
            found = {"name": name, "image": row["image"], "status": row["state"], "tid": None, "published": [],
                     **hub.snap.node([])}
    return found


# ---- tab builders ----

def _overview(request, hub) -> dict:
    a, snap = hub.area, hub.snap
    live = livepages.strip(hub)            # memoized: the template's live_strip(hub) reads the same dict
    return {"rows": area_rows(hub)[:5],
            "rank": next(i for i, x in enumerate(snap.areas) if x["key"] == a["key"]) + 1,
            "n_areas": len([x for x in snap.areas if x["workloads"]]),
            "top": max([w["score"] for w in a["containers"] + a["lockfiles"]] or [1]),
            "n_accepted": n_accepted(hub),
            "handled": _H.project_handlers(hub.conn, hub.srv, a["key"], hub.user),
            "mag": magentoadv.coverage(hub.conn, a),
            "sheet": aiproj.sheet_box(hub),
            "verdict": verdict.project(
                p1=a["counts"][1] or 0, p2=a["counts"][2] or 0,
                sites_down=_sites_down(hub) if live["on"] else 0,
                containers_down=live["total"] - live["up"] if live["on"] else 0,
                new_errors=live["errors"] if live["on"] else 0,
                updates=len(fix_data(hub)["upd_pkgs"]))}


def _sites_down(hub) -> int:
    """Sites of the project marked down the way the site page and the site_down alert do (DOWN_AFTER failed checks
    with no answer or a 5xx): a 4xx or a silent probe is not 'down' (final review)."""
    states = livedata.site_states(hub.conn, hub.srv["id"])
    return sum(1 for s in livepages.sites_of(hub) if isinstance(states.get(s), dict) and states[s].get("down") is True)


def _containers(request, hub) -> dict:
    a = hub.area
    return {"compose": sorted({(c.get("project") or "", c.get("workdir") or "") for c in a["containers"]
                               if c.get("project") or c.get("workdir")}),
            "images": sorted({c.get("image") for c in a["containers"] if c.get("image")}),
            # /map draws a box (#a-<key>) only for a project with workloads inside the viewer's view scope
            "on_map": bool(a["workloads"]) and _in_view(hub)}


def _in_view(hub) -> bool:
    vs = useraccess.view_scope(hub.conn, hub.user, hub.srv)
    return not vs.limited or hub.area["key"] in (vs.projects or ())


def _fix(request, hub) -> dict:
    return fix_data(hub)


def _vulns(request, hub) -> dict:
    return {"rows": area_rows(hub), "n_accepted": n_accepted(hub)}


def _sites(request, hub) -> dict:
    vhosts = {h.lower() for h in hub.area["vhosts"]}
    return {"certs": [c for c in (hostaudit.load(hub.settings, hub.srv) or {}).get("certs") or []
                      if str(c.get("cn") or "").lower() in vhosts]}


def _people(request, hub) -> dict:
    key = hub.area["key"]
    return {"handled": _H.project_handlers(hub.conn, hub.srv, key, hub.user),
            "mails": _H.project_mails(hub.conn, hub.srv, key, hub.user)}


def history_build(request, hub) -> dict:
    """The server timeline narrowed to this project: its targets and its key only (no host events, probe updates,
    CrowdSec or audit rows); at most 200 rows, no pager on a tab."""
    try:
        days = int(request.query_params.get("days") or 0)
    except ValueError:
        days = 0
    days = timeline.clamp_days(days or timeline.DEFAULT_DAYS)
    a = hub.area
    scope = useraccess.Scope(frozenset(a["tids"]), False, frozenset({a["key"]}))
    tl = timeline.build(hub.conn, hub.srv, scope, False, days)
    typ = request.query_params.get("type") or ""
    typ = typ if typ in tl["types"] else ""
    rows = [r for r in tl["rows"] if r["type"] == typ] if typ else tl["rows"]
    # a developer opens any project, but /triage/event/<id> only the events of his view scope: no dead link
    vs = useraccess.view_scope(hub.conn, hub.user, hub.srv)
    eids = [r["eid"] for r in rows if r.get("eid")]
    hidden = {e["id"] for e in hub.conn.execute(f"SELECT id, scope FROM events WHERE id IN ({','.join('?' * len(eids))})",
                                                eids) if not useraccess.sees_event(vs, e["scope"])} if eids else set()
    rows = [{**r, "eid": None, "href": None} if r.get("eid") in hidden else r for r in rows]
    return {"tl": tl, "rows": rows[:200], "days": days, "typ": typ, "type_labels": timeline.TYPES}


def _fix_badge(hub):
    n = len(fix_data(hub)["upd_pkgs"])
    return n or None


# ---- project tabs ----
projecthub.register_tab(Tab("", "Overview", "overview", 0, build=_overview, template="project/overview.html"))
projecthub.register_part(projecthub.Part("facts", "Facts", 10, "project/_container_facts.html",
                                           projectview.container_part))
projecthub.register_tab(projecthub.Tab("git", "Git", "git", 90, build=projectview.git_tab, template="project/git.html",
                                        badge=projectview.git_badge, parent="more"))
projecthub.register_tab(Tab("map", "Map", "map", 10, build=projectview.map_tab, template="project/map.html"))
projecthub.register_tab(Tab("containers", "Containers", "box", 20, build=_containers,
                            template="project/containers.html",
                            badge=lambda hub: len(hub.area["containers"]) + len(hub.area["lockfiles"])))
projecthub.register_tab(Tab("fix", "Fix", "fix", 50, build=_fix, template="project/fix.html", badge=_fix_badge))
projecthub.register_tab(Tab("vulns", "Vulnerabilities", "vulns", 60, build=_vulns, template="project/vulns.html",
                            badge=lambda hub: '{:,}'.format(hub.area["total"]) if hub.area["tids"] else None))
projecthub.register_tab(Tab("history", "History", "history", 120, build=history_build,
                            template="project/history.html", parent="more"))
projecthub.register_tab(Tab("sites", "Sites", "globe", 35, build=_sites, template="project/sites.html",
                            badge=lambda hub: len(hub.area["vhosts"]) + len(hub.area["vhosts_internal"])))
projecthub.register_tab(Tab("people", "People", "users", 140, build=_people, template="project/people.html", parent="more"))
projecthub.register_tab(projecthub.Tab("logs", "Logs", "terminal", 30, perm="logs", build=logsview.build,
                                        template="project/logs.html", parent="containers"))
projecthub.register_tab(Tab("data", "Data", "database", 80, perm="logs", build=dataview.build,
                            template="project/data.html", parent="config"))
projecthub.register_tab(projectactions.TAB)
projecthub.register_tab(configtab.TAB)
projecthub.register_tab(projecthub.Tab("traffic", "Traffic", "activity", 40, build=trafficpages.build_tab, template="project/traffic.html", parent="sites"))  # plan 09


def register(app: FastAPI, h) -> None:
    """Add the project hub routes to app."""
    global _H
    _H = h

    def page(request: Request, key: str, tab_id: str, user, conn, srv):
        hub = hub_for(request, key, user, conn, srv)
        tab = projecthub.get(tab_id)
        if tab is None or not projecthub.may(hub, tab.perm):
            raise HTTPException(404, "Not found.")
        return h.render(request, tab.template, user, conn=conn, srv=srv, snap=hub.snap,
                        **tab_context(request, hub, tab))

    @app.get("/project/{key}", response_class=HTMLResponse)
    def project_overview(request: Request, key: str, user=Depends(h.current_user),
                         conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        return page(request, key, "", user, conn, srv)

    @app.get("/project/{key}/container/{name}", response_class=HTMLResponse)
    def project_container(request: Request, key: str, name: str, user=Depends(h.current_user),
                          conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        hub = hub_for(request, key, user, conn, srv)
        c = container_of(hub, name)
        if c is None:
            raise HTTPException(404, "Not found.")
        tab = projecthub.get("containers")
        return h.render(request, "project/container.html", user, conn=conn, srv=srv, snap=hub.snap,
                        **tab_context(request, hub, tab), c=c,
                        parts=[(p, p.build(request, hub, c)) for p in projecthub.parts(hub)])

    @app.get("/project/{key}/{tab}", response_class=HTMLResponse)
    def project_tab(request: Request, key: str, tab: str, user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        if not tab:
            raise HTTPException(404, "Not found.")
        return page(request, key, tab, user, conn, srv)

    @app.post("/project/{key}/fix-order")
    def project_fix_order(request: Request, key: str, csrf: str = Form(""), server_id: int | None = Form(None),
                          user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """plan 10: one fix order (PR request for the laptop agent) from the project's fix plan."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        hub = hub_for(request, key, user, conn, srv)                 # 404 for a project the user does not see
        h.require(conn, user, srv, "fix_order", project=key)
        if not hub.fix_order["may"]:                                 # archived server
            raise HTTPException(409, servers.ARCHIVED_TEXT)
        try:
            oid = fixorders.create(conn, srv, key, hub.area, hub.links, user["username"], h.client_ip(request))
            h.flash(request, f"Fix order #{oid} created. The PR agent picks it up on its next run.")
        except fixorders.OrderError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], f"/project/{key}/fix#fix-order"), status_code=303)
