"""Outside-in exposure check (sentinel/exposure.py): the page /s/<slug>/host/exposure (whole server, or one
project with ?project=), the evidence page of one finding with "Re-check this finding now", the storefront page of
one site (script and form hosts, "Accept host", header snapshot), "Run now" and the owner's per-server switch.

Who sees what: host_view sees every finding of the server; a user limited to projects sees the findings of his
projects' sites only (the site -> project map is hostaudit.vhost_scope); port findings are host-only."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import access as useraccess
from .. import exposure, exposure_ports, hostaudit, links, nav, triage
from ..db import audit
from .servers import back, writable_server

PAGE = exposure.PAGE
inbox_items = exposure.inbox_items       # bell and Today (sentinel/web.py inbox_items)


def can_run(conn: sqlite3.Connection, user, srv) -> bool:
    """Run now: the owner or a manager of the server."""
    return useraccess.member_role(conn, user, srv["id"]) in (useraccess.SUPERUSER, "manager")


def may_project(conn: sqlite3.Connection, user, srv, project: str) -> bool:
    keys = useraccess.view_scope(conn, user, srv, show_all=True).projects
    return keys is None or project in keys


def allowed_sites(conn: sqlite3.Connection, user, srv, project: str | None = None) -> set[str] | None:
    """The sites whose findings the user may see (None = all of them); project limits to that project's sites."""
    areas = hostaudit.vhost_scope(conn, srv["id"])
    host = useraccess.can(conn, user, srv, "host_view")
    keys = useraccess.view_scope(conn, user, srv, show_all=True).projects
    if project is not None:
        if not may_project(conn, user, srv, project):
            return set()
        return {s for s, k in areas.items() if k == project}
    if host:
        return None
    if not keys:
        return set()
    return {s for s, k in areas.items() if k in keys}


def section(conn: sqlite3.Connection, user, srv, project: str | None = None) -> dict | None:
    """The `exp` context: open findings (whole server, or one project's sites), counts, last run, buttons.
    None when the user may see nothing of it."""
    if not srv:
        return None
    if project is not None and not may_project(conn, user, srv, project):
        return None
    sites = allowed_sites(conn, user, srv, project)
    if sites is not None and not sites and project is None:
        return None
    rows = exposure.open_findings(conn, srv["id"], sites)
    host = useraccess.can(conn, user, srv, "host_view") and project is None
    known = [r["site"] for r in conn.execute("SELECT site FROM exposure_sites WHERE server_id = ? ORDER BY site",
                                             (srv["id"],))]
    return {"rows": rows, "counts": exposure.counts(rows), "last": exposure.last_run(conn, srv["id"]),
            "sites": [x for x in known if sites is None or x in sites],
            "ports": exposure.last_ports(conn, srv["id"]) if host else [],
            "enabled": bool(srv["exposure_enabled"]), "can_run": can_run(conn, user, srv) and project is None,
            "running": exposure.running(), "project": project, "page": PAGE,
            "soft404": exposure.soft404_sites(conn, srv["id"]),          # next6 plan 04: the badge of the site list
            "closed": exposure.resolved_recent(conn, srv["id"], 20, sites) if project is None else []}


def site_or_404(conn, user, srv, site: str) -> dict:
    """The exposure_sites row of a site the user may see. 404 for no server, a site the server does not know, or a
    site outside the user's projects (the rule of the old site page; used by /site/<site> and by the old URL)."""
    row = exposure.site_row(conn, srv["id"], site) if srv else None
    if row is None and srv and site in hostaudit.vhost_scope(conn, srv["id"]):
        # a vhost of the server not checked from outside yet (Cloudflare lists every DNS name; Alix, 2026-12-01)
        row = {"server_id": srv["id"], "site": site, "checked_at": None, "inventory": {}, "headers": {},
               "soft404": 0, "soft404_at": None}
    sites = allowed_sites(conn, user, srv) if row else set()
    if row is None or (sites is not None and site not in sites):
        raise HTTPException(404, "Not found.")
    return row


def register(app: FastAPI, h) -> None:
    @app.get(PAGE, response_class=HTMLResponse)
    def exposure_page(request: Request, project: str = "", user=Depends(h.current_user),
                      conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        exp = section(conn, user, srv, project or None)
        if exp is None:
            raise HTTPException(404, "Not found.")
        return h.render(request, "exposure.html", user, conn=conn, srv=srv, exp=exp,
                        may_settings=useraccess.can(conn, user, srv, "server_settings"),   # link to its switch
                        checks=exposure.CHECKS, ports=exposure.PORTS, ua=exposure.UA)

    @app.get(PAGE + "/{fid}", response_class=HTMLResponse)
    def exposure_finding(request: Request, fid: int, user=Depends(h.current_user),
                         conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        f = exposure.get(conn, srv["id"], fid) if srv else None
        sites = allowed_sites(conn, user, srv) if f else set()
        if f is None or (sites is not None and f["site"] not in sites):
            raise HTTPException(404, "Not found.")
        area = hostaudit.vhost_scope(conn, srv["id"]).get(f["site"])
        events = conn.execute("SELECT * FROM events WHERE server_id = ? AND source = 'exposure' AND ref = ?"
                              " ORDER BY id DESC LIMIT 20", (srv["id"], f"{PAGE}/{fid}")).fetchall()
        events = [e for e in events if triage.can_see(conn, user, srv, "event", e)]   # each opens its triage page
        what = exposure_ports.what(f["ev"].get("service") or "") or exposure.what(f["check_key"])
        return h.render(request, "exposure_finding.html", user, conn=conn, srv=srv, f=f, area=area,
                        what=what, events=events, host=useraccess.can(conn, user, srv, "host_view"),
                        can_recheck=can_run(conn, user, srv) and not f["resolved_at"],
                        storefront=f["check_key"].startswith(exposure.STOREFRONT_KEYS))

    @app.post(PAGE + "/{fid}/recheck")
    def exposure_recheck(request: Request, fid: int, csrf: str = Form(""), server_id: int | None = Form(None),
                         user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Re-check the one target of a finding now (owner or manager; at most once a minute per finding)."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        f = exposure.get(conn, srv["id"], fid)
        if f is None:
            raise HTTPException(404, "Not found.")
        if not can_run(conn, user, srv):
            raise HTTPException(403, "Only the owner or a manager of this server can re-check a finding.")
        result, msg = exposure.recheck(conn, h.settings, srv, fid, user["username"])
        if result:
            audit(conn, user["username"], h.client_ip(request), "exposure finding re-checked",
                  f"{f['site']} {f['check_key']}: {result}", server_id=srv["id"])
        h.flash(request, msg, "ok" if result == "fixed" else "bad")
        return RedirectResponse(nav.server_path(srv["slug"], f"{PAGE}/{fid}"), status_code=303)

    @app.get(PAGE + "/site/{site}", response_class=HTMLResponse)
    def exposure_site(request: Request, site: str, user=Depends(h.current_user),
                      conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        site_or_404(conn, user, srv, site)          # next6 plan 04: the same 404 as the new page, before the redirect
        return RedirectResponse(links.site(srv["slug"], site), status_code=303)

    @app.post(PAGE + "/site/{site}/accept")
    def exposure_accept(request: Request, site: str, kind: str = Form(""), hostname: str = Form(""),
                        csrf: str = Form(""), server_id: int | None = Form(None), user=Depends(h.current_user),
                        conn: sqlite3.Connection = Depends(h.db)):
        """Accept a script or form host for one site (owner or manager; audited)."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        if exposure.site_row(conn, srv["id"], site) is None:
            raise HTTPException(404, "Not found.")
        if not can_run(conn, user, srv):
            raise HTTPException(403, "Only the owner or a manager of this server can accept a host.")
        if exposure.accept_host(conn, srv, site, kind, hostname, user["username"]):
            audit(conn, user["username"], h.client_ip(request), "exposure host accepted", f"{site} {kind} {hostname}",
                  server_id=srv["id"])
            h.flash(request, f"{hostname} accepted for {site}.")
        else:
            h.flash(request, "That host was not seen on this site.", "bad")
        return RedirectResponse(links.site(srv["slug"], site), status_code=303)

    @app.post(PAGE + "/run")
    def exposure_run(request: Request, csrf: str = Form(""), server_id: int | None = Form(None),
                     user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        if not can_run(conn, user, srv):
            raise HTTPException(403, "Only the owner or a manager of this server can run the exposure check.")
        why = exposure.run_now(h.settings, conn, srv, user["username"])
        if why:
            h.flash(request, why, "bad")
        else:
            audit(conn, user["username"], h.client_ip(request), "exposure check started", "", server_id=srv["id"])
            h.flash(request, "Exposure check started: one request a second, so a few minutes per site. "
                             "Reload this page later.")
        return RedirectResponse(nav.server_path(srv["slug"], PAGE), status_code=303)

    @app.post("/admin/servers/{sid}/exposure")
    def exposure_switch(request: Request, sid: int, enabled: str | None = Form(None), csrf: str = Form(""),
                        user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        """The owner switches the nightly exposure check of one server (on by default)."""
        h.check_csrf(request, csrf)
        s = writable_server(conn, sid)
        on = enabled == "1"
        if bool(s["exposure_enabled"]) != on:
            conn.execute("UPDATE servers SET exposure_enabled = ? WHERE id = ?", (int(on), sid))
            conn.commit()
            audit(conn, user["username"], h.client_ip(request), "exposure check " + ("on" if on else "off"),
                  s["slug"], server_id=sid)
            h.flash(request, f"{s['slug']}: outside-in exposure check {'on' if on else 'off'}.")
        return back(conn, user, sid, "collection")
