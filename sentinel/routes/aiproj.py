"""Project AI routes (plan 08): explain a log error (why). The input is kept 24 h (aiproj.why_store); the
text is asked like any AI text (quota, audit) and shown on /project/{key}/why/{hex}."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import access, ai, aiproj, links, logsview, projecthub, projreports, report
from ..db import audit
from . import project as project_routes

NO_LINES = "Paste or select the error lines first."


def _hub(request, key: str, user, conn, srv):
    """The hub, or 404 unless the user has `logs` on the project."""
    if not aiproj.RE_PKEY.match(key or "") or not access.can(conn, user, srv, "logs", project=key):
        raise HTTPException(404, "Not found.")
    return project_routes.hub_for(request, key, user, conn, srv)


def register(app: FastAPI, h) -> None:
    @app.post("/project/{key}/why")
    def why_request(request: Request, key: str, csrf: str = Form(""), lines: str = Form(""), sig: str = Form(""),
                    container: str = Form(""), server_id: int | None = Form(None), user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        hub = _hub(request, key, user, conn, srv)
        back = links.project(srv["slug"], key, "logs")
        if sig:
            row = conn.execute("SELECT sample FROM error_sigs WHERE server_id = ? AND project_key = ? AND sig = ?",
                               (srv["id"], key, sig[:128])).fetchone()
            if row is None:
                raise HTTPException(404, "Not found.")
            rows, source, container = aiproj.why_lines(row["sample"]), "error", ""
        else:
            rows, source = aiproj.why_lines(lines), "logs"
            container = container if container in logsview.containers(hub) else ""
        if not rows:
            h.flash(request, NO_LINES, "bad")
            return RedirectResponse(back, status_code=303)
        aiproj.why_expire(conn)
        akey = aiproj.why_store(conn, srv, key, rows, container, source)
        page = links.project(srv["slug"], key, "why") + "/" + akey.rsplit(":", 1)[1]
        n, charged, wait = ai.request_charged(conn, h.settings, akey, user)
        if n is None and wait:
            h.flash(request, f"Limit reached: {ai.quota(conn, user)} AI requests per hour. Try again in {wait} min.",
                    "bad", ai=akey)
            return RedirectResponse(page, status_code=303)
        if charged:
            audit(conn, user["username"], h.client_ip(request), "AI text requested", akey, server_id=srv["id"])
        return RedirectResponse(page, status_code=303)

    @app.get("/project/{key}/why/{hexpart}", response_class=HTMLResponse)
    def why_page(request: Request, key: str, hexpart: str, user=Depends(h.current_user),
                 conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        hub = _hub(request, key, user, conn, srv)
        akey = f"why:{srv['slug']}:{key}:{hexpart}"
        inp = aiproj.why_input(conn, srv["id"], hexpart) if aiproj.parse(akey) else None
        if inp is None:
            raise HTTPException(404, "This explanation is gone (inputs are kept 24 hours).")
        tab = projecthub.get("logs")
        return h.render(request, "project/why.html", user, conn=conn, srv=srv, snap=hub.snap,
                        **project_routes.tab_context(request, hub, tab), v=ai.view(conn, h.settings, akey),
                        why_lines=[{"t": "", "s": "", "m": x} for x in inp.get("lines") or []],
                        why_container=inp.get("container") or "")

    @app.get("/project/{key}/reports/print", response_class=HTMLResponse)
    def report_print(request: Request, key: str, period: str = "", user=Depends(h.current_user),
                     conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        akey = aiproj.preport_key(srv, key, period)
        if not aiproj.key_ok(conn, user, akey):
            raise HTTPException(404, "Not found.")
        hub = project_routes.hub_for(request, key, user, conn, srv)
        r = projreports.get(conn, srv["id"], key, period)
        if r is None:
            raise HTTPException(404, "Not found.")
        aiv = ai.view(conn, h.settings, akey) if h.settings.ai_url else None
        return h.render(request, "project/report_print.html", user, conn=conn, srv=srv, snap=hub.snap, r=r,
                        tiles=projreports.tiles(r), labels=projreports.BLOCK_LABELS, slug=srv["slug"], key=key,
                        project=hub.area.get("name") or key, server=srv["name"], aiv=aiv, ai_label=report.AI_LABEL)
