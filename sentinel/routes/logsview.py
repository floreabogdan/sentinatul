"""Logs tab routes (plan 05): POST /project/{key}/logs asks the probe for a fresh tail, GET …/logs/data
answers the page script with the state and the cleaned lines of one read."""
from __future__ import annotations

import sqlite3
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .. import access, links, logsview, readkinds, reads
from . import project as project_routes


def register(app: FastAPI, h) -> None:
    @app.post("/project/{key}/logs")
    def logs_request(request: Request, key: str, csrf: str = Form(""), server_id: int | None = Form(None),
                     c: str = Form(""), n: str = Form(""), user=Depends(h.current_user),
                     conn: sqlite3.Connection = Depends(h.db)):
        """Ask the probe for the last n lines of container c (perm logs on the project and container)."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        hub = project_routes.hub_for(request, key, user, conn, srv)
        if c not in logsview.containers(hub):
            raise HTTPException(403, "You may not read the logs of that container.")
        try:
            lines = int(n)
        except ValueError:
            lines = 0
        if lines not in readkinds.LINES:
            raise HTTPException(400, "Choose 100, 200, 500 or 1000 lines.")
        js = "application/json" in request.headers.get("accept", "")
        back = links.project(srv["slug"], key, "logs") + "?" + urlencode({"c": c, "n": lines})
        if why := logsview.missing(srv):
            if js:
                return JSONResponse({"error": why}, status_code=409)
            h.flash(request, why, "bad")
            return RedirectResponse(back, status_code=303)
        rid = reads.request(conn, h.settings, srv, "tail", readkinds.tail_params(c, lines), user, key)
        logsview.audit_read(conn, user, srv, h.client_ip(request), c, lines)
        if js:
            return JSONResponse({"rid": rid})
        return RedirectResponse(back, status_code=303)

    @app.get("/project/{key}/logs/data")
    def logs_data(request: Request, key: str, rid: str = "", user=Depends(h.current_user),
                  conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        """State and cleaned lines of one tail read of this project; 404 for anything not the user's."""
        hub = project_routes.hub_for(request, key, user, conn, srv)
        row = reads.get(conn, srv["id"], rid[:64]) if reads.RE_RID.match(rid or "") else None
        if (row is None or row["kind"] != "tail" or row["project_key"] != key
                or not access.can(conn, user, srv, "logs", container=(row["params"] or {}).get("container"),
                                  project=key)
                or (row["params"] or {}).get("container") not in logsview.containers(hub)):
            raise HTTPException(404, "Not found.")
        if row["state"] in ("requested", "sent"):
            reads.keepalive(conn, srv["id"])
        return JSONResponse(logsview.state_json(row), headers={"Cache-Control": "no-store"})
