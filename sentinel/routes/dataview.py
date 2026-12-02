"""Data tab routes (plan 05 Task 21): POST /project/{key}/data/plan saves the approved checks of one store,
POST /project/{key}/data/run asks the probe to run them (perm datastore on the project)."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import access, datastore, links
from . import project as project_routes


def register(app: FastAPI, h) -> None:
    def _open(request, key, csrf, server_id, user, conn):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id) if server_id is not None \
            else h.current_server(request, user, conn)
        project_routes.hub_for(request, key, user, conn, srv)
        if not access.can(conn, user, srv, "datastore", project=key):
            raise HTTPException(403, "You may not run data-store checks in this project.")
        return srv, RedirectResponse(links.project(srv["slug"], key, "data"), status_code=303)

    @app.post("/project/{key}/data/plan")
    def data_plan(request: Request, key: str, csrf: str = Form(""), server_id: int | None = Form(None),
                  store: str = Form(""), checks: list[str] = Form([]), weekly: str = Form(""),
                  user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Save the approved catalogue checks of one store of this project."""
        srv, back = _open(request, key, csrf, server_id, user, conn)
        try:
            datastore.save_plan(conn, srv, key, store, checks, weekly == "1", user, h.client_ip(request))
        except ValueError as e:
            h.flash(request, str(e), "bad")
            return back
        h.flash(request, "Plan saved.")
        return back

    @app.post("/project/{key}/data/run")
    def data_run(request: Request, key: str, csrf: str = Form(""), server_id: int | None = Form(None),
                 store: str = Form(""), user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Ask the probe to run the plan's checks of one store now."""
        srv, back = _open(request, key, csrf, server_id, user, conn)
        plan = datastore.plan_of(conn, srv["id"], key, store) if store in datastore.STORES else None
        if not plan or not plan["checks"]:
            h.flash(request, "Save a plan first.", "bad")
            return back
        try:
            datastore.run(conn, h.settings, srv, key, store, plan["checks"], user)
        except PermissionError as e:
            raise HTTPException(403, str(e)) from None
        except ValueError as e:
            h.flash(request, str(e), "bad")
            return back
        h.flash(request, f"Asked the probe to run {len(plan['checks'])} checks. Results appear here within a minute.")
        return back
