"""Automations (plans/automations-ideas.md): the rule switches on the Actions page. Server pages post under
/s/<slug>/ (no hidden server_id). Rules only propose; approvals stay on the action page with 2FA."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import access, maintenance, nav, rules
from ..db import audit


def rules_card(conn: sqlite3.Connection, user, srv) -> list[dict]:
    """The Actions page card: owner/manager of the server only (host_act). `fleet` is editable by the owner."""
    if not access.can(conn, user, srv, "host_act"):
        return []
    owner = access.member_role(conn, user, srv["id"]) == access.SUPERUSER
    return [{"name": name, "rule": r, "eff": rules.effective(conn, srv["id"], name), "owner": owner}
            for name, r in rules.RULES.items()]


def maintenance_card(conn: sqlite3.Connection, user, srv) -> dict | None:
    """Owner/manager: the running window (or None) and the last ones."""
    if not maintenance.may(conn, user, srv):
        return None
    return {"now": maintenance.active(conn, srv["id"]), "recent": maintenance.recent(conn, srv["id"]),
            "max": maintenance.MAX_HOURS}


def register(app: FastAPI, h) -> None:
    """Add this module's routes to app."""

    @app.post("/actions/rules")
    def rules_save(request: Request, rule: str = Form(""), level: str = Form("server"), enabled: str = Form(""),
                   medium: int = Form(0), high: int = Form(0), csrf: str = Form(""),
                   user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, None)
        h.require(conn, user, srv, "host_act")
        if rule not in rules.RULES:
            raise HTTPException(404, "No such rule.")
        if level == "fleet":
            if access.member_role(conn, user, srv["id"]) != access.SUPERUSER:
                raise HTTPException(403, "Only the owner of Sentinel sets the fleet default.")
            sid = rules.FLEET
        else:
            sid = srv["id"]
        on = enabled == "1"
        rules.put(conn, sid, rule, on, {"medium": medium, "high": high}, user["username"])
        audit(conn, user["username"], h.client_ip(request), "rule settings",
              f"{rule} {'fleet' if sid == rules.FLEET else srv['slug']}: {'on' if on else 'off'},"
              f" medium {medium}, high {high}", server_id=srv["id"])
        h.flash(request, "Rule saved. It only proposes; every proposal still needs an approval.")
        return RedirectResponse(nav.server_path(srv["slug"], "/actions") + "#rules", status_code=303)

    @app.post("/actions/maintenance/start")
    def maintenance_start(request: Request, reason: str = Form(""), hours: int = Form(2), csrf: str = Form(""),
                          user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, None)
        h.require(conn, user, srv, "host_act")
        try:
            w = maintenance.start(conn, user, srv, reason, hours, h.client_ip(request))
            h.flash(request, f"Maintenance until {w['ends_at'][11:16]} UTC: event mails below critical are held.")
        except maintenance.MaintenanceError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], "/actions") + "#maintenance", status_code=303)

    @app.post("/actions/maintenance/end")
    def maintenance_end(request: Request, csrf: str = Form(""),
                        user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, None)
        h.require(conn, user, srv, "host_act")
        h.flash(request, "Maintenance ended." if maintenance.end(conn, user, srv, h.client_ip(request))
                else "No maintenance window was running.")
        return RedirectResponse(nav.server_path(srv["slug"], "/actions") + "#maintenance", status_code=303)
