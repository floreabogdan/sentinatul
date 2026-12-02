"""Monthly client report (sentinel/report.py): the page /s/<slug>/report?month=YYYY-MM, printable to A4, and
the owner's per-server switch of the monthly mail (Server settings › Notifications)."""
from __future__ import annotations

import datetime as dt
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import ai, insights, projecthub, report
from . import exposure as exposure_routes
from ..db import audit
from .servers import back, writable_server

MONTHS_BACK = 12


def months(today: dt.date | None = None, n: int = MONTHS_BACK) -> list[tuple[str, str]]:
    """[(YYYY-MM, 'Month YYYY')] from the current month back, for the month picker."""
    d = (today or report._today()).replace(day=1)
    out = []
    for _ in range(n):
        out.append((d.strftime("%Y-%m"), d.strftime("%B %Y")))
        d = (d - dt.timedelta(days=1)).replace(day=1)
    return out


def register(app: FastAPI, h) -> None:
    """Add this module's routes to app."""

    @app.get("/report", response_class=HTMLResponse)
    def report_page(request: Request, month: str = "", user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        scope = useraccess.view_scope(conn, user, srv)
        if scope.tids is not None and not scope.tids and not scope.host:
            raise HTTPException(404, "Not found.")
        m = report.parse_month(month)
        r = report.build(conn, h.settings, srv, scope, m)
        key = report.ai_key(srv, m)
        # the AI paragraph: page only, for staff who see the whole server, checked before it goes anywhere
        aiv = ai.on_visit(conn, h.settings, key) if h.settings.ai_url and report.ai_key_ok(conn, user, key) \
            else None
        return h.render(request, "report.html", user, conn=conn, srv=srv, r=r, months=months(), aiv=aiv,
                        ai_key=key,
                        homes=projecthub.homes(insights.snapshot(conn, srv["id"]).restrict(scope)),   # target → container
                        sites=(exposure_routes.section(conn, user, srv) or {}).get("sites") or [])     # site → its page

    @app.post("/admin/servers/{sid}/report-mail")
    def report_switch(request: Request, sid: int, enabled: str | None = Form(None), csrf: str = Form(""),
                      user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        """The owner switches the monthly report mail of one server (on by default)."""
        h.check_csrf(request, csrf)
        s = writable_server(conn, sid)
        on = enabled == "1"
        if report.mail_on(conn, sid) != on:
            report.set_mail(conn, sid, on)
            conn.commit()
            audit(conn, user["username"], h.client_ip(request), "monthly report mail " + ("on" if on else "off"),
                  s["slug"], server_id=sid)
            h.flash(request, f"{s['slug']}: monthly report mail {'on' if on else 'off'}.")
        return back(conn, user, sid, "notifications")
