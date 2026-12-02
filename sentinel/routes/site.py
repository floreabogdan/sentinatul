"""One page per site (sentinel/sitepage.py, next6 plan 04): /site/<site> under the server prefix."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import sitepage
from .. import cfedge   # Cloudflare plan
from .exposure import site_or_404


def register(app: FastAPI, h) -> None:
    @app.get("/site/{site}", response_class=HTMLResponse)
    def site_page(request: Request, site: str, user=Depends(h.current_user),
                  conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        site_or_404(conn, user, srv, site)
        sp = sitepage.build(conn, h.settings, user, srv, site)
        return h.render(request, "site.html", user, conn=conn, srv=srv, site=site, sp=sp, verdict=sp["verdict"],
                        host=useraccess.can(conn, user, srv, "host_view"),
                        ct_on=h.settings.ct,
                        cf=cfedge.site_card(conn, srv["id"], site))   # Cloudflare plan
