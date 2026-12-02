"""/s/<slug>/discovery (plan 03): how the probe found each project, what belongs to none, stale assignments."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import projectview

PAGE = "/discovery"


def register(app: FastAPI, h) -> None:
    @app.get(PAGE, response_class=HTMLResponse)
    def discovery_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db),
                       srv=Depends(h.current_server)):
        if not srv or useraccess.member_role(conn, user, srv["id"]) is None:
            raise HTTPException(404, "Not found.")
        return h.render(request, "discovery.html", user, conn=conn, srv=srv,
                        slug=srv["slug"], d=projectview.discovery(conn, user, srv))
