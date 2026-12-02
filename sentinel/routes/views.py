"""Saved views (sentinel/views.py): save the current filtered list as a named view, list, rename, delete, and for
a staff author share with all Redwood staff. Not server pages: no server_id field, the URL names the server."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import views


def register(app: FastAPI, h) -> None:
    """Add this module's routes to app."""

    def done(request: Request, conn: sqlite3.Connection, ok: bool, msg: str, to: str = "/views"):
        if not ok:
            raise HTTPException(404, "Not found.")       # not his view: same answer as a missing one
        conn.commit()
        h.flash(request, msg)
        return RedirectResponse(to, status_code=303)

    @app.get("/views", response_class=HTMLResponse)
    def views_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        return h.render(request, "views.html", user, conn=conn, items=views.listing(conn, user),
                        can_share=views.can_share(user), pages=views.PAGES)

    @app.post("/views/save")
    def views_save(request: Request, url: str = Form(""), name: str = Form(""), csrf: str = Form(""),
                   user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            vid = views.save(conn, user, url, name)
        except ValueError as e:
            h.flash(request, str(e), "bad")
            return RedirectResponse("/views", status_code=303)
        conn.commit()
        v = next(x for x in views.listing(conn, user) if x["id"] == vid)
        h.flash(request, f"Saved view “{v['name']}”.")
        return RedirectResponse(v["url"], status_code=303)

    @app.post("/views/{vid}/rename")
    def views_rename(request: Request, vid: int, name: str = Form(""), csrf: str = Form(""),
                     user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if not " ".join(name.split()):
            h.flash(request, "A view needs a name.", "bad")
            return RedirectResponse("/views", status_code=303)
        return done(request, conn, views.rename(conn, user, vid, name), "View renamed.")

    @app.post("/views/{vid}/delete")
    def views_delete(request: Request, vid: int, csrf: str = Form(""),
                     user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        return done(request, conn, views.delete(conn, user, vid), "View deleted.")

    @app.post("/views/{vid}/share")
    def views_share(request: Request, vid: int, shared: str | None = Form(None), csrf: str = Form(""),
                    user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        on = shared == "1"
        return done(request, conn, views.share(conn, user, vid, on),
                    "View shared with Redwood staff." if on else "View is personal again.")
