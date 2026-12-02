"""The owner's controls of the local AI on /admin/status (ai-foundation): switch one use off or on, and queue
every text of one use again (after a prompt change, or to check a new model). Owner only, CSRF, audited."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import ai
from ..db import audit

BACK = "/admin/status#ai"


def register(app: FastAPI, h) -> None:
    @app.post("/admin/ai/use")
    def ai_use(request: Request, kind: str = Form(""), on: int = Form(0), csrf: str = Form(""),
               user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if kind not in ai.GENS:
            raise HTTPException(404, "Unknown AI use.")
        ai.set_use(conn, kind, bool(on))
        audit(conn, user["username"], h.client_ip(request), f"AI use {'on' if on else 'off'}", kind)
        h.flash(request, f"{ai.GENS[kind].label}: {'on' if on else 'off'}.", "ok")
        return RedirectResponse(BACK, status_code=303)

    @app.post("/admin/ai/regenerate")
    def ai_regenerate(request: Request, kind: str = Form(""), csrf: str = Form(""),
                      user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if kind not in ai.GENS:
            raise HTTPException(404, "Unknown AI use.")
        n = ai.regenerate_kind(conn, h.settings, kind, user["username"])
        audit(conn, user["username"], h.client_ip(request), "AI texts regenerated", f"{kind}: {n}")
        h.flash(request, f"{n} text(s) of “{ai.GENS[kind].label}” queued again, paced by the hourly budget.", "ok")
        return RedirectResponse(BACK, status_code=303)
