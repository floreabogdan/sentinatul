"""Tokens for your AI agent (next6 plan 02): the section of /me where a user makes, lists and revokes his own API
tokens. They hold the scope `read` only: a posted `scopes` field is never read. The owner uses /admin/tokens."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import apitokens, auth
from ..db import audit

PATH = "/me/tokens"
SCOPES = ["read"]


def section(conn: sqlite3.Connection, user, new_token: str = "", error: str = "", note: str = "") -> dict:
    """The `agent` context of templates/_agent_tokens.html: this user's tokens and the messages of one answer."""
    return {"tokens": apitokens.listing_for(conn, user["id"]), "default_days": apitokens.DEFAULT_DAYS,
            "max_days": apitokens.MAX_DAYS, "new_token": new_token, "error": error, "note": note}


def register(app: FastAPI, h) -> None:
    def page(request: Request, user, conn, status_code: int = 200, **kw):
        return h.render(request, "me_tokens.html", user, status_code=status_code, conn=conn,
                        agent=section(conn, user, **kw))

    def not_owner(user) -> None:
        if auth.is_superadmin(user):          # the owner has /admin/tokens, and /me redirects him
            raise HTTPException(404, "Not found.")

    @app.post(PATH, response_class=HTMLResponse)
    def me_token_create(request: Request, csrf: str = Form(""), name: str = Form(""), days: str = Form(""),
                        code: str = Form(""), user=Depends(h.current_user),
                        conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        not_owner(user)
        ip = h.client_ip(request)
        result = auth.step_up(conn, user, ip, code, "api token refused", "api token", session=None)
        if result != "ok":
            return page(request, user, conn, 400, error=auth.STEP_UP_TEXT[result])
        n = int(days) if days.isascii() and days.isdigit() and len(days) <= 4 else 0     # 0 -> "Expiry is 1 to 400 days."
        try:
            _, token = apitokens.create(conn, user["id"], name, SCOPES, n)
        except ValueError as e:
            return page(request, user, conn, 400, error=str(e))
        audit(conn, user["username"], ip, "api token created", f"{name.strip()} (read, {n} days)")
        return page(request, user, conn, new_token=token)

    @app.post(PATH + "/{tid}/revoke", response_class=HTMLResponse)
    def me_token_revoke(request: Request, tid: int, csrf: str = Form(""), user=Depends(h.current_user),
                        conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        not_owner(user)
        row = conn.execute("SELECT name FROM api_tokens WHERE id = ? AND user_id = ?", (tid, user["id"])).fetchone()
        if row and apitokens.revoke_own(conn, tid, user["id"]):
            audit(conn, user["username"], h.client_ip(request), "api token revoked", row["name"])
            return page(request, user, conn, note="Token revoked.")
        return page(request, user, conn, 404, error="No live token with that id.")
