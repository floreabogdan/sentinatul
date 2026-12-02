"""Admin → Links and API tokens (plan 10, design §15): the owner reviews the links agent's suggestions (approve /
reject, one or many), sets each server's environment and makes or revokes API tokens (a fresh 2FA code each time;
the token is shown once, in the answer page only: never in the session, the audit or a log). Owner only; every POST checks CSRF and writes one audit row per change."""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import RedirectResponse

from .. import apitokens, auth, db, fixorders, projectlinks
from ..db import audit

LINKS = "/admin/links"
TOKENS = "/admin/tokens"
FIX_ORDERS = "/admin/fix-orders"
RE_ONE = re.compile(r"^(approve|reject):([0-9]{1,12})$")


def orders(conn: sqlite3.Connection, limit: int = 200) -> list[dict]:
    """Newest first, every server (archived ones too, read-only history): public() plus the owner-only columns."""
    out = []
    for r in conn.execute("SELECT f.*, s.name AS server_name, s.slug AS slug, s.archived_at AS archived_at"
                          " FROM fix_orders f JOIN servers s ON s.id = f.server_id ORDER BY f.id DESC LIMIT ?",
                          (limit,)).fetchall():
        o = fixorders.public(conn, r)
        o.update(server_name=r["server_name"] or r["slug"], archived=bool(r["archived_at"]),
                 created_by=r["created_by"], n_items=len(o["items"]), live=r["state"] in fixorders.LIVE)
        out.append(o)
    return out


def close(conn: sqlite3.Connection, oid: int, by: str, ip: str) -> bool:
    row = conn.execute("SELECT f.*, s.slug AS slug FROM fix_orders f JOIN servers s ON s.id = f.server_id"
                       " WHERE f.id = ?", (oid,)).fetchone()
    if row is None or row["state"] not in fixorders.LIVE:
        return False
    conn.execute("UPDATE fix_orders SET state = 'closed', note = ?, updated_at = ? WHERE id = ?",
                 (f"Closed by {by}.", db.now(), oid))
    conn.commit()
    audit(conn, by, ip, "fix order closed", f"#{oid} {row['slug']}/{row['project_key']}", server_id=row["server_id"])
    return True


def register(app: FastAPI, h) -> None:
    @app.get(LINKS)
    def admin_links(request: Request, user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        servers = conn.execute("SELECT id, slug, name, env FROM servers WHERE archived_at IS NULL OR archived_at = ''"
                               " ORDER BY slug").fetchall()
        return h.render(request, "admin_links.html", user, conn=conn, groups=projectlinks.pending(conn),
                        servers=servers, envs=projectlinks.ENVS)

    @app.post(LINKS + "/decide")
    def admin_links_decide(request: Request, csrf: str = Form(""), ids: list[int] = Form([]), do: str = Form(""),
                           one: str = Form(""), user=Depends(h.superuser_user),
                           conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        m = RE_ONE.match(one)
        if m:
            do, ids = m.group(1), [int(m.group(2))]
        if do not in ("approve", "reject") or not ids:
            h.flash(request, "Select at least one suggestion.", kind="bad")
            return RedirectResponse(LINKS, status_code=303)
        n, problems = projectlinks.decide(conn, ids, do == "approve", user["username"], h.client_ip(request))
        msg = " ".join([f"{n} decided."] + problems)
        h.flash(request, msg, kind="bad" if problems else "ok")
        return RedirectResponse(LINKS, status_code=303)

    @app.post(LINKS + "/server-env")
    def admin_links_server_env(request: Request, csrf: str = Form(""), server_id: int = Form(0), env: str = Form(""),
                               user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            projectlinks.set_server_env(conn, server_id, env, user["username"], h.client_ip(request))
            h.flash(request, "Environment saved.")
        except ValueError as e:
            h.flash(request, str(e), kind="bad")
        return RedirectResponse(LINKS, status_code=303)

    def tokens_page(request, user, conn, status_code=200, new_token=None, error=""):
        return h.render(request, "admin_tokens.html", user, status_code=status_code, conn=conn,
                        tokens=apitokens.listing(conn), scopes=apitokens.SCOPES, default_days=apitokens.DEFAULT_DAYS,
                        max_days=apitokens.MAX_DAYS, new_token=new_token, error=error,
                        stepup_fresh=False)        # a token always needs a fresh code: the 5-minute window does not count

    @app.get(TOKENS)
    def admin_tokens(request: Request, user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        return tokens_page(request, user, conn)

    @app.post(TOKENS)
    def admin_tokens_create(request: Request, csrf: str = Form(""), name: str = Form(""),
                            scopes: list[str] = Form([]), days: int = Form(apitokens.DEFAULT_DAYS),
                            code: str = Form(""), user=Depends(h.superuser_user),
                            conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        result = auth.step_up(conn, user, ip, code, "api token refused", "api token", session=None)
        if result != "ok":
            return tokens_page(request, user, conn, 400, error=auth.STEP_UP_TEXT[result])
        try:
            _tid, token = apitokens.create(conn, user["id"], name, scopes, days)
        except ValueError as e:
            return tokens_page(request, user, conn, 400, error=str(e))
        audit(conn, user["username"], ip, "api token created",
              f"{name.strip()} ({','.join(sorted(set(scopes)))}, {days} days)")
        return tokens_page(request, user, conn, new_token=token)

    @app.post(TOKENS + "/{tid}/revoke")
    def admin_tokens_revoke(request: Request, tid: int, csrf: str = Form(""), user=Depends(h.superuser_user),
                            conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        row = conn.execute("SELECT name FROM api_tokens WHERE id = ?", (tid,)).fetchone()
        if row and apitokens.revoke(conn, tid):
            audit(conn, user["username"], h.client_ip(request), "api token revoked", row["name"])
            h.flash(request, "Token revoked.")
        else:
            h.flash(request, "No live token with that id.", kind="bad")
        return RedirectResponse(TOKENS, status_code=303)

    @app.get(FIX_ORDERS)
    def admin_fix_orders(request: Request, user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        return h.render(request, "admin_fix_orders.html", user, conn=conn, orders=orders(conn))

    @app.post(FIX_ORDERS + "/{oid}/close")
    def admin_fix_order_close(request: Request, oid: int, csrf: str = Form(""), user=Depends(h.superuser_user),
                              conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if close(conn, oid, user["username"], h.client_ip(request)):
            h.flash(request, f"Fix order #{oid} closed.")
        else:
            h.flash(request, "Only an open, claimed or pr open order can be closed.", kind="bad")
        return RedirectResponse(FIX_ORDERS, status_code=303)
