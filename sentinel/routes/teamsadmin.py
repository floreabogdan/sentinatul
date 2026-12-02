"""Owner page for Microsoft Teams links: /admin/teams (design 2026-11-30, section 2).

Every change needs a fresh 2FA code. The link is typed once: pages show teams.mask(url), and no audit row,
flash message or log line ever holds it."""
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import auth, teams
from .. import servers as servers_mod
from ..db import audit
from .members import server_areas

TEAMS = "/admin/teams"
REFUSED = "teams link refused"          # audit action of a wrong 2FA code; also listed in auth.STEP_UP_REFUSED


def register(app: FastAPI, h) -> None:

    def listing_page(request, user, conn, status_code=200, error=""):
        # a change always needs a fresh code: the 5-minute window does not count
        return h.render(request, "admin_teams.html", user, status_code=status_code, conn=conn,
                        hooks=teams.listing(conn), error=error, stepup_fresh=False)

    def hook_or_404(conn, hid: int):
        row = teams.get(conn, hid)
        if row is None:
            raise HTTPException(404, "No such Teams link.")
        return row

    def server_choices(conn) -> list[dict]:
        """The servers a link can be tied to: the enabled ones, local first (servers.enabled)."""
        return [{"id": r["id"], "slug": r["slug"], "label": servers_mod.label(r)} for r in servers_mod.enabled(conn)]

    def edit_page(request, user, conn, hid: int, status_code=200, error="", server: int = 0):
        row = hook_or_404(conn, hid)
        choices = server_choices(conn)
        pick = next((p for p in choices if p["id"] == server), None)
        if server and pick is None:
            raise HTTPException(404, "No such server.")
        picked = {k for sid, k in teams._routes(conn, hid) if pick is not None and sid == pick["id"]}
        return h.render(request, "admin_teams_edit.html", user, status_code=status_code, conn=conn,
                        hook=teams.public(conn, row), error=error, stepup_fresh=False, pick_servers=choices,
                        pick=pick, areas=server_areas(conn, pick["id"]) if pick else [], picked=picked)

    def code_ok(conn, user, ip: str, code: str) -> str:
        """An empty text when the 2FA code is good, else the sentence to show."""
        result = auth.step_up(conn, user, ip, code, REFUSED, "teams link", session=None)
        return "" if result == "ok" else auth.STEP_UP_TEXT[result]

    @app.get(TEAMS)
    def admin_teams(request: Request, user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        return listing_page(request, user, conn)

    @app.post(TEAMS)
    def admin_teams_add(request: Request, name: str = Form(""), url: str = Form(""),
                        min_severity: str = Form("high"), approvals: str = Form(""), all_servers: str = Form(""),
                        code: str = Form(""), csrf: str = Form(""), user=Depends(h.superuser_user),
                        conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        if why := code_ok(conn, user, ip, code):
            return listing_page(request, user, conn, 400, error=why)
        try:
            hid = teams.add(conn, name, url, min_severity, approvals, all_servers, user["username"])
        except teams.TeamsError as e:
            return listing_page(request, user, conn, 400, error=str(e))
        audit(conn, user["username"], ip, "teams link added", f"#{hid} {teams.get(conn, hid)['name']}")
        h.flash(request, "Link added. Choose its servers and projects, then send a test card.")
        return RedirectResponse(f"{TEAMS}/{hid}", status_code=303)

    @app.get(TEAMS + "/{hid}")
    def admin_teams_one(request: Request, hid: int, server: int = 0, user=Depends(h.superuser_user),
                        conn: sqlite3.Connection = Depends(h.db)):
        return edit_page(request, user, conn, hid, server=server)

    @app.post(TEAMS + "/{hid}/test")
    def admin_teams_test(request: Request, hid: int, code: str = Form(""), csrf: str = Form(""),
                         user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        row = hook_or_404(conn, hid)
        if why := code_ok(conn, user, ip, code):
            return edit_page(request, user, conn, hid, 400, error=why)
        card = teams.card("Test card from Sentinel", "info", [("Link", row["name"]), ("Sent by", user["username"])],
                          "If you can read this in Teams, the link works.", f"{h.settings.base_url}{TEAMS}")
        status, err = teams.post(row["url"], card)       # through the module, so a test can replace teams.post
        teams.record(conn, hid, status, err, count=False)
        ok = status in teams.OK
        audit(conn, user["username"], ip, "teams test card", f"#{hid} {row['name']}: {'sent' if ok else 'failed'}")
        if ok:
            h.flash(request, "Test card sent. Look in the Teams channel.")
        else:
            h.flash(request, f"Teams did not take the card: {teams.get(conn, hid)['last_error']}", kind="bad")
        return RedirectResponse(f"{TEAMS}/{hid}", status_code=303)

    @app.post(TEAMS + "/{hid}/delete")
    def admin_teams_delete(request: Request, hid: int, code: str = Form(""), csrf: str = Form(""),
                           user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        row = hook_or_404(conn, hid)
        if why := code_ok(conn, user, ip, code):
            return edit_page(request, user, conn, hid, 400, error=why)
        teams.delete(conn, hid)
        audit(conn, user["username"], ip, "teams link deleted", f"#{hid} {row['name']}")
        h.flash(request, "Link deleted.")
        return RedirectResponse(TEAMS, status_code=303)

    @app.post(TEAMS + "/{hid}")
    def admin_teams_save(request: Request, hid: int, name: str = Form(""), url: str = Form(""),
                         min_severity: str = Form("high"), approvals: str = Form(""), all_servers: str = Form(""),
                         enabled: str = Form(""), code: str = Form(""), csrf: str = Form(""),
                         user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        hook_or_404(conn, hid)
        if why := code_ok(conn, user, ip, code):
            return edit_page(request, user, conn, hid, 400, error=why)
        try:
            teams.update(conn, hid, name, min_severity, approvals, all_servers, enabled, url=url)
        except teams.TeamsError as e:
            return edit_page(request, user, conn, hid, 400, error=str(e))
        new = ", new link" if url.strip() else ""
        audit(conn, user["username"], ip, "teams link changed", f"#{hid} {teams.get(conn, hid)['name']}{new}")
        h.flash(request, "Link saved.")
        return RedirectResponse(f"{TEAMS}/{hid}", status_code=303)

    @app.post(TEAMS + "/{hid}/routes")
    def admin_teams_routes(request: Request, hid: int, server_id: int = Form(0), whole: str = Form(""),
                           keys: list[str] = Form([]), code: str = Form(""), csrf: str = Form(""),
                           user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        row = hook_or_404(conn, hid)
        if why := code_ok(conn, user, ip, code):
            return edit_page(request, user, conn, hid, 400, error=why)
        pick = next((p for p in server_choices(conn) if p["id"] == server_id), None)
        if pick is None:
            return edit_page(request, user, conn, hid, 400, error="No such server.")
        keys = sorted({k for k in keys if k})
        if set(keys) - {a["key"] for a in server_areas(conn, server_id)}:
            return edit_page(request, user, conn, hid, 400, error="Choose projects of this server.",
                             server=server_id)
        teams.set_routes(conn, hid, server_id, bool(whole), keys)
        gets = "whole server" if whole else ", ".join(keys) or "nothing"
        audit(conn, user["username"], ip, "teams link routes", f"#{hid} {row['name']}: {pick['slug']} {gets}")
        h.flash(request, "Servers and projects saved.")
        return RedirectResponse(f"{TEAMS}/{hid}?server={server_id}", status_code=303)

    @app.post(TEAMS + "/{hid}/routes/remove")
    def admin_teams_route_remove(request: Request, hid: int, server_id: int = Form(0), code: str = Form(""),
                                 csrf: str = Form(""), user=Depends(h.superuser_user),
                                 conn: sqlite3.Connection = Depends(h.db)):
        """Take one server out of a link: the Remove button of its row (a disabled or gone server too)."""
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        row = hook_or_404(conn, hid)
        if why := code_ok(conn, user, ip, code):
            return edit_page(request, user, conn, hid, 400, error=why)
        if not any(sid == server_id for sid, _ in teams._routes(conn, hid)):
            return edit_page(request, user, conn, hid, 400, error="This link gets nothing from that server.")
        srv = servers_mod.get(conn, server_id)
        teams.set_routes(conn, hid, server_id, False, [])
        audit(conn, user["username"], ip, "teams link routes",
              f"#{hid} {row['name']}: {srv['slug'] if srv is not None else server_id} removed")
        h.flash(request, "Server removed from this link.")
        return RedirectResponse(f"{TEAMS}/{hid}", status_code=303)
