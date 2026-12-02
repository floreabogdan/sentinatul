"""Probe fleet (probe-fleet spec): the install bundle, and the lifecycle of a remote server's probe (pause,
resume, decommission, archive). Routes are added in register(); h is the helpers namespace built by
web.create_app.

Who (DECISIONS.md, 2026-11-25): pause and resume = the owner and the server's manager; decommission, archive
without the probe and the archive list = the owner only. Every POST: CSRF, a fresh TOTP code (the step-up
lockout of auth.step_up), audit with the server id, a mail to the owner."""
from __future__ import annotations

import datetime as dt
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from .. import access as useraccess
from .. import auth, mailer, probereleases, probeupdates, servers
from ..db import connect

INSTALL_CACHE = "no-store"     # no shared cache keeps a bundle (or a 404) root runs (review I-1, M-8)
INSTALL_PREFIX = "/probe/install-"
TOO_OLD = "The probe is too old: press Update now first."
ARCHIVE_PROBE_LEFT = ("The probe on this server takes no commands: archiving does NOT stop it and does NOT remove its "
                      "ban rules (Sentinel only refuses its key). Uninstall it by hand: sudo sh install.sh --uninstall.")
# the step-up refusals of these forms (they share the 5-wrong-codes lockout: auth.STEP_UP_REFUSED)
PAUSE_REFUSED, DECOMMISSION_REFUSED, ARCHIVE_REFUSED = \
    "probe pause refused", "probe decommission refused", "server archive refused"


def may_pause(conn: sqlite3.Connection, user, s) -> bool:
    """Pause / resume: the owner, or this server's manager while he can see it; never the local server."""
    if servers.is_local(s) or not useraccess.can(conn, user, s, "probe_pause"):
        return False
    return useraccess.member_role(conn, user, s["id"]) == useraccess.SUPERUSER or \
        any(v["id"] == s["id"] for v in useraccess.visible_servers(conn, user))


def lifecycle_context(conn: sqlite3.Connection, user, s, now: dt.datetime | None = None) -> dict:
    """What the Lifecycle block of the server page shows (templates/_lifecycle.html)."""
    info = servers.probe_info(s)
    state = servers.lifecycle(s, info)
    owner = useraccess.member_role(conn, user, s["id"]) == useraccess.SUPERUSER
    report = servers.decommission_report(s)
    return {"state": state, "label": servers.LIFECYCLE_LABELS[state], "local": servers.is_local(s),
            "archived": state == "archived", "owner": owner, "may_pause": may_pause(conn, user, s),
            "pause_ok": servers.supports(info, "pause"), "decommission_ok": servers.supports(info, "decommission"),
            "can_archive": owner and servers.can_archive_without_probe(s, now),
            "archive_reason": servers.archive_reason(s, now),
            "by": s["command_by"], "at": (s["command_at"] or "")[:16].replace("T", " "),
            "archived_by": s["archived_by"], "archived_at": (s["archived_at"] or "")[:16].replace("T", " "),
            "report": report, "too_old": TOO_OLD, "probe_left": ARCHIVE_PROBE_LEFT}


def register(app: FastAPI, h) -> None:
    settings, flash, check_csrf, client_ip = h.settings, h.flash, h.check_csrf, h.client_ip
    db, current_user = h.db, h.current_user

    @app.get(INSTALL_PREFIX + "{name}.tar")
    def install_bundle(name: str):
        """The install screen's bundle, without login: only the newest release that is not yanked (the files
        are public, signed, and hold no key). Any other seq: 404."""
        if not probereleases.RE_SEQ_DIR.fullmatch(name):       # "8" only: not "08", "+8", "8.0"
            raise HTTPException(404, "No such install bundle.")
        seq = int(name)
        conn = connect(settings.db_path)
        try:
            latest = probeupdates.latest_seq(conn)
        finally:
            conn.close()
        if latest is None or seq != latest:
            raise HTTPException(404, "No such install bundle.")
        try:
            data = probereleases.install_tar(settings, seq)
        except probereleases.ReleaseError:
            raise HTTPException(404, "No such install bundle.") from None
        return Response(data, media_type="application/x-tar",
                        headers={"Cache-Control": INSTALL_CACHE,
                                 "Content-Disposition": f'attachment; filename="install-{seq}.tar"'})

    # ---------- lifecycle ----------
    def lifecycle_target(request: Request, conn: sqlite3.Connection, user, sid: int, csrf: str,
                         owner_only: bool) -> sqlite3.Row:
        """The server of a lifecycle form. Unknown, or not readable by the user: 404; readable (his manager)
        but the owner's: 403; archived: 409; the local server: 400."""
        check_csrf(request, csrf)
        s = servers.get(conn, sid)
        if s is None:
            raise HTTPException(404, "Unknown server.")
        role = useraccess.member_role(conn, user, sid)
        if role != useraccess.SUPERUSER:
            if not may_pause(conn, user, s):
                raise HTTPException(404, "Unknown server.")
            if owner_only:
                raise HTTPException(403, "Only the owner does this.")
        if servers.is_archived(s):
            raise HTTPException(409, servers.ARCHIVED_TEXT)
        if servers.is_local(s):
            raise HTTPException(400, "The local server has no probe lifecycle.")
        return s

    def code_ok(request: Request, conn, user, s, code: str, refused: str, what: str, failed: str) -> bool:
        checked = auth.step_up(conn, user, client_ip(request), code, refused, f"{s['slug']}: {what}", s["id"],
                                 session=request.session)
        if checked != "ok":
            flash(request, f"{auth.STEP_UP_TEXT[checked]} {failed}", "bad")
        return checked == "ok"

    def back(sid: int, conn, user) -> RedirectResponse:
        from .servers import back as settings_back      # routes.servers imports this module
        return settings_back(conn, user, sid, "lifecycle")

    @app.post("/admin/servers/{sid}/pause")
    def pause_probe(request: Request, sid: int, code: str = Form(""), csrf: str = Form(""),
                    user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The probe stops collecting, uploading and running actions at its next poll (owner or manager, TOTP)."""
        s = lifecycle_target(request, conn, user, sid, csrf, owner_only=False)
        if not servers.supports(servers.probe_info(s), "pause"):
            flash(request, TOO_OLD, "bad")
            return back(sid, conn, user)
        if code_ok(request, conn, user, s, code, PAUSE_REFUSED, "pause", "The probe was not paused."):
            try:
                servers.request_command(conn, sid, "pause", user["username"], client_ip(request))
                mailer.lifecycle_mail(conn, settings, servers.get(conn, sid), "paused", user["username"])
                flash(request, "Pause requested: the probe stops at its next poll (within 1 min, or within 1 h without actions).")
            except servers.ServerError as e:
                flash(request, str(e), "bad")
        return back(sid, conn, user)

    @app.post("/admin/servers/{sid}/resume")
    def resume_probe(request: Request, sid: int, code: str = Form(""), csrf: str = Form(""),
                     user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """The pause is lifted; the paused probe polls hourly, so it runs again within the hour."""
        s = lifecycle_target(request, conn, user, sid, csrf, owner_only=False)
        if servers.lifecycle(s) not in ("pause_requested", "paused"):
            flash(request, "The probe is not paused.", "bad")
            return back(sid, conn, user)
        if code_ok(request, conn, user, s, code, PAUSE_REFUSED, "resume", "The probe was not resumed."):
            try:
                servers.clear_command(conn, sid, user["username"], client_ip(request))
                mailer.lifecycle_mail(conn, settings, servers.get(conn, sid), "resumed", user["username"])
                flash(request, "Resume requested: the probe starts again within an hour.")
            except servers.ServerError as e:
                flash(request, str(e), "bad")
        return back(sid, conn, user)

    @app.post("/admin/servers/{sid}/decommission")
    def decommission_probe(request: Request, sid: int, confirm: str = Form(""), code: str = Form(""),
                           csrf: str = Form(""), user=Depends(current_user), conn: sqlite3.Connection = Depends(db)):
        """Owner only: the probe takes its ban rules away, writes DECOMMISSIONED.txt, reports and switches
        itself off; Sentinel then archives the server. The slug typed again confirms it."""
        s = lifecycle_target(request, conn, user, sid, csrf, owner_only=True)
        if not servers.supports(servers.probe_info(s), "decommission"):
            flash(request, TOO_OLD, "bad")
            return back(sid, conn, user)
        if (confirm or "").strip() != s["slug"]:
            flash(request, f"Type the server name ({s['slug']}) to confirm the decommission. Nothing changed.",
                  "bad")
            return back(sid, conn, user)
        if code_ok(request, conn, user, s, code, DECOMMISSION_REFUSED, "decommission", "Nothing was requested."):
            try:
                servers.request_command(conn, sid, "decommission", user["username"], client_ip(request))
                mailer.lifecycle_mail(conn, settings, servers.get(conn, sid), "decommission_requested",
                                      user["username"])
                flash(request, "Decommission requested: the probe does it at its next poll, then the server is archived.")
            except servers.ServerError as e:
                flash(request, str(e), "bad")
        return back(sid, conn, user)

    @app.post("/admin/servers/{sid}/archive")
    def archive_server(request: Request, sid: int, code: str = Form(""), csrf: str = Form(""),
                       probe_left: str = Form(""), user=Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)):
        """Owner only, without the probe's report (servers.archive_reason): decommission asked more than 2 h ago,
        no contact for more than 7 days, or a probe that takes no commands (1.2): then only with the tick
        probe_left ("the probe stays installed with its ban rules")."""
        s = lifecycle_target(request, conn, user, sid, csrf, owner_only=True)
        reason = servers.archive_reason(s)
        if reason is None:
            flash(request, "A server can be archived without its probe only when the decommission was requested over 2 h ago, "
                           "the probe has not been heard from for over 7 days, or the probe takes no commands.", "bad")
            return back(sid, conn, user)
        if reason == "no_commands" and probe_left != "1":
            flash(request, f"{ARCHIVE_PROBE_LEFT} Tick the box to confirm. Nothing was archived.", "bad")
            return back(sid, conn, user)
        if code_ok(request, conn, user, s, code, ARCHIVE_REFUSED, "archive without the probe", "Nothing was archived."):
            try:
                servers.archive(conn, sid, user["username"], None, client_ip(request))
                mailer.lifecycle_mail(conn, settings, servers.get(conn, sid), "archived", user["username"])
                flash(request, f"{servers.label(s)} was archived without a report from the probe: check its ban rules on the server.")
            except servers.ServerError as e:
                flash(request, str(e), "bad")
                return back(sid, conn, user)
            return RedirectResponse("/admin/servers#archive", status_code=303)
        return back(sid, conn, user)
