"""Probe 1.4 indicators: the page /s/<slug>/host/indicators (whole server, or one project with ?project=),
acknowledging a finding, the allowed script hosts, samples and the owner's switches. The page is
templates/indicators.html, filled by indicators.view(). Routes are added in register()."""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import access as useraccess
from .. import auth, indicators, nav, servers
from ..db import audit
from .servers import back, writable_server


def can_samples(conn: sqlite3.Connection, user, srv) -> bool:
    """Samples are attacker code: the owner (superuser) only, not the server's managers (Alix, batch 11)."""
    return useraccess.member_role(conn, user, srv["id"]) == useraccess.SUPERUSER


def section(conn: sqlite3.Connection, settings, user, srv, scope: str | None = None) -> dict | None:
    """The `ind` context of the indicators page, whole server (scope None) or one project; None when the user has
    no host_view or the server never sent indicators."""
    if not useraccess.can(conn, user, srv, "host_view"):
        return None
    v = indicators.view(conn, settings, srv, scope, samples=can_samples(conn, user, srv),
                        projects=useraccess.view_scope(conn, user, srv).projects)
    if v is not None:
        v["can_ack"] = useraccess.can(conn, user, srv, "accept")
        v["can_confirm"] = can_samples(conn, user, srv)
        v["can_clean_all"] = v["can_confirm"] and auth.is_superadmin(user)
    return v


RE_BACK = re.compile(r"/(host/indicators|host|project/[A-Za-z0-9._-]{1,100})(\?[A-Za-z0-9=&._-]{0,200})?")


def _back(url: str) -> str:
    """Where the form came from: the indicators page (maybe ?project=), else the indicators page (the caller
    puts it under /s/<slug>/)."""
    return url if RE_BACK.fullmatch(url) else PAGE


PAGE = indicators.PAGE


def project_keys(conn: sqlite3.Connection, user, srv) -> list[str]:
    """The projects the viewer may filter the page on: those with indicators, limited to his projects."""
    keys = [r[0] for r in conn.execute("SELECT DISTINCT scope FROM indicators WHERE server_id = ? AND scope != "
                                       "'server' ORDER BY scope", (srv["id"],))]
    allowed = useraccess.view_scope(conn, user, srv).projects
    return [k for k in keys if allowed is None or k in allowed]


def register(app: FastAPI, h) -> None:
    @app.get(PAGE, response_class=HTMLResponse)
    def indicators_page(request: Request, project: str = "", user=Depends(h.current_user),
                        conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        if not useraccess.can(conn, user, srv, "host_view"):
            raise HTTPException(404, "Not found.")
        keys = project_keys(conn, user, srv)
        scope = project or None
        if scope is not None and scope not in keys:
            allowed = useraccess.view_scope(conn, user, srv).projects
            if allowed is not None and scope not in allowed:
                raise HTTPException(404, "Not found.")
        return h.render(request, "indicators.html", user, conn=conn, srv=srv,
                        ind=section(conn, h.settings, user, srv, scope), projects=keys,
                        may_settings=useraccess.can(conn, user, srv, "server_settings"))   # link to its switch

    @app.post("/host/indicators/{iid}/ack")
    def indicator_ack(request: Request, iid: int, csrf: str = Form(""), server_id: int | None = Form(None),
                      back: str = Form(""), user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        h.require(conn, user, srv, "accept")
        row = indicators.get(conn, srv["id"], iid)
        if row is None:
            raise HTTPException(404, "Unknown finding on this server.")
        if indicators.acknowledge(conn, srv["id"], iid, user["username"]):
            audit(conn, user["username"], h.client_ip(request), "indicator acknowledged",
                  f"{row['rule']} {row['path'][:300]}", server_id=srv["id"])
            h.flash(request, "Finding acknowledged: it stays in the history below.")
        return RedirectResponse(nav.server_path(srv["slug"], _back(back)), status_code=303)

    @app.post("/host/indicators/{iid}/verdict")
    def indicator_verdict(request: Request, iid: int, verdict: str = Form(""), note: str = Form(""),
                          csrf: str = Form(""), server_id: int | None = Form(None), back: str = Form(""),
                          user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Probe 1.8, bound to the finding's content (sha256): "clean" (owner or manager) acknowledges this
        server's findings on it, also when they come back; "bad" (the owner, only for a finding with a sample)
        flags that content on every server. Audited."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        if verdict == "clean-everywhere":
            # audit 2026-12-02: a content judged fine once (a vendor file, a theme bundle) is fine on every server
            # at the same path tail; it acts on servers beyond this one, so only the Sentinel superadmin
            if not (auth.is_superadmin(user) and can_samples(conn, user, srv)):
                raise HTTPException(403, "Only the Sentinel owner marks a content clean on every server.")
            row = indicators.get(conn, srv["id"], iid)
            if row is None or not row["sha256"] or row["rule"] == indicators.BAD_HASH_RULE:
                raise HTTPException(404, "Unknown finding on this server, or one without a file hash.")
            n = indicators.clean_everywhere(conn, srv, row, user["username"], h.client_ip(request),
                                            note or row["rule"])
            h.flash(request, f"Content marked clean on every server at …/{indicators.tail_of(row['path'])}: "
                             f"{n} finding(s) acknowledged.")
            return RedirectResponse(nav.server_path(srv["slug"], _back(back)), status_code=303)
        if verdict == "bad":
            if not can_samples(conn, user, srv):
                raise HTTPException(403, "Only the owner of the server confirms a sample as malicious.")
        elif verdict == "clean":
            h.require(conn, user, srv, "accept")
        else:
            raise HTTPException(400, "Unknown verdict.")
        row = indicators.get(conn, srv["id"], iid)
        if row is None or not row["sha256"]:
            raise HTTPException(404, "Unknown finding on this server, or one without a file hash.")
        if verdict == "bad" and not row["sample"]:
            raise HTTPException(400, "Only a finding with a sample can be confirmed malicious.")
        n = indicators.set_verdict(conn, srv, row["sha256"], verdict, user["username"], h.client_ip(request),
                                   note or row["rule"])
        h.flash(request, f"Content marked clean on this server: {n} finding(s) acknowledged." if verdict == "clean"
                else f"Content confirmed malicious: {n} new finding(s) on servers that have it.")
        return RedirectResponse(nav.server_path(srv["slug"], _back(back)), status_code=303)

    @app.post("/host/indicators/script-hosts")
    def indicator_script_hosts(request: Request, hosts: str = Form(""), csrf: str = Form(""),
                               server_id: int | None = Form(None), user=Depends(h.current_user),
                               conn: sqlite3.Connection = Depends(h.db)):
        """The owner or a manager of the server lists extra hosts its shops may load scripts from (batch 11).
        Sentinel applies the list when it ingests, so a change re-grades without a new probe config."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        h.require(conn, user, srv, "accept")
        got, bad = indicators.parse_script_hosts(hosts)
        if bad:
            h.flash(request, "Not allowed (nothing saved): " + ", ".join(bad[:5]), "bad")
        elif len(got) > indicators.MAX_SCRIPT_HOSTS:
            h.flash(request, f"At most {indicators.MAX_SCRIPT_HOSTS} hosts (nothing saved).", "bad")
        else:
            out = indicators.set_script_hosts(conn, srv, got, user["username"], h.client_ip(request))
            shared = [x for x in got if indicators.path_shared(x)]
            if shared:
                h.flash(request, f"Saved ({len(got)}), but {', '.join(shared[:5])} serve anybody's files under a "
                                 "path: a script from any project there is now allowed.", "bad")
            elif out["added"] or out["removed"]:
                h.flash(request, f"Allowed script hosts saved ({len(got)}); {out['closed']} open finding(s) closed.")
        return RedirectResponse(nav.server_path(srv["slug"], PAGE) + "#tab=hosts", status_code=303)

    @app.get("/host/indicators/sample/{sha256}")
    def indicator_sample(request: Request, sha256: str, user=Depends(h.current_user),
                         conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        if not can_samples(conn, user, srv):
            raise HTTPException(404, "Not found.")
        path = indicators.sample_path(h.settings, srv["slug"], sha256)
        if path is None:
            raise HTTPException(404, "No such sample (samples are kept 30 days).")
        data = path.read_bytes()[:indicators.MAX_SAMPLE]
        audit(conn, user["username"], h.client_ip(request), "indicator sample downloaded", sha256,
              server_id=srv["id"])
        # never rendered: plain text, no sniffing, always a download
        return Response(data, media_type="text/plain; charset=utf-8",
                        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                                 "Content-Disposition": f'attachment; filename="{sha256}.txt"'})

    @app.post("/admin/servers/{sid}/indicators")
    def indicator_switches(request: Request, sid: int, enabled: str | None = Form(None),
                           send_samples: str | None = Form(None), magento_db: str | None = Form(None),
                           csrf: str = Form(""), user=Depends(h.superuser_user),
                           conn: sqlite3.Connection = Depends(h.db)):
        """The owner (server_settings) switches indicators, samples and the Magento database check."""
        h.check_csrf(request, csrf)
        s = writable_server(conn, sid)
        if not servers.uses_probe(s):
            raise HTTPException(400, "The local server has no probe.")
        changed = indicators.set_switches(conn, s, enabled == "1", send_samples == "1", magento_db == "1",
                                          user["username"], h.client_ip(request))
        if enabled != "1" and "1" in (send_samples, magento_db):
            h.flash(request, "Samples and the Magento database check need indicators on: they stay off.", "bad")
        elif changed:
            h.flash(request, f"{s['slug']}: {', '.join(changed)}. The probe reads this from its config.json: "
                             "generate a new key or edit the file on the server.")
        return back(conn, user, sid, "indicators")
