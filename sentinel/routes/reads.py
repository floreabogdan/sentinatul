"""POST /api/probe/v1/reads/{rid} (probe 2.0, plan 05): a root probe's answer to a read Sentinel handed out in
the poll. Gzip JSON {"ok": bool, "error": str, "data": {...}}; every size and shape is checked here and in
reads.finish (the body comes from the remote server)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from .. import nav, readkinds, reads, servers
from ..db import audit, connect

ERRORS = {400: "bad-answer", 404: "unknown read", 409: "already answered", 413: "too-large"}


def register(app, h) -> None:
    settings = h.settings

    @app.post("/api/probe/v1/reads/{rid}")
    async def probe_read_answer(rid: str, request: Request):
        ip = h.client_ip(request)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                return h.bearer_server(request, c)
        server = await run_in_threadpool(authorize)

        def note(why: str) -> None:
            with closing(connect(settings.db_path)) as c:
                audit(c, None, ip, "probe read answer refused", f"{server['slug']} {rid[:40]}: {why}",
                      server_id=server["id"])
                c.commit()

        async def fail(status: int, why: str = "") -> JSONResponse:
            if status in (400, 413):          # a refused body: one audit row
                await run_in_threadpool(note, why or ERRORS[status])
            return JSONResponse({"error": ERRORS[status]}, status_code=status)

        if not reads.RE_RID.match(rid):
            return await fail(400, "bad read id")
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > reads.MAX_GZ:
            return await fail(413)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > reads.MAX_GZ:
                return await fail(413)

        def process():
            try:
                raw = reads.gunzip(bytes(body))
            except ValueError as e:
                return (413 if str(e) == "too-large" else 400), str(e)
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                return 400, "not JSON"
            with closing(connect(settings.db_path)) as c:
                fresh = servers.get(c, server["id"])
                return reads.finish(c, settings, fresh, rid, data), ""
        status, why = await run_in_threadpool(process)
        if status == 200:
            return JSONResponse({"ok": True})
        return await fail(status, why)

    @app.post("/collect")
    def collect_now(request: Request, csrf: str = Form(""), server_id: int | None = Form(None), kind: str = Form(""),
                    user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """Ask the probe for a fresh audit or inventory bundle now (owner and managers; read kind collect)."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        try:
            reads.request(conn, settings, srv, "collect", {"kind": kind}, user)
        except PermissionError:
            raise HTTPException(403, "Only the owner or a manager of this server can ask for a collect.")
        except ValueError as e:
            h.flash(request, str(e), "bad")
        else:
            if readkinds.wait_label(srv):
                h.flash(request, f"Asked the probe for a fresh {kind} bundle: the probe answers within 5 minutes,"
                                 " then uploads it.")
            else:
                h.flash(request, f"Asked the probe for a fresh {kind} bundle: it uploads it within a few minutes.")
            audit(conn, user["username"], h.client_ip(request), "collect now", kind, server_id=srv["id"])
        return RedirectResponse(nav.server_path(srv["slug"], "/host"), status_code=303)
