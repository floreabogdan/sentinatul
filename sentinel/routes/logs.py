"""POST /api/probe/v1/logs (logs-part5): log lines shipped by a root probe 1.5. Every limit is checked here;
nothing the probe says about sizes or paths is trusted (sentinel/remotelogs.py)."""
from __future__ import annotations

import datetime as dt
from contextlib import closing

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .. import remotelogs, servers
from ..db import audit, connect


def register(app, h) -> None:
    settings = h.settings

    def reply(server, body: dict, status: int = 200, extra: dict | None = None) -> JSONResponse:
        headers = {"X-Probe-Logs-Budget": str(int(server["log_daily_mb"] or 100))}
        headers.update(extra or {})
        return JSONResponse(body, status_code=status, headers=headers)

    @app.post("/api/probe/v1/logs")
    async def probe_logs(request: Request):
        ip = h.client_ip(request)
        now = dt.datetime.now(dt.timezone.utc)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                server = h.bearer_server(request, c)
                if remotelogs.too_soon(server, now):
                    return server, True
                # set before parsing: a bad body still counts toward the rate
                c.execute("UPDATE servers SET logs_received_at = ? WHERE id = ?",
                          (now.isoformat(timespec="seconds"), server["id"]))
                c.commit()
                return server, False
        server, soon = await run_in_threadpool(authorize)
        if soon:
            return reply(server, {"error": "too-soon"}, 429, {"Retry-After": "60"})
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > remotelogs.MAX_GZ:
            return reply(server, {"error": "too-large"}, 413)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > remotelogs.MAX_GZ:
                return reply(server, {"error": "too-large"}, 413)
        size = len(body)

        def process():
            with closing(connect(settings.db_path)) as c:
                fresh = servers.get(c, server["id"])
                if remotelogs.day_limit_left(c, fresh, now) < size:
                    remotelogs.refuse_day(c, fresh, now, size)
                    return 429, {"error": "day-budget"}
                if not remotelogs.free_ok(settings):
                    remotelogs.set_error(c, "less than 5 GB free on data/: log batches refused", now)
                    return 507, {"error": "disk-full"}
                try:
                    records = remotelogs.parse_batch(remotelogs.gunzip_capped([bytes(body)]))
                except remotelogs.Rejected as e:
                    audit(c, None, ip, "probe logs rejected", f"{fresh['slug']}: {e}", server_id=fresh["id"])
                    c.commit()
                    return e.status, {"error": str(e)}
                out = remotelogs.store(settings, c, fresh, records, now, size)
                res = {"ok": True, "lines": out["lines"]}
                if remotelogs.over_budget(c, fresh, now):
                    res["warning"] = "over-budget"
                return 200, res
        status, res = await run_in_threadpool(process)
        return reply(server, res, status)
