"""POST /api/probe/v1/beat (probe 2.0, design §6.3, §8.3): the live beat of a 2.0 probe. The body is gzip JSON
(Content-Encoding: gzip or the gzip magic) or plain JSON, at most live.MAX_RAW bytes decompressed; Sentinel never
holds more than MAX_RAW + 1 decompressed bytes. sentinel/live.py stores it."""
from __future__ import annotations

import datetime as dt
import zlib
from contextlib import closing

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .. import live, servers
from ..db import connect

GZIP_MAGIC = b"\x1f\x8b"


def _unpack(data: bytes, gzipped: bool) -> bytes | None:
    """The decompressed body, None when over live.MAX_RAW; zlib.error on a bad gzip stream."""
    if not gzipped:
        return data if len(data) <= live.MAX_RAW else None
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, live.MAX_RAW + 1)
    if len(out) > live.MAX_RAW or d.unconsumed_tail:
        return None
    return out


def register(app, h) -> None:
    settings = h.settings

    @app.post("/api/probe/v1/beat")
    async def probe_beat(request: Request):
        now = dt.datetime.now(dt.timezone.utc)

        def authorize():
            with closing(connect(settings.db_path)) as c:
                server = h.bearer_server(request, c)
                if server["probe_command"] == "decommission":
                    return server, 409
                last = servers.parse_time(server["last_beat_at"])
                if last is not None and (now - last).total_seconds() < live.MIN_INTERVAL:
                    return server, 429
                # set before reading the body: a bad body still counts toward the rate
                c.execute("UPDATE servers SET last_beat_at = ? WHERE id = ?",
                          (now.isoformat(timespec="seconds"), server["id"]))
                c.commit()
                return server, 0
        server, refused = await run_in_threadpool(authorize)
        if refused == 409:
            return JSONResponse({"error": "decommissioning"}, status_code=409)
        if refused == 429:
            return JSONResponse({"error": "too-soon"}, status_code=429,
                                headers={"Retry-After": str(live.MIN_INTERVAL)})
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > live.MAX_RAW:
                return JSONResponse({"error": "too-large"}, status_code=413)
        data = bytes(body)
        gzipped = (request.headers.get("content-encoding", "").lower() == "gzip"
                   or data[:2] == GZIP_MAGIC)
        try:
            raw = _unpack(data, gzipped)
        except zlib.error:
            return JSONResponse({"error": "bad-beat"}, status_code=400)
        if raw is None:
            return JSONResponse({"error": "too-large"}, status_code=413)

        def process():
            with closing(connect(settings.db_path)) as c:
                fresh = servers.get(c, server["id"])
                try:
                    return 200, live.receive(c, settings, fresh, raw, now=int(now.timestamp()))
                except (live.BeatError, UnicodeDecodeError):
                    return 400, {"error": "bad-beat"}
        status, res = await run_in_threadpool(process)
        return JSONResponse(res, status_code=status)
