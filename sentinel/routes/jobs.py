"""Jobs: the one live stream GET /live, the page /jobs and /jobs.json (plan next6-06)."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from .. import auth, jobs, livestream
from ..db import connect

SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
BUSY = "Too many live streams are open. The page asks again by itself.\n"


def register(app: FastAPI, h) -> None:
    def who(request: Request):
        """(user id, session token) of the signed-in user, or None. Runs in a worker thread."""
        conn = connect(h.settings.db_path)
        try:
            u = h.current_user(request, conn)
            return u["id"], u["session_token"]
        except Exception:  # noqa: BLE001 - LoginRequired (web.py) or anything else: not signed in
            return None
        finally:
            conn.close()

    @app.get("/live")
    async def live(request: Request):
        me = await run_in_threadpool(who, request)             # the session is checked when the stream opens
        if me is None:
            return Response("Sign in first.\n", status_code=401, media_type="text/plain")
        token = livestream.acquire(me[0])
        if token is None:
            return Response(BUSY, status_code=503, media_type="text/plain", headers={"Retry-After": "5"})
        return StreamingResponse(livestream.stream(h.settings.db_path, me[0], me[1], token),
                                 media_type="text/event-stream", headers=SSE_HEADERS)

    @app.get("/jobs", response_class=HTMLResponse)
    def jobs_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        rows = jobs.visible(conn, user)
        return h.render(request, "jobs.html", user, conn=conn, rows=rows, staff=auth.is_staff(user),
                        reload_every=5 if any(j["active"] for j in rows) else 0)

    @app.get("/jobs.json")
    def jobs_json(since: str = "0", user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        return JSONResponse({"jobs": jobs.visible(conn, user, since_id=since)})
