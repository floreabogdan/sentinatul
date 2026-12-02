"""The one live stream (next6-06): the caps and the async generator behind GET /live.

One uvicorn process serves everything, so the generator never touches SQLite on the event loop: each look at
the database is one call of _snapshot() in a worker thread. The stream ends by itself after MAX_SECONDS (the
browser's EventSource reconnects), when the user's session ends, and when the client goes away (Starlette
cancels the generator; the finally frees the slot)."""
from __future__ import annotations

import asyncio
import json
import logging
import time

from fastapi.concurrency import run_in_threadpool

from . import access, jobs, mutes
from .db import connect

log = logging.getLogger(__name__)

TICK = 2.0             # seconds between two looks at the database
PING = 15.0            # a ": ping" comment after this long without one (keeps proxies from closing the stream)
MAX_SECONDS = 600.0    # the stream ends by itself after this long
RETRY_MS = 5000        # the browser waits this long before it reconnects
PER_USER = 3           # open streams per user ...
TOTAL = 60             # ... and for everyone together

_open: dict[int, list[float]] = {}     # user id -> one deadline (time.monotonic) per open stream


def acquire(uid: int, now: float | None = None) -> float | None:
    """Take one stream slot for this user: the slot's token (give it to release), or None when over a cap.
    Call it on the event loop (no await inside, so two requests cannot both take the last slot)."""
    now_ = time.monotonic() if now is None else now
    for k in list(_open):                  # a slot nobody released heals when its deadline passes
        _open[k] = [d for d in _open[k] if d > now_]
        if not _open[k]:
            del _open[k]
    if len(_open.get(uid, ())) >= PER_USER or open_count() >= TOTAL:
        return None
    token = now_ + MAX_SECONDS + 30
    _open.setdefault(uid, []).append(token)
    return token


def release(uid: int, token: float | None) -> None:
    held = _open.get(uid)
    if held is None:
        return
    if token in held:
        held.remove(token)
    if not held:
        del _open[uid]


def open_count() -> int:
    return sum(len(v) for v in _open.values())


def _snapshot(db_path, uid: int, tok: str, mark: int | None):
    """One look at the database, in a worker thread. None = the session ended. Else (the jobs the user sees,
    how many events he may see are newer than `mark`, the mark). mark None = the stream just opened: the
    newest event id of now becomes the mark."""
    conn = connect(db_path)
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ? AND session_token = ?", (uid, tok)).fetchone()
        if user is None:
            return None
        rows = jobs.visible(conn, user, limit=200)
        if mark is None:
            return rows, 0, conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        servers = {s["id"]: s for s in access.visible_servers(conn, user)}
        scopes, quiet, n = {}, {}, 0
        for r in conn.execute("SELECT server_id, scope, kind FROM events WHERE id > ? ORDER BY id LIMIT 500",
                              (mark,)):
            srv = servers.get(r["server_id"])
            if srv is None:
                continue
            if srv["id"] not in scopes:
                scopes[srv["id"]] = access.view_scope(conn, user, srv)
                quiet[srv["id"]] = mutes.muted_kinds(conn, srv["id"])   # a muted kind leaves Today: no toast either
            if r["kind"] in quiet[srv["id"]]:
                continue
            n += 1 if access.sees_event(scopes[srv["id"]], r["scope"]) else 0
        return rows, n, mark
    finally:
        conn.close()


def _sse(event: str, data) -> bytes:
    """One server-sent event. json.dumps escapes every newline, so a text can never start a second event."""
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()


async def stream(db_path, uid: int, tok: str, token: float | None = None):
    """The body of GET /live for one signed-in user. `token` is his slot from acquire()."""
    try:
        t0 = last_ping = time.monotonic()
        yield f"retry: {RETRY_MS}\n\n: ping\n\n".encode()
        seen: dict[int, tuple] = {}
        alerts, mark, first = 0, None, True
        while time.monotonic() - t0 < MAX_SECONDS:
            try:
                snap = await run_in_threadpool(_snapshot, db_path, uid, tok, mark)
            except Exception as e:  # noqa: BLE001 - a database error ends this stream; the browser reconnects
                log.warning("live stream: %s", e)
                return
            if snap is None:
                return                                   # signed out
            rows, n, mark = snap
            for j in reversed(rows):                     # oldest first
                sig = (j["updated_at"], j["state"], j["done"], j["total"], j["step"])
                if seen.get(j["id"]) == sig:
                    continue
                seen[j["id"]] = sig
                if first and not j["active"]:
                    continue                             # a job that was finished before the stream is not news
                yield _sse("job", j)
            first = False
            if n != alerts:
                alerts = n
                yield _sse("alerts", {"new": n})
            if time.monotonic() - last_ping >= PING:
                last_ping = time.monotonic()
                yield b": ping\n\n"
            await asyncio.sleep(TICK)
    finally:
        release(uid, token)
