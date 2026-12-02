"""/api/v1: the user-token API for the laptop agent (plan 10, design D12). The one place where a user API token is
read. It never touches request.session, and no session route reads the Authorization header, so neither can stand
in for the other."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .. import apitokens, db, fixorders, projectlinks

ERR_TOKEN = "Unknown, expired or revoked API token."
ERR_SCOPE = "This token may not use '{scope}'."
ERR_RATE = "Too many requests: 60 per minute per token."
ERR_PATH = "Not found."


class ApiError(Exception):
    def __init__(self, status: int, error: str, headers: dict | None = None):
        super().__init__(error)
        self.status, self.error, self.headers = status, error, headers


def bearer(request: Request) -> str:
    """The token after "Bearer " (scheme case-insensitive), or ""."""
    value = request.headers.get("authorization", "")
    scheme, _, rest = value.partition(" ")
    return rest.strip() if scheme.lower() == "bearer" else ""


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _unauth() -> ApiError:
    return ApiError(401, ERR_TOKEN, {"WWW-Authenticate": "Bearer"})


def guard(request: Request, conn: sqlite3.Connection, scope: str) -> sqlite3.Row:
    """The token row, or raises ApiError. The rate check reads no database row."""
    if request.scope.get("root_path"):                  # /s/<slug>/api/...: the API has no server prefix
        raise ApiError(404, ERR_PATH)
    t = bearer(request)
    if not t:
        raise _unauth()
    if not apitokens.rate_ok(apitokens.hash_of(t)):
        raise ApiError(429, ERR_RATE, {"Retry-After": "60"})
    row, reason = apitokens.lookup(conn, t)
    if reason != "ok":
        ip = _client_ip(request)
        hour = db.now()[:13]
        key = f"api_401:{ip}"
        if db.kv_get(conn, key) != hour:
            db.kv_set(conn, key, hour)
            db.audit(conn, "-", ip, "api token refused", reason)      # reason only, never the token
        raise _unauth()
    if not apitokens.has_scope(row, scope):
        raise ApiError(403, ERR_SCOPE.format(scope=scope))
    apitokens.touch(conn, row["id"])
    return row


def actor(tok) -> str:
    return f"api:{tok['name']}"


async def read_json(request: Request, max_bytes: int = 1 << 20) -> object:
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > max_bytes:
        raise ApiError(413, "Body too large.")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > max_bytes:
            raise ApiError(413, "Body too large.")
    try:
        return json.loads(bytes(body).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ApiError(400, "Body is not JSON.") from None


def register(app: FastAPI, h) -> None:
    settings = h.settings

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, e: ApiError):
        return JSONResponse({"error": e.error}, status_code=e.status, headers=e.headers)

    def conn():
        return closing(db.connect(settings.db_path))

    @app.get("/api/v1/token")
    async def api_token(request: Request):
        def work():
            with conn() as c:
                tok = guard(request, c, "")
                u = c.execute("SELECT username FROM users WHERE id = ?", (tok["user_id"],)).fetchone()
                return {"name": tok["name"], "scopes": [s for s in tok["scopes"].split(",") if s],
                        "expires_at": tok["expires_at"], "user": u["username"] if u else ""}
        return await run_in_threadpool(work)

    @app.get("/api/v1/links/todo")
    async def api_links_todo(request: Request):
        include_all = request.query_params.get("all") == "1"

        def work():
            with conn() as c:
                guard(request, c, "links")
                return projectlinks.todo(c, include_all)
        return await run_in_threadpool(work)

    @app.post("/api/v1/links/suggest")
    async def api_links_suggest(request: Request):
        def auth():
            with conn() as c:
                return guard(request, c, "links")
        tok = await run_in_threadpool(auth)
        body = await read_json(request)

        def work():
            with conn() as c:
                try:
                    return projectlinks.suggest(c, tok["id"], actor(tok), h.client_ip(request), body)
                except ValueError as e:
                    raise ApiError(400, str(e)) from None
        return await run_in_threadpool(work)

    @app.get("/api/v1/fix-orders")
    async def api_fix_orders(request: Request, state: str = "open"):
        def work():
            with conn() as c:
                guard(request, c, "fix")
                try:
                    return {"orders": fixorders.listing(c, state)}
                except fixorders.OrderError as e:
                    raise ApiError(e.status, str(e)) from None
        return await run_in_threadpool(work)

    @app.post("/api/v1/fix-orders/{oid}")
    async def api_fix_order_report(request: Request, oid: int):
        def auth():
            with conn() as c:
                return guard(request, c, "fix")
        tok = await run_in_threadpool(auth)
        body = await read_json(request)

        def work():
            with conn() as c:
                try:
                    return {"order": fixorders.report(c, oid, body, actor(tok), h.client_ip(request))}
                except fixorders.OrderError as e:
                    raise ApiError(e.status, str(e)) from None
        return await run_in_threadpool(work)
