"""POST /mcp (next6 plan 02): the MCP endpoint for a user's AI agent. Stateless, one JSON-RPC message per request,
bearer token with the scope `read`, no session and no CSRF (as /api/v1). Protocol: sentinel/mcp.py."""
from __future__ import annotations

import json
import logging
from contextlib import closing
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from .. import apitokens, db, mcp, mcptools  # noqa: F401  (mcptools registers the tools)
from ..db import audit
from .api import ERR_PATH, ApiError, actor, guard

PATH = "/mcp"
ERR_ORIGIN = "Origin not allowed."
ERR_VERSION = "Unsupported MCP-Protocol-Version."
ERR_BODY = "Body too large."
ERR_METHOD = "Use POST."
log = logging.getLogger("sentinel.mcp")


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


def client_label(name, version) -> str:
    """What the audit row says about the client: its own words, so printable characters only and 80 at most."""
    text = " ".join(str(x) for x in (name, version) if isinstance(x, (str, int, float)) and not isinstance(x, bool))
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:80]


async def read_body(request: Request) -> bytes:
    n = request.headers.get("content-length", "")
    if n.isdigit() and int(n) > mcp.MAX_BODY:
        raise ApiError(413, ERR_BODY)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > mcp.MAX_BODY:
            raise ApiError(413, ERR_BODY)
    return bytes(body)


def _no_constant(name: str):
    raise ValueError(name)          # NaN and Infinity are not JSON


def _reply(obj: dict) -> Response:
    bad = "error" in obj and obj["error"]["code"] in (mcp.PARSE, mcp.INVALID)
    return Response(json.dumps(obj, ensure_ascii=True, separators=(",", ":")), status_code=400 if bad else 200,
                    media_type="application/json")


def register(app: FastAPI, h) -> None:
    settings = h.settings

    @app.post(PATH)
    async def mcp_post(request: Request):
        if request.scope.get("root_path"):
            raise ApiError(404, ERR_PATH)
        origin = request.headers.get("origin")
        if origin is not None and origin.strip().lower() != origin_of(settings.base_url):
            raise ApiError(403, ERR_ORIGIN)
        raw = await read_body(request)
        version = request.headers.get("mcp-protocol-version")
        ip = h.client_ip(request)

        def work() -> Response:
            with closing(db.connect(settings.db_path)) as c:
                tok = guard(request, c, "read")
                if version is not None and version not in mcp.VERSIONS:
                    raise ApiError(400, ERR_VERSION)
                try:
                    msg = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
                except (UnicodeDecodeError, ValueError, RecursionError):
                    return _reply(mcp.error(None, mcp.PARSE, "Parse error"))
                user = apitokens.user_of(c, tok)        # every builder answers as this user

                def run(tool, args):
                    return tool.build(c, settings, user, args)

                def hello(name, ver):
                    audit(c, actor(tok), ip, "mcp session", client_label(name, ver))
                try:
                    out = mcp.handle(msg, run, hello)
                except Exception:                       # a builder bug: logged here, never shown to the client
                    log.exception("mcp call failed")
                    rid = msg.get("id") if isinstance(msg, dict) and isinstance(msg.get("id"), (str, int)) else None
                    out = mcp.error(rid, mcp.INTERNAL, "Internal error")
                return Response(status_code=202) if out is None else _reply(out)
        return await run_in_threadpool(work)

    @app.get(PATH)
    @app.delete(PATH)
    def mcp_other_methods(request: Request):
        if request.scope.get("root_path"):
            raise ApiError(404, ERR_PATH)
        raise ApiError(405, ERR_METHOD, {"Allow": "POST"})
