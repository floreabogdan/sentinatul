"""POST /hooks/cloudflare/<hook_id> (Cloudflare plan Task 13, spec R10): Cloudflare notification webhooks. No
session, no CSRF: the `cf-webhook-auth` header authenticates. Answers carry no body (nothing of the input is echoed).
Order: 404 (SENTINEL_CLOUDFLARE off, prefixed path, bad/unknown/disabled hook, no secret) → 429/401 for a bad or missing secret (refusals
are rate-counted apart) → 429 over RATE authenticated deliveries → 413 → 400 → 204.
See sentinel/cfhooks.py for the checks."""
from __future__ import annotations

from contextlib import closing

from fastapi import Request, Response
from starlette.concurrency import run_in_threadpool

from .. import cfapi, cfhooks, db

PATH = "/hooks/cloudflare/{hook_id}"
REFUSED = "cloudflare webhook refused"


async def read_body(request: Request) -> bytes:
    """The body, at most cfhooks.MAX_BODY bytes: a bigger Content-Length is refused before reading, a stream that
    grows past it is cut off."""
    n = request.headers.get("content-length", "")
    if n.isdigit() and int(n) > cfhooks.MAX_BODY:
        raise cfhooks.HookError(413)
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > cfhooks.MAX_BODY:
            raise cfhooks.HookError(413)
    return bytes(raw)


def register(app, h) -> None:
    @app.post(PATH)
    async def cf_hook(request: Request, hook_id: str):
        if not h.settings.cloudflare or request.scope.get("root_path") or not cfapi.ID.match(hook_id or ""):
            return Response(status_code=404)            # switch off (ruling F33): as if the hook did not exist
        ip = h.client_ip(request)
        header = request.headers.get("cf-webhook-auth", "")

        def check() -> tuple[dict | None, int]:
            with closing(db.connect(h.settings.db_path)) as conn:
                row = conn.execute("SELECT id, account_id, hook_hash FROM cf_conns WHERE hook_id = ? AND enabled = 1",
                                   (hook_id,)).fetchone()
                if row is None or not row["hook_hash"]:
                    return None, 404
                if not cfhooks.secret_ok(row, header):          # refusals have a counter of their own
                    if cfhooks.throttle(row["id"], cfhooks.FAILED):
                        return None, 429
                    if cfhooks.audit_refusal_due(row["id"]):
                        db.audit(conn, None, ip, REFUSED, f"#{row['id']}")
                    return None, 401
                if cfhooks.throttle(row["id"]):
                    return None, 429
                return dict(row), 0

        row, status = await run_in_threadpool(check)
        if status:
            return Response(status_code=status)
        try:
            body = cfhooks.parse(await read_body(request), row["account_id"])
        except cfhooks.HookError as e:
            return Response(status_code=e.status)

        def store() -> None:
            with closing(db.connect(h.settings.db_path)) as conn:
                cfhooks.receive(conn, row, body)
                conn.commit()

        await run_in_threadpool(store)
        return Response(status_code=204)
