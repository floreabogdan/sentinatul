"""Shared pages: a self-contained HTML file put in <data>/share/<name>.html answers at /p/<name>, without login.

The name is the secret (at least 22 random URL-safe characters: `python -c 'import secrets;
print(secrets.token_urlsafe(16))'`), so the address can be handed out like a link to a shared document. Used for
the presentation deck (docs/presentation/README.md). A file is published by copying it there and withdrawn by
deleting it; nothing is in the database. A bad name and a missing file get the same 404.
"""
from __future__ import annotations

import re

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

NAME = re.compile(r"[A-Za-z0-9_-]{22,64}")
# the deck has its CSS, JS, images and mails inline and makes no request
CSP = ("default-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';"
       " base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
HEADERS = {"Content-Security-Policy": CSP, "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store"}


def register(app: FastAPI, h) -> None:
    folder = h.settings.db_path.parent / "share"

    @app.get("/p/{name}")
    def shared_page(name: str):
        path = folder / f"{name}.html"
        if not NAME.fullmatch(name) or not path.is_file():
            raise HTTPException(404, "Not found.")
        return FileResponse(path, media_type="text/html; charset=utf-8", headers=HEADERS)
