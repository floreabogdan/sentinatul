"""Click every link as every role (design §9.1). Never POSTs."""
from __future__ import annotations

import re
from collections import deque
from html import unescape
from typing import NamedTuple
from urllib.parse import urldefrag, urlsplit

import pytest
from fastapi.routing import APIRoute

from sentinel import nav
from tests.roles_fixture import as_user
from tests.seed_rich import ROLES, rich_app

CAP = 2000
PER_PATH = 6
SKIP = ("/logout", "/static", "/probe/install-", "/host/indicators/sample/", "/ai/note")
HREF = re.compile(r'(?:href|data-href)="([^"]*)"')
FORM = re.compile(r'<form\b(?![^>]*method="post")[^>]*action="([^"]*)"', re.I)
IDS = re.compile(r'(?:id|data-panel)="([^"]+)"')
# GET routes no link points to on purpose: path -> reason
ROUTE_ALLOW = {
    "/search.json": "API for Ctrl+K",
    "/ai/note": "polled by app.js",
    "/healthz": "monitoring",
    "/robots.txt": "crawlers only (disallows everything)",
    "/api/probe/v1/dict": "probe API, bearer server key only (plan 09)",
    "/api/v1/token": "user API, bearer token only (plan 10)",
    "/api/v1/links/todo": "user API, bearer token only (plan 10)",
    "/api/v1/fix-orders": "user API, bearer token only (plan 10)",
    "/mcp": "MCP endpoint, bearer token only; GET answers 405 (next6 plan 02)",
    "/login": "anonymous",
    "/totp": "login step",
    "/totp/setup": "login step",
    "/views": "saved views open from the views menu only when one exists",
    "/2fa": "login step",
    "/2fa/setup": "login step",
    "/api/probe/v1/actions": "probe API",
    "/api/probe/v1/hello": "probe API",
    "/areas": "legacy URL, redirects to Projects",
    "/favicon.ico": "browser",
    "/live": "the live stream (server-sent events), opened by live.js",
    "/jobs.json": "asked by live.js when the live stream is not available",
}
# broken today; each fix task deletes its line (regex over the problem text)
KNOWN: list[str] = [
]


class Page(NamedTuple):
    status: int
    url: str
    html: str


def links_of(html: str) -> list[str]:
    return [unescape(h) for h in HREF.findall(html) + FORM.findall(html)]


def _local(href: str) -> bool:
    return href.startswith("/") and not href.startswith("//")


def crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]:
    seen: dict[str, Page] = {}
    per: dict[str, int] = {}
    todo = deque(start)
    while todo and len(seen) < cap:
        url = todo.popleft()
        if url in seen or any(url.startswith(p) for p in SKIP) or "scope=" in url:
            continue
        path = urlsplit(url).path
        if per.get(path, 0) >= PER_PATH:
            continue
        per[path] = per.get(path, 0) + 1
        r = tc.get(url, follow_redirects=True)
        seen[url] = Page(r.status_code, str(r.url), r.text if "html" in r.headers.get("content-type", "") else "")
        for h in links_of(seen[url].html):
            if _local(h):
                todo.append(urldefrag(h)[0] or url)
    return seen


def problems(tc, pages: dict[str, Page]) -> list[str]:
    out = []
    ids_cache: dict[str, set] = {}
    for url, p in pages.items():
        if p.status >= 400:
            out.append(f"{p.status} {url} from crawl")
        if 'href="#"' in p.html:
            out.append(f"href=# on {url}")
        for h in links_of(p.html):
            if not _local(h):
                continue
            first = urlsplit(h).path.strip("/").split("/")[0]
            if first in nav.SERVER_PAGES and first and not h.startswith("/s/") and nav.is_legacy_page(h):
                out.append(f"bare server path {h} on {url}")
            base, frag = urldefrag(h)
            if frag and not frag.startswith("tab="):
                target = base or url
                if target not in ids_cache:
                    page = pages.get(target) or Page(0, target, tc.get(target, follow_redirects=True).text)
                    ids_cache[target] = set(IDS.findall(page.html))
                if frag not in ids_cache[target]:
                    out.append(f"dead fragment {target}#{frag} from {url}")
    return out


PATS = [re.compile(k) for k in KNOWN]
FOUND: dict[str, list[str]] = {}          # role -> problems, filled by test_crawl_every_role
CLIENTS: dict[tuple[int, str], object] = {}


def client(app, role):
    """One logged-in client per role and app: a second login of a user with TOTP set up needs his secret."""
    key = (id(app), role)
    if key not in CLIENTS:
        CLIENTS[key] = as_user(app, role)
    return CLIENTS[key]


@pytest.fixture(scope="module")
def rich(tmp_path_factory):
    return rich_app(tmp_path_factory.mktemp("crawl"))


@pytest.mark.parametrize("role", ROLES)
def test_crawl_every_role(rich, role):
    app, s, c = rich
    tc = client(app, role)
    pages = crawl(tc)
    assert len(pages) > 20
    FOUND[role] = problems(tc, pages)
    real = [p for p in FOUND[role] if not any(k.fullmatch(p) for k in PATS)]
    assert not real, "\n".join(sorted(set(real))[:40])


def test_known_entries_still_needed(rich):
    app, s, c = rich
    for role in ROLES:                     # standalone run: crawl here
        if role not in FOUND:
            tc = client(app, role)
            FOUND[role] = problems(tc, crawl(tc))
    found = [p for v in FOUND.values() for p in v]
    stale = [k.pattern for k in PATS if not any(k.fullmatch(p) for p in found)]
    assert not stale, f"KNOWN entries no longer needed, delete them: {stale}"


def test_every_get_route_reached(rich):
    app, s, c = rich
    reached: set[str] = set()
    for role in ROLES:
        for url in crawl(client(app, role)):
            reached.add(nav.split(urlsplit(url).path)[1] if url.startswith("/s/") else urlsplit(url).path)
    routes = {r.path for r in app.routes if isinstance(r, APIRoute) and "GET" in r.methods and "{" not in r.path}
    missing = sorted(p for p in routes - reached if p not in ROUTE_ALLOW and not p.startswith(("/static", "/probe/")))
    assert not missing, missing


def test_known_list_is_empty():                # KNOWN emptied by Task 15 (the crawl found only events_feed rows)
    assert KNOWN == []
