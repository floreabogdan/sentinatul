"""The public landing page: anonymous / shows it (no cookie, no data); every other anonymous page still goes to
/login; logged-in users never see it. Nothing is indexed: robots.txt disallows all, every response says noindex."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.roles_fixture import as_user, roles_app

STATIC = Path(__file__).resolve().parents[1] / "sentinel" / "static"


def test_anonymous_root_is_the_landing_page(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = TestClient(app).get("/", follow_redirects=False)
    assert r.status_code == 200 and 'data-test="landing-login"' in r.text and 'href="/login"' in r.text
    assert "set-cookie" not in r.headers                         # no session for a visitor who only looks
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert 'name="robots" content="noindex' in r.text and r.headers["x-robots-tag"].startswith("noindex, nofollow")


def test_landing_has_no_inline_style_or_script_and_only_local_assets(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = TestClient(app).get("/").text
    assert " style=" not in html and "<style" not in html     # CSP style-src 'self'
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)     # CSP script-src 'self'
    assert not re.search(r'(?:src|href)="(?:https?:)?//', html)   # nothing from another host
    for ref in re.findall(r'(?:src|href)="(/static/[^"?]+)', html):
        assert (STATIC / ref.removeprefix("/static/")).is_file(), ref


def test_other_anonymous_pages_still_go_to_login(tmp_path):
    app, _, _ = roles_app(tmp_path)
    tc = TestClient(app)
    for path in ("/?server=redwood-staging", "/s/redwood-staging/", "/me", "/fleet"):
        r = tc.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path


def test_logged_in_root_is_still_today(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = as_user(app, "own").get("/", follow_redirects=False)
    assert r.status_code == 200 and "<title>Today" in r.text and "landing-login" not in r.text


def test_robots_txt_disallows_everything(tmp_path):
    app, _, _ = roles_app(tmp_path)
    r = TestClient(app).get("/robots.txt")
    assert r.status_code == 200 and r.text == "User-agent: *\nDisallow: /\n"
    assert r.headers["content-type"].startswith("text/plain")
