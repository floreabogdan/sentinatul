"""/p/<name>: a file of <data>/share answers without login; the name is the secret (routes/share.py)."""
from __future__ import annotations

from fastapi.testclient import TestClient

from tests.roles_fixture import as_user, roles_app

NAME = "Zq3_x-9fK2mPwR7tLa0bQe"            # 22 characters, as secrets.token_urlsafe(16)
DECK = "<!doctype html><title>deck</title><style>b{}</style><script>window.x=1</script>"


def make(tmp_path):
    app, s, c = roles_app(tmp_path)
    folder = s.db_path.parent / "share"
    folder.mkdir()
    (folder / f"{NAME}.html").write_text(DECK)
    (folder / "short.html").write_text(DECK)
    return app, folder


def test_shared_page_answers_without_login_with_its_own_csp(tmp_path):
    app, _ = make(tmp_path)
    r = TestClient(app).get(f"/p/{NAME}", follow_redirects=False)
    assert r.status_code == 200 and r.text == DECK
    assert r.headers["content-type"].startswith("text/html")
    csp = r.headers["content-security-policy"]
    assert "script-src 'unsafe-inline'" in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert r.headers["x-robots-tag"].startswith("noindex, nofollow")
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["x-frame-options"] == "DENY"
    assert "set-cookie" not in r.headers


def test_other_pages_keep_the_strict_csp(tmp_path):
    app, _ = make(tmp_path)
    r = as_user(app, "mm").get("/")
    assert "'unsafe-inline'" not in r.headers["content-security-policy"]
    assert r.headers["content-security-policy"].startswith("default-src 'self'")


def test_bad_or_missing_names_are_404(tmp_path):
    app, folder = make(tmp_path)
    (folder.parent / "sentinel-secret.html").write_text("outside")
    tc = TestClient(app)
    for name in ("short", "Zq3_x-9fK2mPwR7tLa0bQf", f"{NAME}.html", "..%2Fsentinel-secret", "a" * 65,
                 "..%2F..%2Fshare%2F" + NAME):
        r = tc.get(f"/p/{name}", follow_redirects=False)
        assert r.status_code == 404, name
        assert "unsafe-inline" not in r.headers["content-security-policy"], name
