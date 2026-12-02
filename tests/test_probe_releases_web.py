"""The "Probe releases" admin page: superuser only, read-only list + yank (typed version, TOTP, CSRF) and restore
(TOTP, CSRF); releases come from git."""
from __future__ import annotations

import html
import re

import pyotp
import pytest
from fastapi.testclient import TestClient

from sentinel import auth, probereleases
from sentinel.config import Settings
from sentinel.db import connect
from tests.test_probe_releases import make_files, write_dir
from tests.test_sentinel import csrf, login

from .relsig_util import load_relsig, make_key

relsig = load_relsig()
PAGE = "/admin/probe-releases"


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pem, n = make_key(tmp_path_factory.mktemp("web-key"))
    return {"pem": pem, "n": n}


@pytest.fixture
def key_file(tmp_path, keys, monkeypatch):
    p = tmp_path / "release-key.json"
    p.write_text(relsig.key_json(keys["n"]))
    monkeypatch.setattr(probereleases, "KEY_FILE", p)
    return p


@pytest.fixture
def no_key(tmp_path, monkeypatch):
    monkeypatch.setattr(probereleases, "KEY_FILE", tmp_path / "missing.json")


@pytest.fixture
def src(tmp_path, monkeypatch):
    d = tmp_path / "releases"
    d.mkdir()
    monkeypatch.setattr(probereleases, "SOURCE_DIR", d)
    return d


def make_settings(tmp_path):
    return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


@pytest.fixture
def web(tmp_path, src):
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.commit()
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def fresh_code(s, secret: str, username: str = "alix") -> str:
    """verify_totp never accepts the same 30 s window twice (the login used it): forget it for the test."""
    c = connect(s.db_path)
    c.execute("UPDATE users SET totp_last = 0 WHERE username = ?", (username,))
    c.commit()
    c.close()
    return pyotp.TOTP(secret).now()


def stored(s):
    c = connect(s.db_path)
    try:
        return [dict(r) for r in c.execute("SELECT seq, version, yanked_at FROM probe_releases ORDER BY seq")]
    finally:
        c.close()


def app_with(s):
    from sentinel.web import create_app
    return TestClient(create_app(s))


def test_other_admin_gets_403(web, keys, key_file):
    tc, s = web
    login(tc, "bob")
    token = csrf(tc.get("/me").text)
    assert tc.get(PAGE).status_code == 403
    assert tc.post(f"{PAGE}/7/yank", data={"confirm": "1.2.0", "code": "123456", "csrf": token}).status_code == 403
    assert tc.post(f"{PAGE}/7/restore", data={"code": "123456", "csrf": token}).status_code == 403
    assert 'href="/admin/probe-releases"' not in tc.get("/me").text


def test_page_without_key(web, no_key):
    tc, s = web
    login(tc)
    page = tc.get(PAGE)
    assert page.status_code == 200
    assert "No release key configured" in page.text and "tools/probe_release.py keygen" in page.text
    assert "Sentinel cannot change the code" in page.text
    assert 'href="/admin/probe-releases"' in page.text                   # nav link for the superuser


def test_page_shows_fingerprint(web, keys, key_file):
    tc, s = web
    login(tc)
    kid = relsig.key_id(keys["n"])
    grouped = " ".join(kid[i:i + 4] for i in range(0, len(kid), 4))
    assert grouped in tc.get(PAGE).text


def test_no_upload_anymore(web, keys, key_file):
    """Releases come only through git: no upload form, no upload route."""
    tc, s = web
    secret = login(tc)
    page = tc.get(PAGE).text
    assert 'type="file"' not in page and "/upload" not in page and "multipart" not in page
    r = tc.post(f"{PAGE}/upload", data={"code": fresh_code(s, secret), "csrf": csrf(page)},
                files={"file": ("a.tar", b"x", "application/x-tar")})
    assert r.status_code in (404, 405) and stored(s) == []


def test_startup_imports_escapes_changelog_then_yank(tmp_path, src, keys, key_file):
    s = make_settings(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    c.close()
    write_dir(src, 7, make_files(keys, 7, "1.2.0", changelog="- Fix <script>alert(1)</script> & more."))
    tc = app_with(s)                                                      # the app imports at startup
    assert stored(s) == [{"seq": 7, "version": "1.2.0", "yanked_at": None}]
    secret = login(tc)
    r = tc.get(PAGE)
    assert r.status_code == 200 and "1.2.0" in r.text and "imported 1" in r.text
    assert "<script>alert(1)</script>" not in r.text
    assert html.escape("- Fix <script>alert(1)</script> & more.", quote=False) in r.text
    assert re.search(r'action="/admin/probe-releases/7/yank"[^>]*data-confirm=', r.text)

    assert "Yank withdraws a release: servers are no longer offered it; servers already on it keep running it." \
        " You can restore it." in r.text
    assert 'name="confirm"' in r.text and "Type the version (1.2.0)" in r.text

    r = tc.post(f"{PAGE}/7/yank", data={"confirm": "1.2.0", "code": "000000", "csrf": csrf(r.text)},
                follow_redirects=True)
    assert "Wrong 2FA code" in r.text and "The release was not yanked." in r.text
    assert stored(s)[0]["yanked_at"] is None
    r = tc.post(f"{PAGE}/7/yank", data={"confirm": " 1.2.0 ", "code": fresh_code(s, secret), "csrf": csrf(r.text)},
                follow_redirects=True)
    assert r.status_code == 200 and stored(s)[0]["yanked_at"]
    assert "1.2.0 yanked: servers are no longer offered it" in r.text
    assert "yanked" in r.text and 'action="/admin/probe-releases/7/yank"' not in r.text
    assert 'action="/admin/probe-releases/7/restore"' in r.text
    app_with(s)                                                           # restart: same bytes, nothing changes
    assert stored(s)[0]["yanked_at"]


def test_startup_with_bad_releases_still_starts(tmp_path, src, keys, key_file, monkeypatch):
    """An invalid release is skipped and shown on the page; even a crashing import does not block startup."""
    s = make_settings(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    c.close()
    other, _ = make_key(tmp_path, name="other")
    write_dir(src, 7, make_files(keys, 7, "1.2.0", sign_with=other))
    tc = app_with(s)
    assert stored(s) == []
    login(tc)
    page = tc.get(PAGE)
    assert page.status_code == 200 and "probe/releases/7 refused" in page.text and "signature" in page.text

    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(probereleases, "import_releases", boom)
    assert app_with(s).get("/healthz").status_code == 200


def test_missing_csrf_refused(web, keys, key_file):
    tc, s = web
    login(tc)
    assert tc.post(f"{PAGE}/7/yank", data={"confirm": "1.2.0", "code": "123456"}).status_code == 400
    assert tc.post(f"{PAGE}/7/restore", data={"code": "123456"}).status_code == 400


def started_with_release(tmp_path, src, keys):
    s = make_settings(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    c.close()
    write_dir(src, 7, make_files(keys, 7, "1.3.0"))
    tc = app_with(s)
    return tc, s, login(tc)


def audits(s, action):
    c = connect(s.db_path)
    try:
        return [r[0] for r in c.execute("SELECT detail FROM audit WHERE action = ? ORDER BY id", (action,))]
    finally:
        c.close()


@pytest.mark.parametrize("typed", ["", "1.3", "1.3.0.", "v1.3.0", "7", "1.2.0"])
def test_yank_needs_the_exact_version(tmp_path, src, keys, key_file, typed):
    """A wrong or missing version refuses before the 2FA code is even checked: the code is not spent and no
    wrong try is counted."""
    tc, s, secret = started_with_release(tmp_path, src, keys)
    good = fresh_code(s, secret)
    r = tc.post(f"{PAGE}/7/yank", data={"confirm": typed, "code": good, "csrf": csrf(tc.get(PAGE).text)},
                follow_redirects=True)
    assert "Type the version (1.3.0) exactly to yank it. Nothing was yanked." in r.text
    assert stored(s)[0]["yanked_at"] is None
    assert audits(s, "probe release refused") == [] and audits(s, "probe release yanked") == []
    # the same code still works with the right version
    r = tc.post(f"{PAGE}/7/yank", data={"confirm": "1.3.0", "code": good, "csrf": csrf(r.text)},
                follow_redirects=True)
    assert stored(s)[0]["yanked_at"] and audits(s, "probe release yanked") == ["1.3.0 (seq 7)"]


def test_restore_after_yank(tmp_path, src, keys, key_file, monkeypatch):
    from sentinel import auth as _auth
    monkeypatch.setattr(_auth, "STEP_UP_FRESH", 0)   # every step asks for a code here
    tc, s, secret = started_with_release(tmp_path, src, keys)
    page = tc.get(PAGE).text
    assert f'action="{PAGE}/7/restore"' not in page                      # active: no Restore button
    tc.post(f"{PAGE}/7/yank", data={"confirm": "1.3.0", "code": fresh_code(s, secret), "csrf": csrf(page)})
    assert stored(s)[0]["yanked_at"]
    page = tc.get(PAGE).text
    assert re.search(rf'action="{PAGE}/7/restore"[^>]*data-confirm=', page)
    assert "offered again to every server at once. Earlier confirmations on the canary still count; servers " \
        "that rolled it back stay blocked from it." in page
    r = tc.post(f"{PAGE}/7/restore", data={"code": "000000", "csrf": csrf(page)}, follow_redirects=True)
    assert "Wrong 2FA code" in r.text and "The release was not restored." in r.text and stored(s)[0]["yanked_at"]
    assert audits(s, "probe release refused") == ["restore 1.3.0 (seq 7): wrong code"]
    r = tc.post(f"{PAGE}/7/restore", data={"code": fresh_code(s, secret), "csrf": csrf(r.text)},
                follow_redirects=True)
    assert r.status_code == 200 and stored(s)[0]["yanked_at"] is None
    assert "1.3.0 restored: it can be offered again to every server at once." in r.text
    assert f'action="{PAGE}/7/yank"' in r.text and f'action="{PAGE}/7/restore"' not in r.text
    assert len(audits(s, "probe release restored")) == 1
    assert audits(s, "probe release restored")[0].startswith("1.3.0 (seq 7), yanked ")
    # restoring an active release: nothing changes, no code is spent
    r = tc.post(f"{PAGE}/7/restore", data={"code": "000000", "csrf": csrf(r.text)}, follow_redirects=True)
    assert "1.3.0 is not yanked: nothing to restore." in r.text
    assert len(audits(s, "probe release restored")) == 1 and len(audits(s, "probe release refused")) == 1
    app_with(s)                                                           # restart: the restore stays
    assert stored(s)[0]["yanked_at"] is None


def test_yank_and_restore_unknown_seq(tmp_path, src, keys, key_file):
    """An unknown seq is refused before the 2FA code is checked: the code is not spent, no wrong try counted."""
    tc, s, secret = started_with_release(tmp_path, src, keys)
    good = fresh_code(s, secret)
    for action, data in (("yank", {"confirm": "1.3.0"}), ("restore", {})):
        r = tc.post(f"{PAGE}/99/{action}", data={**data, "code": good, "csrf": csrf(tc.get(PAGE).text)},
                    follow_redirects=True)
        assert r.status_code == 200 and "No release with seq 99." in r.text
    assert audits(s, "probe release refused") == []
    tc.post(f"{PAGE}/7/yank", data={"confirm": "1.3.0", "code": good, "csrf": csrf(tc.get(PAGE).text)})
    assert stored(s)[0]["yanked_at"]                                       # the same code still worked


def test_restore_refuses_a_reused_code(tmp_path, src, keys, key_file, monkeypatch):
    from sentinel import auth as _auth
    monkeypatch.setattr(_auth, "STEP_UP_FRESH", 0)   # every step asks for a code here
    tc, s, secret = started_with_release(tmp_path, src, keys)
    good = fresh_code(s, secret)
    tc.post(f"{PAGE}/7/yank", data={"confirm": "1.3.0", "code": good, "csrf": csrf(tc.get(PAGE).text)})
    assert stored(s)[0]["yanked_at"]
    r = tc.post(f"{PAGE}/7/restore", data={"code": good, "csrf": csrf(tc.get(PAGE).text)}, follow_redirects=True)
    assert "That 2FA code was already used" in r.text and "The release was not restored." in r.text
    assert stored(s)[0]["yanked_at"] and audits(s, "probe release restored") == []
