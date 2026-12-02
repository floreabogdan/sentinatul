"""followups-2fa task 5: the login 2FA step (POST /2fa) locks after 5 wrong codes in 15 minutes."""
import datetime as dt

import pyotp

from sentinel import auth
from sentinel.db import connect

from tests.test_sentinel import client, csrf  # noqa: F401 (fixture)
from tests.test_servers_hardening import audits, wrong_code


def setup_users(settings):
    c = connect(settings.db_path)
    auth.create_user(c, "bob", "another-long-password", "admin")
    secrets = {}
    for name in ("alix", "bob"):
        secrets[name] = auth.new_totp_secret()
        c.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (secrets[name], name))
    c.commit()
    return c, secrets


def password_step(tc, username="alix", password="a-long-enough-password"):
    page = tc.get("/login").text
    r = tc.post("/login", data={"username": username, "password": password, "csrf": csrf(page)},
                follow_redirects=False)
    assert r.headers["location"] == "/2fa"
    return tc.get("/2fa").text


def code_step(tc, page, code):
    return tc.post("/2fa", data={"code": code, "csrf": csrf(page)}, follow_redirects=False)


def logged_in(tc):
    r = tc.get("/", follow_redirects=False)        # ui-redesign: one server → 307; anonymous / is the landing page
    return r.status_code in (200, 307) and "landing-login" not in r.text


def fail_five(tc, secret):
    page = password_step(tc)
    for _ in range(auth.STEP_UP_LIMIT):
        r = code_step(tc, page, wrong_code(secret))
        assert r.status_code == 401
    return page


def test_wrong_codes_lock_the_login_code_step(client):
    tc, settings = client
    c, secrets = setup_users(settings)
    page = fail_five(tc, secrets["alix"])
    for _ in range(2):          # locked: the right code is not even checked; audited once
        r = code_step(tc, page, pyotp.TOTP(secrets["alix"]).now())
        assert r.status_code == 429 and "Too many wrong codes" in r.text
    assert not logged_in(tc)
    assert audits(c, "2fa failed") == auth.STEP_UP_LIMIT and audits(c, "2fa locked") == 1
    assert c.execute("SELECT totp_last FROM users WHERE username = 'alix'").fetchone()[0] == 0   # code not spent


def test_relogin_does_not_reset_the_count(client):
    tc, settings = client
    c, secrets = setup_users(settings)
    fail_five(tc, secrets["alix"])
    page = password_step(tc)                       # a right password resets users.failed, not this
    r = code_step(tc, page, pyotp.TOTP(secrets["alix"]).now())
    assert r.status_code == 429 and not logged_in(tc)


def test_lock_expires(client):
    tc, settings = client
    c, secrets = setup_users(settings)
    fail_five(tc, secrets["alix"])
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=16)).isoformat(timespec="seconds")
    c.execute("UPDATE audit SET ts = ? WHERE action IN ('2fa failed', '2fa locked')", (old,))
    c.commit()
    page = password_step(tc)
    assert code_step(tc, page, pyotp.TOTP(secrets["alix"]).now()).status_code == 303 and logged_in(tc)


def test_other_users_unaffected(client):
    tc, settings = client
    c, secrets = setup_users(settings)
    fail_five(tc, secrets["alix"])
    page = password_step(tc, "bob", "another-long-password")
    assert code_step(tc, page, pyotp.TOTP(secrets["bob"]).now()).status_code == 303 and logged_in(tc)


def test_half_logged_in_session_cannot_skip_the_code(client):
    tc, settings = client
    c, secrets = setup_users(settings)
    page = fail_five(tc, secrets["alix"])
    assert not logged_in(tc) and tc.get("/me", follow_redirects=False).status_code == 303
    # the enrolment page is not a way around: the account has a secret already
    assert tc.get("/2fa/setup", follow_redirects=False).headers["location"] == "/2fa"
    r = tc.post("/2fa/setup", data={"code": pyotp.TOTP(secrets["alix"]).now(), "csrf": csrf(page)},
                follow_redirects=False)
    assert r.headers["location"] == "/2fa" and not logged_in(tc)
