"""Review round 2: resetting one's own access or 2FA needs a fresh 2FA code (a stolen owner session must not be
turned into a takeover: the new link / pairing goes to whoever holds the session). Other users: unchanged."""
import pyotp

from sentinel import auth

from tests.roles_fixture import as_user, roles_app, user
from tests.test_probe_key import code, post
from tests.test_servers_hardening import audits, wrong_code


def invites_for(c, name):
    return c.execute("SELECT COUNT(*) FROM invites WHERE username = ?", (name,)).fetchone()[0]


def world(tmp_path):
    app, s, c = roles_app(tmp_path)
    return as_user(app, "own"), c, user(c, "own")["id"]


def test_own_access_reset_needs_a_code(tmp_path):
    own, c, me = world(tmp_path)
    r = post(own, f"/admin/users/{me}/reset?from=user")
    assert r.status_code == 303 and invites_for(c, "own") == 0
    page = own.get(r.headers["location"]).text
    assert "Nothing was reset" in page and "/invite/" not in page
    assert audits(c, "own reset refused") == 1
    r = post(own, f"/admin/users/{me}/reset?from=user", code=wrong_code(own.secret))
    assert invites_for(c, "own") == 0
    r = post(own, f"/admin/users/{me}/reset?from=user", code=code(c, own))
    assert invites_for(c, "own") == 1
    assert "/invite/" in own.get(r.headers["location"]).text         # the link is shown only now


def test_own_2fa_reset_needs_a_code(tmp_path):
    own, c, me = world(tmp_path)
    secret = user(c, "own")["totp_secret"]
    post(own, f"/admin/users/{me}/reset-2fa", code=wrong_code(own.secret))
    assert user(c, "own")["totp_secret"] == secret
    assert own.get(f"/admin/users/{me}", follow_redirects=False).status_code == 200      # still logged in
    r = post(own, f"/admin/users/{me}/reset-2fa", code=code(c, own))
    assert r.headers["location"] == "/login" and not user(c, "own")["totp_secret"]


def test_own_reset_counts_toward_the_2fa_lock(tmp_path):
    own, c, me = world(tmp_path)
    for _ in range(auth.STEP_UP_LIMIT):
        post(own, f"/admin/users/{me}/reset?from=user", code=wrong_code(own.secret))
    r = post(own, f"/admin/users/{me}/reset?from=user", code=code(c, own))
    assert invites_for(c, "own") == 0 and "Too many wrong 2FA codes" in own.get(r.headers["location"]).text
    assert audits(c, auth.STEP_UP_LOCKED) == 1


def test_resetting_another_user_needs_no_code(tmp_path):
    own, c, me = world(tmp_path)
    dd = user(c, "dd")
    post(own, f"/admin/users/{dd['id']}/reset")
    assert invites_for(c, "dd") == 1
    c.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (pyotp.random_base32(), dd["id"]))
    c.commit()
    post(own, f"/admin/users/{dd['id']}/reset-2fa")
    assert not user(c, "dd")["totp_secret"] and audits(c, "own reset refused") == 0


def test_own_page_asks_for_the_code(tmp_path):
    own, c, me = world(tmp_path)
    mine = own.get(f"/admin/users/{me}").text
    form = mine[mine.index(f"/admin/users/{me}/reset?from=user"):]
    assert 'name="code"' in form[:form.index("</form>")]
    other = own.get(f"/admin/users/{user(c, 'dd')['id']}").text
    form = other[other.index("/reset?from=user"):]
    assert 'name="code"' not in form[:form.index("</form>")]
