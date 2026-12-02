"""One right 2FA code confirms every step-up in the same session for 5 minutes (batch 14)."""
import time

import pyotp

from sentinel import auth
from tests.roles_fixture import as_user, roles_app, user




def test_fresh_window_and_expiry(monkeypatch):
    u = {"id": 7}
    s = {}
    assert not auth.step_up_fresh(s, u)
    s.update(stepup_uid=7, stepup_until=time.time() + 10)
    assert auth.step_up_fresh(s, u) and not auth.step_up_fresh(s, {"id": 8})
    assert not auth.step_up_fresh(None, u)
    s["stepup_until"] = time.time() - 1
    assert not auth.step_up_fresh(s, u)
    s["stepup_until"] = "junk"
    assert not auth.step_up_fresh(s, u)


def test_second_step_up_needs_no_code_in_the_same_session(tmp_path):
    app, st, c = roles_app(tmp_path)
    own = user(c, "own")
    sess = {}
    c.execute("UPDATE users SET totp_last = 0, totp_secret = ? WHERE id = ?", (pyotp.random_base32(), own["id"]))
    c.commit()
    own = user(c, "own")
    assert auth.step_up(c, own, "1.2.3.4", "", "probe key refused", "x", session=sess) == "wrong"
    code = pyotp.TOTP(own["totp_secret"]).now()
    assert auth.step_up(c, own, "1.2.3.4", code, "probe key refused", "x", session=sess) == "ok"
    assert sess["stepup_uid"] == own["id"]
    assert auth.step_up(c, own, "1.2.3.4", "", "probe key refused", "y", session=sess) == "ok"
    # another session still needs a code
    assert auth.step_up(c, own, "1.2.3.4", "", "probe key refused", "z", session={}) == "wrong"


def test_pages_drop_the_required_code_when_fresh(tmp_path):
    app, st, c = roles_app(tmp_path)
    tc = as_user(app, "own")
    page = tc.get("/s/meridian/settings/danger").text
    assert 'name="code"' in page and "2FA confirmed" not in page
