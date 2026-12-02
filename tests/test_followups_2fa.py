"""followups-2fa: one wrong-code lockout for every fresh-2FA action (step-up on servers, action approval)."""
import datetime as dt

import pyotp
import pytest

from sentinel import actions, auth
from sentinel.db import audit

from tests.test_phase45 import world  # noqa: F401 (fixture)
from tests.test_servers_hardening import audits, wrong_code


def admin(c, name="alix"):
    auth.create_user(c, name, "a-long-enough-password", "admin")
    secret = auth.new_totp_secret()
    c.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (secret, name))
    c.commit()
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone(), secret


def test_wrong_approval_codes_lock_2fa_actions(world):
    s, c = world
    user, secret = admin(c)
    aid = actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix")
    for _ in range(auth.STEP_UP_LIMIT):
        with pytest.raises(actions.ActionError, match="wrong or already used"):
            actions.approve(c, s, aid, user, wrong_code(secret))
    assert audits(c, "action approval refused") == auth.STEP_UP_LIMIT
    # locked: the right code is not even checked, the lock is audited once
    for _ in range(2):
        with pytest.raises(actions.ActionError, match="Too many wrong 2FA codes"):
            actions.approve(c, s, aid, user, pyotp.TOTP(secret).now())
    assert audits(c, "2fa actions locked") == 1 and actions.get(c, aid)["status"] == "proposed"
    # the lock expires with the window
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=16)).isoformat(timespec="seconds")
    c.execute("UPDATE audit SET ts = ?", (old,))
    c.commit()
    actions.approve(c, s, aid, user, pyotp.TOTP(secret).now())
    assert actions.get(c, aid)["status"] == "queued"


def test_server_step_up_failures_lock_approval_too(world):
    s, c = world
    user, secret = admin(c)
    aid = actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix")
    for _ in range(auth.STEP_UP_LIMIT):
        audit(c, "alix", "", "probe key refused", "meridian: wrong code")
    with pytest.raises(actions.ActionError, match="Too many wrong 2FA codes"):
        actions.approve(c, s, aid, user, pyotp.TOTP(secret).now())


def test_lock_is_per_user_and_login_failures_do_not_count(world):
    s, c = world
    user, secret = admin(c)
    admin(c, "mallory")
    aid = actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix")
    for _ in range(auth.STEP_UP_LIMIT):
        audit(c, "mallory", "", "action approval refused", "x: wrong code")   # someone else's failures
        audit(c, "alix", "", "2fa failed")                                     # login 2FA is its own flow
        audit(c, "alix", "", "login failed", "bad password")
    actions.approve(c, s, aid, user, pyotp.TOTP(secret).now())
    assert actions.get(c, aid)["status"] == "queued"
