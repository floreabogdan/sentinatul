"""The invitation / access-reset form refuses a leaked password (next6 plan 03, Task 2)."""
import re

import pytest
from fastapi.testclient import TestClient

from sentinel import pwned

from tests.roles_fixture import as_user, roles_app, user
from tests.test_probe_key import post
from tests.test_sentinel import csrf

LEAKED = "leaked-long-password"
GOOD = "fresh-long-password"
LINK = re.compile(r"(/invite/[A-Za-z0-9_-]+)")


def world(tmp_path, monkeypatch, answer=lambda password: 42 if password == LEAKED else 0, **kw):
    asked = []

    def leaked(password, get=None):
        asked.append(password)
        return answer(password)
    monkeypatch.setattr(pwned, "leaked", leaked)
    app, s, c = roles_app(tmp_path, **{"pwned": True, **kw})
    return app, c, as_user(app, "own"), asked          # log the owner in once: a 2FA code works one time


def invite_link(own, name):
    r = own.post("/admin/users/invite", data={"username": name, "email": "", "roles": "1:viewer",
                                              "csrf": csrf(own.get("/me").text)})
    return LINK.search(r.text).group(1)


def accept(app, link, password, password2=None):
    tc = TestClient(app)
    page = tc.get(link).text
    return tc.post(link, data={"password": password, "password2": password2 or password, "csrf": csrf(page)},
                   follow_redirects=False)


def row(c, name):
    r = c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
    return dict(r) if r else None


def test_invite_refuses_a_leaked_password(tmp_path, monkeypatch):
    app, c, own, asked = world(tmp_path, monkeypatch)
    link = invite_link(own, "maria")
    r = accept(app, link, LEAKED)
    assert r.status_code == 400 and pwned.MESSAGE in r.text
    assert row(c, "maria") is None                              # no account was made
    assert TestClient(app).get(link).status_code == 200         # the link is still good
    for a in c.execute("SELECT action, detail FROM audit"):
        assert LEAKED not in f"{a['action']} {a['detail']}"
    r = accept(app, link, GOOD)
    assert r.status_code == 303 and r.headers["location"] == "/2fa/setup"
    assert row(c, "maria") is not None and asked == [LEAKED, GOOD]


def test_other_rules_come_first_and_do_not_ask(tmp_path, monkeypatch):
    app, c, own, asked = world(tmp_path, monkeypatch, answer=lambda password: 42)
    link = invite_link(own, "mariapopescu12")
    r = accept(app, link, "short")
    assert r.status_code == 400 and "The password needs at least 12 characters." in r.text
    r = accept(app, link, LEAKED, "another-long-password")
    assert r.status_code == 400 and "The two passwords differ." in r.text
    r = accept(app, link, "MariaPopescu12")
    assert r.status_code == 400 and "The password cannot be your username." in r.text
    assert asked == [] and row(c, "mariapopescu12") is None


def test_no_answer_lets_the_password_through(tmp_path, monkeypatch):
    app, c, own, asked = world(tmp_path, monkeypatch, answer=lambda password: None)
    r = accept(app, invite_link(own, "maria"), LEAKED)
    assert r.status_code == 303 and r.headers["location"] == "/2fa/setup" and asked == [LEAKED]


def test_reset_link_refuses_a_leaked_password(tmp_path, monkeypatch):
    app, c, own, asked = world(tmp_path, monkeypatch)
    r = post(own, f"/admin/users/{user(c, 'dd')['id']}/reset")
    link = LINK.search(own.get(r.headers["location"]).text).group(1)
    before = row(c, "dd")
    r = accept(app, link, LEAKED)
    assert r.status_code == 400 and pwned.MESSAGE in r.text
    assert row(c, "dd") == before                               # password and 2FA untouched
    r = accept(app, link, GOOD)
    assert r.status_code == 303 and row(c, "dd") != before


def test_switched_off_never_asks(tmp_path, monkeypatch):
    app, c, own, asked = world(tmp_path, monkeypatch, pwned=False)
    r = accept(app, invite_link(own, "maria"), LEAKED)
    assert r.status_code == 303 and asked == []
