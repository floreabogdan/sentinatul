"""next6 plan 02: "Tokens for your AI agent" on /me."""
import re
import time

import pyotp
from fastapi.testclient import TestClient

from sentinel import apitokens, auth
from tests.roles_fixture import as_user, roles_app, user
from tests.test_phase45 import csrf_of

RE = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def post(tc, **kw):
    data = {"csrf": csrf_of(tc.get("/me").text), "name": "laptop", "days": "90",
            "code": pyotp.TOTP(tc.secret).at(time.time() + 30), **kw}
    return tc.post("/me/tokens", data=data)


def test_section_on_me_for_every_user_but_the_owner(tmp_path):
    app, s, c = roles_app(tmp_path)
    for name in ("mm", "dd", "vv"):
        html = as_user(app, name).get("/me").text
        assert "Tokens for your AI agent" in html and 'action="/me/tokens"' in html, name
        assert 'data-tab="agent"' in html and 'data-panel="agent"' in html and 'id="agent-tokens"' in html
        assert 'name="scopes"' not in html
    assert as_user(app, "own").get("/me", follow_redirects=False).status_code == 303


def test_create_shows_once_lists_and_audits(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    r = post(mm)
    assert r.status_code == 200 and "Copy this token now. Sentinel shows it only once." in r.text
    assert len(RE.findall(r.text)) == 2          # the <code> and the data-copy attribute
    tok = RE.search(r.text).group(0)
    row, why = apitokens.lookup(c, tok)
    assert why == "ok" and row["scopes"] == "read" and row["user_id"] == user(c, "mm")["id"]
    html = mm.get("/me").text
    assert tok not in html and "<b>laptop</b>" in html
    a = c.execute("SELECT username, detail FROM audit WHERE action = 'api token created'").fetchone()
    assert (a["username"], a["detail"]) == ("mm", "laptop (read, 90 days)")
    assert all(tok not in " ".join(str(v) for v in x) for x in c.execute("SELECT * FROM audit"))


def test_posted_scopes_are_ignored(tmp_path):
    app, s, c = roles_app(tmp_path)
    for name, extra in (("vv", {"scopes": ["links", "fix"]}), ("dd", {"scopes": "links", "scope": "fix"})):
        r = post(as_user(app, name), name=f"{name} sneaky", **extra)
        assert r.status_code == 200, name
        row, why = apitokens.lookup(c, RE.search(r.text).group(0))
        assert why == "ok" and row["scopes"] == "read", name
    assert {r["scopes"] for r in c.execute("SELECT scopes FROM api_tokens")} == {"read"}


def test_needs_csrf_and_a_fresh_code(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    assert post(dd, csrf="nope").status_code == 400
    r = post(dd, code="000000")
    assert r.status_code == 400 and "Wrong 2FA code." in r.text and not RE.search(r.text)
    assert post(dd, code="").status_code == 400
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'api token refused' AND username = 'dd'").fetchone()[0] >= 1
    assert TestClient(app).post("/me/tokens", data={"name": "x"}, follow_redirects=False).status_code == 303


def test_hostile_name_and_days(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    monkeypatch.setattr(auth, "step_up", lambda *a, **k: "ok")     # this test is about the fields, not the code
    vv = as_user(app, "vv")
    for name in ("", "   ", "<script>alert(1)</script>", "x" * 41, "a\nb", "-dash", "ă"):
        r = post(vv, name=name)
        assert r.status_code == 400 and not RE.search(r.text), repr(name)
        assert "<script>alert(1)" not in r.text
    for days in ("0", "401", "abc", "-5", "", "9" * 30, "1.5"):
        r = post(vv, days=days)
        assert r.status_code == 400 and "Expiry is 1 to 400 days." in r.text, days
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 0
    assert post(vv, name="twin").status_code == 200
    r = post(as_user(app, "dd"), name="twin")
    assert r.status_code == 400 and "Name is in use." in r.text


def test_revoke_only_my_own(tmp_path):
    app, s, c = roles_app(tmp_path)
    a, tok_a = apitokens.create(c, user(c, "mm")["id"], "mm agent", ["read"], 90)
    b, tok_b = apitokens.create(c, user(c, "dd")["id"], "dd agent", ["read"], 90)
    mm = as_user(app, "mm")
    html = mm.get("/me").text
    assert "mm agent" in html and "dd agent" not in html
    assert f'action="/me/tokens/{a}/revoke"' in html and f"/me/tokens/{b}/revoke" not in html
    r = mm.post(f"/me/tokens/{b}/revoke", data={"csrf": csrf_of(html)})
    assert r.status_code == 404 and "No live token with that id." in r.text
    assert apitokens.lookup(c, tok_b)[1] == "ok"
    assert mm.post(f"/me/tokens/{a}/revoke", data={"csrf": "nope"}).status_code == 400
    r = mm.post(f"/me/tokens/{a}/revoke", data={"csrf": csrf_of(html)})
    assert r.status_code == 200 and "Token revoked." in r.text
    assert apitokens.lookup(c, tok_a) == (None, "revoked")
    a_row = c.execute("SELECT username, detail FROM audit WHERE action = 'api token revoked'").fetchone()
    assert (a_row["username"], a_row["detail"]) == ("mm", "mm agent")
    assert mm.post("/me/tokens/abc/revoke", data={"csrf": csrf_of(html)}).status_code == 422


def test_owner_uses_admin_tokens(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    token = csrf_of(own.get("/admin/tokens").text)
    code = pyotp.TOTP(own.secret).at(time.time() + 30)
    assert own.post("/me/tokens", data={"csrf": token, "name": "x", "days": "9", "code": code}).status_code == 404
    assert own.post("/me/tokens/1/revoke", data={"csrf": token}).status_code == 404
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 0
