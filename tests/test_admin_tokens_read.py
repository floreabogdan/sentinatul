"""next6 plan 02: /admin/tokens with the read scope and every user's tokens."""
import re
import time

import pyotp

from sentinel import apitokens
from tests.roles_fixture import as_user, roles_app, user
from tests.test_phase45 import csrf_of

RE = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def test_owner_makes_a_read_token_and_read_is_not_preticked(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    html = own.get("/admin/tokens").text
    assert 'name="scopes" value="read"> read' in html
    assert 'name="scopes" value="links" checked> links' in html
    assert 'name="scopes" value="fix" checked> fix' in html
    assert "a read token reads what its maker may see" in html
    r = own.post("/admin/tokens", data={"csrf": csrf_of(html), "name": "own reader", "scopes": ["read"], "days": 30,
                                        "code": pyotp.TOTP(own.secret).at(time.time() + 30)})
    assert r.status_code == 200
    tok = RE.search(r.text).group(0)
    assert apitokens.lookup(c, tok)[1] == "ok"
    assert [t["scopes"] for t in apitokens.listing(c) if t["name"] == "own reader"] == [["read"]]


def test_owner_sees_and_revokes_a_users_token(tmp_path):
    app, s, c = roles_app(tmp_path)
    tid, tok = apitokens.create(c, user(c, "mm")["id"], "mm agent", ["read"], 90)
    own = as_user(app, "own")
    html = own.get("/admin/tokens").text
    assert "mm agent" in html and '<span class="sub">mm</span>' in html
    assert f'action="/admin/tokens/{tid}/revoke"' in html and tok not in html
    r = own.post(f"/admin/tokens/{tid}/revoke", data={"csrf": csrf_of(html)}, follow_redirects=False)
    assert r.status_code == 303
    assert apitokens.lookup(c, tok) == (None, "revoked")
    assert c.execute("SELECT detail FROM audit WHERE action = 'api token revoked'").fetchone()[0] == "mm agent"


def test_only_the_owner_opens_admin_tokens(tmp_path):
    app, s, c = roles_app(tmp_path)
    tid, tok = apitokens.create(c, user(c, "vv")["id"], "vv agent", ["read"], 90)
    for name in ("mm", "dd", "vv"):
        tc = as_user(app, name)
        assert tc.get("/admin/tokens").status_code == 403, name
        token = csrf_of(tc.get("/me").text)
        assert tc.post(f"/admin/tokens/{tid}/revoke", data={"csrf": token}).status_code == 403, name
    assert apitokens.lookup(c, tok)[1] == "ok"


def test_deleting_a_user_revokes_his_tokens(tmp_path):
    app, s, c = roles_app(tmp_path)
    uid = user(c, "dn")["id"]
    _, tok = apitokens.create(c, uid, "dn agent", ["read"], 90)
    own = as_user(app, "own")
    token = csrf_of(own.get("/admin/tokens").text)
    r = own.post(f"/admin/users/{uid}/delete", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    assert user(c, "dn") is None
    assert c.execute("SELECT revoked_at FROM api_tokens WHERE user_id = ?", (uid,)).fetchone()[0]
    assert apitokens.lookup(c, tok)[0] is None
