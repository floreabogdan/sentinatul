import logging
import re
import time

import pyotp
import pytest

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

RE = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def form(tc, code, **kw):
    token = csrf_of(tc.get("/admin/tokens").text)
    return tc.post("/admin/tokens", data={"csrf": token, "name": "laptop", "scopes": ["links", "fix"], "days": 90,
                                          "code": code, **kw})


@pytest.mark.parametrize("who,status", [("own", 200), ("mm", 403), ("dd", 403), ("vv", 403)])
def test_tokens_page_roles(tmp_path, who, status):
    app, s, c = links_app(tmp_path)
    assert as_user(app, who).get("/admin/tokens").status_code == status


def test_create_shows_once_and_never_again(tmp_path, caplog):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    caplog.set_level(logging.DEBUG)
    r = form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30))
    assert r.status_code == 200
    tok = RE.search(r.text).group(0)
    assert apitokens.lookup(c, tok)[1] == "ok"
    assert tok not in tc.get("/admin/tokens").text and "laptop" in tc.get("/admin/tokens").text
    assert all(tok not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM audit"))
    assert all(tok not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM api_tokens"))
    assert tok not in caplog.text
    assert tok not in (tc.cookies.get("sentinel") or "")


def test_create_needs_a_fresh_code_every_time(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert form(tc, "000000").status_code == 400
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'api token refused'").fetchone()[0] == 1
    assert form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30)).status_code == 200
    r = form(tc, "", name="second")                                   # a fresh step-up window does not count
    assert r.status_code == 400 and not RE.search(r.text)
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 1


def test_bad_values_and_revoke(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    r = form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30), days=401)
    assert r.status_code == 400 and "400 days" in r.text
    tid, tok = apitokens.create(c, c.execute("SELECT id FROM users WHERE username = 'own'").fetchone()[0], "x", ["fix"], 5)
    token = csrf_of(tc.get("/admin/tokens").text)
    assert tc.post(f"/admin/tokens/{tid}/revoke", data={"csrf": token}, follow_redirects=False).status_code == 303
    assert apitokens.lookup(c, tok)[1] == "revoked"
    assert c.execute("SELECT detail FROM audit WHERE action = 'api token revoked'").fetchone()[0] == "x"
