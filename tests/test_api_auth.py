import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import as_user, user


def mk(c, scopes=("links", "fix"), name="agent"):
    return apitokens.create(c, user(c, "own")["id"], name, list(scopes), 90)


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_token_endpoint(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    r = TestClient(app).get("/api/v1/token", headers=H(tok))
    assert r.status_code == 200 and r.json() == {"name": "agent", "scopes": ["fix", "links"],
                                                 "expires_at": r.json()["expires_at"], "user": "own"}
    assert TestClient(app).get("/api/v1/token", headers={"Authorization": f"bearer {tok}"}).status_code == 200


def test_refused_tokens(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    probe_token = "sp_" + "b" * 43                                 # a probe token is never a user token
    tc = TestClient(app)
    for hdr in ({}, {"Authorization": "Basic abc"}, H(probe_token), H("sa_" + "c" * 43), H(tok + "x")):
        r = tc.get("/api/v1/token", headers=hdr)
        assert r.status_code == 401 and r.json() == {"error": "Unknown, expired or revoked API token."}
        assert r.headers["www-authenticate"] == "Bearer"
    apitokens.revoke(c, tid)
    assert tc.get("/api/v1/token", headers=H(tok)).status_code == 401
    audits = c.execute("SELECT detail FROM audit WHERE action = 'api token refused'").fetchall()
    assert len(audits) == 1                                        # one row per IP per hour
    assert all(tok not in (r[0] or "") for r in c.execute("SELECT detail FROM audit"))


def test_scope_is_checked(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c, scopes=("fix",))
    r = TestClient(app).get("/api/v1/links/todo", headers=H(tok))   # route of Task 5; 404 until then is a FAIL
    assert r.status_code == 403 and r.json() == {"error": "This token may not use 'links'."}


def test_rate_limit(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    tc = TestClient(app)
    assert all(tc.get("/api/v1/token", headers=H(tok)).status_code == 200 for _ in range(60))
    r = tc.get("/api/v1/token", headers=H(tok))
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert r.json() == {"error": "Too many requests: 60 per minute per token."}


def test_token_never_opens_session_routes(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    tc = TestClient(app, follow_redirects=False)
    n_actions = c.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    r = tc.post("/actions/propose", headers=H(tok), data={"kind": "restart", "target": "alpha-php"})
    assert r.status_code in (303, 400, 401, 403) and r.status_code != 200
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == n_actions
    for path in ("/s/redwood-staging/", "/s/redwood-staging/project/alpha", "/admin/tokens", "/admin/links", "/me"):
        r = tc.get(path, headers=H(tok))
        assert r.status_code in (303, 401, 403, 404), path
    r = tc.get("/", headers=H(tok))                         # the public landing page, never the user's Today
    assert r.status_code == 200 and "landing-login" in r.text
    assert tc.get("/s/redwood-staging/api/v1/token", headers=H(tok)).status_code == 404


def test_session_never_opens_api(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert tc.get("/api/v1/token").status_code == 401
