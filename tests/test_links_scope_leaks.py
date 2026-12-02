# tests/test_links_scope_leaks.py
import logging

import pytest
from fastapi.testclient import TestClient

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_app, put_link
from tests.roles_fixture import as_user, make_client
from tests.test_api_auth import H, mk
from tests.test_phase45 import csrf_of

SECRET = ("Ana Owner", "Internal seed note", "Ana Secret-Author", "meridian/gamma")
PAGES = ("/s/redwood-staging/project/alpha", "/s/redwood-staging/project/alpha/fix", "/s/redwood-staging/",
         "/admin/links", "/admin/tokens", "/admin/fix-orders")


def seeded(tmp_path):
    app, s, c = links_app(tmp_path)
    put_link(c, owner="Ana Owner", notes="Internal seed note", pair_server_id=2, pair_key="gamma", jira_key="SLV2")
    add_lockfile(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    return app, s, c, oid


@pytest.mark.parametrize("who", ["vv", "out"])
def test_links_scope_leaks(tmp_path, who):
    app, s, c, oid = seeded(tmp_path)
    make_client(c, who)                                    # a client account: staff 0
    tc = as_user(app, who)
    for url in PAGES:
        t = tc.get(url, follow_redirects=True).text
        for word in SECRET:
            assert word not in t, (who, url, word)
    fix = tc.get("/s/redwood-staging/project/alpha/fix", follow_redirects=True).text
    assert "by dd" not in fix and ">dd<" not in fix
    assert tc.get("/s/redwood-staging/project/alpha", follow_redirects=False).status_code == (200 if who == "vv" else 404)


def test_developer_orders_only_his_projects(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    put_link(c, key="beta", repo_url="https://github.com/redwood/beta")
    tc = as_user(app, "dd")
    t = tc.get("/s/redwood-staging/project/beta/fix").text            # S10: view tabs open, the action does not
    assert 'data-test="order-fix"' not in t
    r = tc.post("/s/redwood-staging/project/beta/fix-order", data={"csrf": csrf_of(t), "server_id": "1"},
                follow_redirects=False)
    assert r.status_code == 403 and c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 1


def test_token_never_opens_the_new_session_routes(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    _, tok = mk(c, ("links", "fix"), "laptop")
    tc = TestClient(app, follow_redirects=False)
    for method, url in (("get", "/admin/links"), ("get", "/admin/tokens"), ("get", "/admin/fix-orders"),
                        ("post", f"/admin/fix-orders/{oid}/close"), ("post", "/admin/links/decide"),
                        ("post", "/admin/tokens"), ("post", "/s/redwood-staging/project/alpha/fix-order"),
                        ("get", "/s/redwood-staging/project/alpha/fix"), ("post", "/actions/propose")):
        r = getattr(tc, method)(url, headers=H(tok))
        assert r.status_code in (303, 401, 403) and r.status_code != 200, (method, url, r.status_code)
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0] == "open"


def test_session_never_opens_the_fix_api(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    tc = as_user(app, "own")
    assert tc.get("/api/v1/fix-orders").status_code == 401
    assert tc.post(f"/api/v1/fix-orders/{oid}", json={"state": "closed"}).status_code == 401
    assert tc.get("/s/redwood-staging/api/v1/fix-orders").status_code == 404


def test_token_value_never_logged(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    app, s, c, oid = seeded(tmp_path)
    _, tok = mk(c, ("fix",), "laptop")
    tc = TestClient(app)
    tc.get("/api/v1/fix-orders", headers=H(tok))
    tc.post(f"/api/v1/fix-orders/{oid}", headers=H(tok), json={"state": "claimed", "note": tok})
    tc.get("/api/v1/fix-orders", headers=H(tok[:-1] + "x"))
    rows = " ".join(" ".join(str(v) for v in r) for r in c.execute("SELECT * FROM audit"))
    assert tok not in rows and tok not in caplog.text and tok[:-1] not in rows
