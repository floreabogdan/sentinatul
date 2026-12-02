import pytest

from tests.links_fixture import add_lockfile, links_app, put_link
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

FIX = "/s/redwood-staging/project/alpha/fix"
POST = "/s/redwood-staging/project/alpha/fix-order"


def ready(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    put_link(c)
    return app, s, c


@pytest.mark.parametrize("who,button", [("own", True), ("mm", True), ("dd", True), ("vv", False)])
def test_button_by_role(tmp_path, who, button):
    app, s, c = ready(tmp_path)
    t = as_user(app, who).get(FIX).text
    assert 'data-test="fix-order"' in t and ('data-test="order-fix"' in t) is button


def test_order_once(tmp_path):
    app, s, c = ready(tmp_path)
    tc = as_user(app, "dd")
    r = tc.post(POST, data={"csrf": csrf_of(tc.get(FIX).text), "server_id": "1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/project/alpha/fix#fix-order")
    t = tc.get(FIX).text
    oid = c.execute("SELECT id FROM fix_orders").fetchone()[0]
    assert f"Fix order #{oid} created." in t and f"sentinel/fix-{oid}" in t and 'data-test="order-fix"' not in t
    tc.post(POST, data={"csrf": csrf_of(t), "server_id": "1"})
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 1


@pytest.mark.parametrize("who,status", [("vv", 403), ("dn", 403), ("out", 404)])
def test_refused(tmp_path, who, status):
    app, s, c = ready(tmp_path)
    tc = as_user(app, who)
    token = csrf_of(tc.get("/").text)
    r = tc.post(POST, data={"csrf": token, "server_id": "1"}, follow_redirects=False)
    assert r.status_code == status
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0


def test_bad_csrf_and_no_repo(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    tc = as_user(app, "own")
    assert tc.post(POST, data={"csrf": "x", "server_id": "1"}).status_code == 400
    t = tc.get(FIX).text
    assert 'data-test="fix-order-norepo"' in t and 'data-test="order-fix"' not in t
    tc.post(POST, data={"csrf": csrf_of(t), "server_id": "1"})
    assert "Link a repository to this project first." in tc.get(FIX).text
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0
