import pytest

from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

NOW = "2026-11-28T00:00:00+00:00"
PR = "https://github.com/redwood/alpha-shop/pull-requests/7"


def order(c, state="pr_open", sid=1, key="alpha", pr=PR):
    cur = c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, branch,"
                    " pr_url, updated_at) VALUES(?, ?, ?, '[]', 'dd', ?, '', ?, ?)", (sid, key, state, NOW, pr, NOW))
    c.commit()
    return cur.lastrowid


def test_owner_page(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert "No fix orders yet" in tc.get("/admin/fix-orders").text
    a = order(c)
    order(c, state="merged", sid=2, key="gamma", pr="")
    t = tc.get("/admin/fix-orders").text
    assert f'href="{PR}"' in t and 'data-test="state-pr_open"' in t and 'data-test="state-merged"' in t
    assert f'action="/admin/fix-orders/{a}/close"' in t and t.count('/close"') == 1


def test_close(tmp_path):
    app, s, c = links_app(tmp_path)
    a = order(c)
    tc = as_user(app, "own")
    tok = csrf_of(tc.get("/admin/fix-orders").text)
    r = tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/admin/fix-orders")
    assert tuple(c.execute("SELECT state, note FROM fix_orders WHERE id = ?", (a,)).fetchone()) == \
        ("closed", "Closed by own.")
    assert c.execute("SELECT detail FROM audit WHERE action = 'fix order closed'").fetchone()[0] == \
        f"#{a} redwood-staging/alpha"
    tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok})
    assert "Only an open, claimed or pr open order can be closed." in tc.get("/admin/fix-orders").text
    assert tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": "x"}).status_code == 400


@pytest.mark.parametrize("who", ["mm", "dd", "vv", "out"])
def test_owner_only(tmp_path, who):
    app, s, c = links_app(tmp_path)
    a = order(c)
    tc = as_user(app, who)
    assert tc.get("/admin/fix-orders", follow_redirects=False).status_code == 403
    tok = csrf_of(tc.get("/").text)
    assert tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok}, follow_redirects=False).status_code == 403
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (a,)).fetchone()[0] == "pr_open"
