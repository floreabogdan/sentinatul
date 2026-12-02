"""ui-redesign B10/B11: UI backlog items (Inventory → projects, project page server + who handles it, tiles
and filters that link) locked by tests."""
from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import login
from tests.test_ui1b import web  # noqa: F401  (fixture)


def test_inventory_links_projects(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/targets").text
    containers = html[html.index('data-panel="containers"'):]
    assert 'href="/s/redwood-staging/project/alpha"' in containers[:containers.index('data-panel="dirs"')]
    dirs = html[html.index('data-panel="dirs"'):]
    assert 'href="/s/redwood-staging/project/beta"' in dirs


def test_inventory_links_only_visible_projects(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "vv").get("/s/redwood-staging/targets").text
    assert "/project/beta" not in html and "beta-php" not in html


def test_project_page_shows_server_and_handlers(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "mm").get("/s/redwood-staging/project/alpha").text
    assert "Handled by" in html and "redwood-staging" in html
    box = html[html.index("Handled by"):][:1500]
    assert "dd" in box and "dn" not in box                  # dd has alpha, dn has no project
    assert ">mm<" in box                                      # the server's manager


def test_handlers_for_the_project_developer(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert "Handled by" in as_user(app, "dd").get("/s/redwood-staging/project/alpha").text


def test_handlers_hidden_from_viewer(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert "Handled by" not in as_user(app, "vv").get("/s/redwood-staging/project/alpha").text
    assert "Handled by" not in as_user(app, "dd").get("/s/redwood-staging/project/beta").text


# ---------- B11: done backlog items stay done ----------

def test_threats_tiles_and_filters_link(web):  # noqa: F811  (test_ui1b: CrowdSec alerts + host audit)
    tc, _ = web
    login(tc, "bob")
    html = tc.get("/s/redwood-staging/threats").text
    assert "sev=high" in html and 'href="#polls"' in html and 'action="/s/redwood-staging/threats/poll"' in html


def test_access_and_host_tiles_and_checks_link(web):  # noqa: F811
    tc, _ = web
    login(tc, "bob")
    assert 'href="#keys"' in tc.get("/s/redwood-staging/access").text
    host = tc.get("/s/redwood-staging/host").text
    assert 'href="#checks"' in host and "/s/redwood-staging/check/" in host


def test_audit_cells_link_filters(tmp_path):
    app, _, c = roles_app(tmp_path)
    from sentinel.db import audit
    audit(c, "mm", "1.2.3.4", "key note", "x", server_id=1)
    html = as_user(app, "own").get("/audit").text
    assert "user=mm" in html and "ip=1.2.3.4" in html and "action=key+note" in html


def test_sidebar_user_links_me(tmp_path):
    app, _, _ = roles_app(tmp_path)
    assert 'href="/me"' in as_user(app, "vv").get("/").text


# ---------- Alix batch 7: /admin/users?on=<server id> ----------

def account_names(html):
    import re
    box = html[html.index("<h2>Accounts</h2>"):]
    box = box[:box.index("</table>")]
    return set(re.findall(r'href="/admin/users/\d+"[^>]*>(?:<b>)?([a-z0-9._-]+)', box))


def test_users_filter_by_server(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    every = account_names(own.get("/admin/users").text)
    meridian = own.get("/admin/users?on=2").text
    assert account_names(meridian) == {"out"} and "MERIDIAN corp" in meridian and 'href="/admin/users">' in meridian
    assert {"mm", "dd", "vv", "out"} <= every
    assert account_names(own.get("/admin/users?on=1").text) == every - {"out", "own"}


def test_users_filter_unknown_or_foreign_is_ignored(tmp_path):
    app, _, c = roles_app(tmp_path)
    own = as_user(app, "own")
    every = own.get("/admin/users").text
    for bad in ("999", "abc", "-1", ""):
        assert account_names(own.get(f"/admin/users?on={bad}").text) == account_names(every), bad
    mm = as_user(app, "mm")                                      # manager of redwood-staging only
    page = mm.get("/admin/users?on=2")
    assert page.status_code == 200 and "MERIDIAN corp" not in page.text and "out" not in account_names(page.text)
    assert account_names(page.text) == account_names(mm.get("/admin/users").text)


def test_members_menu_link_filters(tmp_path):
    app, _, _ = roles_app(tmp_path)
    mm = as_user(app, "mm")
    assert 'data-test="gear"' in mm.get("/s/redwood-staging/").text          # v2: members live in Server settings
