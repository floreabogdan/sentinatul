"""UI v2 menus (sentinel/menu.py): three spaces, never leaving the server, by role."""
import pytest

from sentinel import access, menu, servers
from tests.roles_fixture import USERS, as_user, make_roles_db, roles_app, user


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield c
    c.close()


def srv(c, sid=1):
    return c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def keys(groups):
    return [i.key for g in groups for i in g.items]


def perms(c, u, s):
    return {p: access.can(c, u, s, p) for p in ("host_view",)}


def test_server_menu_never_leaves_server(rc):
    for name in ["own", *[n for n, (role, _, _) in USERS.items() if role]]:
        u = user(rc, name)
        for g in menu.server_menu(rc, u, srv(rc), perms(rc, u, srv(rc))):
            for i in g.items:
                assert i.url.startswith("/s/redwood-staging/"), (name, i)


def test_server_menu_order(rc):
    u = user(rc, "own")
    groups = menu.server_menu(rc, u, srv(rc), perms(rc, u, srv(rc)))
    assert [g.label for g in groups] == [None, "Fix", "Attacks", "Server", "Follow up"]
    assert keys(groups)[:6] == ["overview", "projects", "map", "fixplan", "findings", "eol"]
    assert [i.key for i in groups[2].items] == ["threats", "traffic", "access", "exposure", "indicators"]


def test_traffic_has_its_own_menu_item(rc):
    """It opens for whoever sees the server, so a viewer without the host pages still gets it."""
    vv = user(rc, "vv")
    ks = keys(menu.server_menu(rc, vv, srv(rc), perms(rc, vv, srv(rc))))
    assert "traffic" in ks and "threats" not in ks
    assert menu.active_key("server", "/s/a/traffic") == "traffic"


def test_watch_needs_host_view(rc):
    vv, vh = user(rc, "vv"), user(rc, "vh")
    assert not {"threats", "access", "host"} & set(keys(menu.server_menu(rc, vv, srv(rc), perms(rc, vv, srv(rc)))))
    assert {"threats", "access", "host"} <= set(keys(menu.server_menu(rc, vh, srv(rc), perms(rc, vh, srv(rc)))))


def test_admin_menu_by_role(rc):
    assert keys(menu.admin_menu(rc, user(rc, "own")))[:2] == ["users", "requests"]
    assert {"servers", "probes", "audit", "status"} <= set(keys(menu.admin_menu(rc, user(rc, "own"))))
    assert keys(menu.admin_menu(rc, user(rc, "mm"))) == ["users", "requests", "servers", "cloudflare"]  # + Cloudflare plan
    assert menu.admin_menu(rc, user(rc, "dd")) == []


def test_home_servers_are_visible_ones(rc):
    u = user(rc, "out")
    srv_keys = [k for k in keys(menu.home_menu(rc, u, servers.visible(rc, u))) if k.startswith("srv:")]
    assert srv_keys == ["srv:meridian"]


@pytest.mark.parametrize("path,has_srv,space", [
    ("/admin/users", False, "admin"), ("/audit", False, "admin"), ("/s/x/", True, "server"),
    ("/", False, "home"), ("/fleet", False, "home"), ("/requests", False, "admin")])
def test_space_of(path, has_srv, space):
    assert menu.space_of(path, object() if has_srv else None) == space


@pytest.mark.parametrize("space,path,key", [
    ("server", "/s/a/vuln/CVE-1", "findings"), ("server", "/s/a/", "overview"), ("server", "/s/a/accepted", "accepted"),
    ("server", "/s/a/check/ssh", "host"), ("admin", "/admin/users/3", "users"), ("home", "/", "today"),
    ("home", "/software", "software"), ("admin", "/audit", "audit")])
def test_active_key(space, path, key):
    assert menu.active_key(space, path) == key


def test_settings_by_role(rc):
    assert len(menu.settings_tabs(rc, user(rc, "own"), srv(rc))) == 7
    mm = [i.key for i in menu.settings_tabs(rc, user(rc, "mm"), srv(rc))]
    assert len(mm) == 7 and "danger" in mm          # a manager may pause his server (2FA)
    assert menu.settings_tabs(rc, user(rc, "dd"), srv(rc)) == []
    assert menu.settings_url(rc, user(rc, "dd"), srv(rc)) is None
    assert menu.settings_url(rc, user(rc, "own"), srv(rc))


def test_my_projects_item_only_when_it_shows_something(tmp_path):
    """UI v2 review: the owner and managers always get My projects; a developer or viewer only with projects."""
    app, _, _ = roles_app(tmp_path)
    assert 'data-nav="mine"' in as_user(app, "own").get("/").text
    assert 'data-nav="mine"' in as_user(app, "dd").get("/").text           # alpha assigned
    v0 = as_user(app, "v0")
    assert 'data-nav="mine"' not in v0.get("/").text
    assert v0.get("/mine").status_code == 200                                # the page stays, empty


def test_my_projects_manager_sees_the_rest_after_a_break(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "mm").get("/mine").text
    assert "on the servers you manage" in html and 'href="/s/redwood-staging/project/beta"' in html
