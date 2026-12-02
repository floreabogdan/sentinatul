"""Admin › Servers pages (servers-admin plan, Task 4): cards, detail sections, manager read-only view."""
import json

from sentinel import access

from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def uid(c, name):
    return c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]


def test_cards_owner_and_manager(tmp_path):
    app, s, c = roles_app(tmp_path)
    html = as_user(app, "own").get("/admin/servers").text
    assert html.count('data-test="server-row"') == 2 and 'href="/admin/servers/new"' in html     # UI v2: rows
    assert "/disable" not in html and 'href="/admin/servers/2"' in html     # Disable lives in the danger zone only
    mm = as_user(app, "mm").get("/admin/servers").text
    assert mm.count('data-test="server-row"') == 1 and "/admin/servers/new" not in mm and "MERIDIAN corp" not in mm
    assert "/disable" not in mm and 'href="/admin/servers/1"' in mm
    assert as_user(app, "dd").get("/admin/servers").status_code == 403


def test_card_shows_alias_and_disabled_server(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET name = 'elmwood.example', alias = 'meridian', address = '11.22.33.55', enabled = 0 WHERE id = 2")
    c.commit()
    own = as_user(app, "own")
    html = own.get("/admin/servers").text
    assert '<span class="tag alias">meridian</span>' in html and 'class="link off"' in html
    assert "11.22.33.55" in html and "/enable" not in html
    assert 'action="/admin/servers/2/enable"' in own.get("/admin/servers/2").text   # danger zone


def test_detail_sections_and_manager_read_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own").get("/admin/servers/2").text
    ids = [own.index(f'data-panel="{p}" id="{i}"')           # the gear's tabs, Members first (UI v2)
           for p, i in (("members", "members"), ("general", "identity"), ("probe", "probe"),
                        ("collect", "collection"), ("actions", "actions"))]
    assert ids == sorted(ids)
    assert 'action="/admin/servers/2/edit"' in own and "The short name in this server's links and on disk" in own
    assert "Absolute paths, comma-separated, e.g. /var/www, /home/meridian/projects" in own
    assert 'action="/admin/servers/2/manager"' in own
    mm = as_user(app, "mm")
    page = mm.get("/admin/servers/1")
    assert page.status_code == 200
    assert 'data-panel="members" id="members"' in page.text
    assert 'action="/admin/servers/1/edit"' not in page.text and "/manager" not in page.text
    assert '<fieldset class="plain" disabled>' in page.text and "Save identity" not in page.text
    assert mm.get("/admin/servers/2").status_code == 404
    assert mm.get("/admin/servers/999").status_code == 404
    assert as_user(app, "dd").get("/admin/servers/1").status_code == 404


def test_reported_hostname_use_it(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE runs SET hostname = 'srv1.elmwood.example' WHERE server_id = 2")
    c.commit()
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert "Reported hostname: srv1.elmwood.example</b>" in page and "Use it" in page
    post(own, "/admin/servers/2/edit", name="srv1.elmwood.example")
    assert "Reported hostname" not in own.get("/admin/servers/2").text


def test_no_catch_all_route(tmp_path):
    app, s, c = roles_app(tmp_path)
    paths = {r.path for r in app.routes}
    assert "/admin/servers/{sid}/{state}" not in paths
    assert {"/admin/servers/{sid}/enable", "/admin/servers/{sid}/disable"} <= paths
    own = as_user(app, "own")
    assert post(own, "/admin/servers/2/disabled").status_code in (404, 405)
    assert post(own, "/admin/servers/2/disable").status_code == 303
    assert c.execute("SELECT enabled FROM servers WHERE id = 2").fetchone()[0] == 0
    assert post(own, "/admin/servers/2/enable").status_code == 303
    assert c.execute("SELECT enabled FROM servers WHERE id = 2").fetchone()[0] == 1
    assert post(as_user(app, "mm"), "/admin/servers/2/disable").status_code == 403


def test_set_manager(tmp_path):
    app, s, c = roles_app(tmp_path)
    dn = uid(c, "dn")
    own = as_user(app, "own")
    r = post(own, "/admin/servers/2/manager", user_id=str(dn))
    assert r.status_code == 303
    assert access.memberships(c, dn)[2] == "manager"
    row = c.execute("SELECT detail, server_id FROM audit WHERE action = 'manager set'").fetchone()
    assert row["server_id"] == 2 and row["detail"].startswith("dn: meridian: manager")
    assert "redwood-staging" not in row["detail"]           # read by meridian's managers: only this server
    own_id = uid(c, "own")
    post(own, "/admin/servers/2/manager", user_id=str(own_id))
    assert 2 not in access.memberships(c, own_id)
    assert post(as_user(app, "mm"), "/admin/servers/1/manager", user_id=str(dn)).status_code == 403
    assert access.memberships(c, dn)[1] == "developer"


# ---------- Task 6: the add form ----------
def test_add_form_reshows_values_on_error(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="meridian", name="dup.example", address="10.0.0.9",
             ssh_user="deploy", ssh_port="2222", roots="/srv", actions="ban_ip")
    assert r.status_code == 400 and 'value="dup.example"' in r.text and 'value="2222"' in r.text
    assert 'value="deploy"' in r.text and 'value="/srv"' in r.text and 'value="ban_ip" checked' in r.text
    # the error sits above the Identity fieldset, not elsewhere
    assert r.text.index("is already used") < r.text.index('id="sec-identity"')
    assert c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 2
    r = post(own, "/admin/servers/add", slug="new1", address="10.0.0.9", ssh_port="22", ban="iptables")
    assert r.status_code == 400 and 'id="sec-probe"' in r.text
    assert r.text.index('id="sec-collection"') < r.text.index("Ban method must be") < \
        r.text.index('id="sec-actions"')
    assert post(own, "/admin/servers/add", slug="new1", address="10.0.0.9", ssh_port="22",
                update_policy="auto").status_code == 400
    assert c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 2


def test_add_stores_ssh_user_in_commands(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", name="Redwood Birch", address="66.77.77.14",
             ssh_user="alix", ssh_port="35722", update_policy="off")
    assert r.status_code == 200 and "ssh -p 35722 alix@66.77.77.14" in r.text
    assert "Set the SSH user" not in r.text
    row = c.execute("SELECT ssh_user, ssh_port, update_policy, alias FROM servers WHERE slug = 'birch2'").fetchone()
    assert tuple(row) == ("alix", 35722, "off", "birch2")
    assert '"updates": "off"' in r.text or "&#34;updates&#34;: &#34;off&#34;" in r.text


def test_add_rejects_bad_root_patterns(tmp_path):
    """Probe 1.3 takes * and ? within one level (/home/*/projects); a pattern it would refuse is refused here,
    with the message in the Collection section of the add form."""
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="globby", address="10.0.0.7", ssh_port="22", roots="/var/www, /*/projects")
    assert r.status_code == 400 and "the first level cannot be * or ?" in r.text
    assert r.text.index('id="sec-probe"') < r.text.index("the first level cannot be") < \
        r.text.index('id="sec-collection"')
    assert c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 2
    r = post(own, "/admin/servers/2/edit", roots="/tmp/x")                     # the edit form says the same
    assert r.status_code == 303 and "not / or a system directory" in own.get("/admin/servers/2").text
    r = post(own, "/admin/servers/add", slug="globby", address="10.0.0.7", ssh_port="22", roots="/var/www, /home/*/projects")
    assert r.status_code == 200
    assert c.execute("SELECT project_roots FROM servers WHERE slug = 'globby'").fetchone()[0] == \
        '["/var/www", "/home/*/projects"]'


def test_add_with_manager_invite(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="new2", address="10.0.0.8", ssh_port="22",
             manager_email="new@redwood.example", manager_username="newm")
    assert r.status_code == 200 and "Install the probe" in r.text
    sid = c.execute("SELECT id FROM servers WHERE slug = 'new2'").fetchone()[0]
    inv = c.execute("SELECT username, email, access FROM invites WHERE username = 'newm'").fetchone()
    assert inv["email"] == "new@redwood.example"
    assert json.loads(inv["access"]) == {str(sid): {"role": "manager", "projects": ["*"]}}
    assert "/invite/" in r.text                       # mail is off in tests: the link is shown
    # a bad invite writes nothing at all, not even the server
    r = post(own, "/admin/servers/add", slug="new3", address="10.0.0.9", ssh_port="22", manager_username="dn")
    assert r.status_code == 400 and "already exists" in r.text
    assert r.text.index('id="sec-actions"') < r.text.index("already exists") < r.text.index('id="sec-manager"')
    r = post(own, "/admin/servers/add", slug="new3", address="10.0.0.9", ssh_port="22", manager_username="X y")
    assert r.status_code == 400 and c.execute("SELECT 1 FROM servers WHERE slug = 'new3'").fetchone() is None


def test_add_with_existing_manager(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="new4", address="10.0.0.10", ssh_port="22", manager_user=str(uid(c, "dn")))
    assert r.status_code == 200 and "dn manages this server." in r.text
    sid = c.execute("SELECT id FROM servers WHERE slug = 'new4'").fetchone()[0]
    assert access.memberships(c, uid(c, "dn"))[sid] == "manager"
    assert c.execute("SELECT 1 FROM audit WHERE action = 'manager set' AND server_id = ?", (sid,)).fetchone()
    assert post(own, "/admin/servers/add", slug="new5", address="10.0.0.11", ssh_port="22",
                manager_user=str(uid(c, "own"))).status_code == 400              # the owner is not offered
    assert c.execute("SELECT 1 FROM servers WHERE slug = 'new5'").fetchone() is None


def test_slug_is_optional_and_made_from_the_alias(tmp_path):
    """UI v2 review: the server ID is optional; empty, it comes from the alias (else the name), never taken."""
    from sentinel import servers
    app, s, c = roles_app(tmp_path)
    assert servers.suggest_slug(c, "meridian", "x") == "meridian-2"                    # meridian exists in the fixture
    assert servers.suggest_slug(c, "", "Elmwood.example Shop") == "elmwood-ro-shop"
    assert servers.suggest_slug(c, "", "") == "" and servers.suggest_slug(c, "!", "?") == ""
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="", name="OAKDALE shop", alias="oakdale", address="10.0.0.9", ssh_port="22")
    assert r.status_code == 200 and servers.by_slug(c, "oakdale") is not None
    r = post(own, "/admin/servers/add", slug="", name="", alias="", address="10.0.0.8", ssh_port="22")
    assert r.status_code == 400 and "display name or an alias" in r.text


def test_extra_domains_typed_by_hand(tmp_path):
    import pytest as _pt
    from sentinel import servers as _s
    assert _s.parse_domains("https://Shop.Example.com/, api.example.com\nshop.example.com") == \
        "shop.example.com\napi.example.com"
    with _pt.raises(_s.ServerError):
        _s.parse_domains("not a domain")
    app, st, c = roles_app(tmp_path)
    own = as_user(app, "own")
    page = own.get("/s/meridian/settings/general").text
    assert 'name="extra_domains"' in page
    c.execute("UPDATE servers SET address = '203.0.113.20', ssh_port = 22 WHERE id = 2")
    c.commit()
    row = _s.get(c, 2)
    base = {"csrf": csrf(page), "section": "identity", **{k: row[k] or "" for k in ("name", "alias", "address", "ssh_user", "note")},
            "ssh_port": str(row["ssh_port"] or "")}
    own.post("/admin/servers/2/edit", data={**base, "extra_domains": "b.example.com a.example.com"})
    assert _s.extra_domains(_s.get(c, 2)) == ["b.example.com", "a.example.com"]
    own.post("/admin/servers/2/edit", data={**base, "extra_domains": "bad domain!"})
    assert _s.extra_domains(_s.get(c, 2)) == ["b.example.com", "a.example.com"]
