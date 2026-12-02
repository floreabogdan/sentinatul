from tests.roles_fixture import as_user, make_client
from tests.seed_rich import rich_app

S = "/s/redwood-staging"


def _id(c, name):
    return c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]


def test_action_page_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/actions/{app.state.seed['action_alpha']}").text
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in html              # #43
    assert f'<a href="/admin/users/{_id(c, "mm")}">mm</a>' in html                          # #41 proposed by mm
    assert '"/s/{{' not in html


def test_user_page_crumbs(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"/admin/users/{_id(c, 'mm')}").text
    assert '<a href="/admin/users">Users</a><b>mm</b>' in html                              # #46


def test_audit_entity_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    c.execute("INSERT INTO audit(ts, username, ip, action, detail, server_id)"
              " VALUES('2026-11-27T10:00:00', 'mm', '198.51.100.77', 'test', '', 1)")
    c.commit()
    html = as_user(app, "own").get("/audit").text
    assert f'href="/admin/users/{_id(c, "mm")}"' in html                                    # #52 user
    assert 'href="/s/redwood-staging/ip/198.51.100.77"' in html                               # #52 IP
    assert 'href="/s/redwood-staging/"' in html                                               # #52 server


def test_client_sees_no_names_on_actions(tmp_path):
    app, s, c = rich_app(tmp_path)
    make_client(c, "dd")
    html = as_user(app, "dd").get(f"{S}/actions/{app.state.seed['action_alpha']}").text
    assert ">mm<" not in html and "a teammate" in html
