# tests/test_aiproj_access.py
from sentinel import aiproj
from tests.aiproj_fixture import add_project
from tests.roles_fixture import make_roles_db, user


def _db(tmp_path):
    s, c = make_roles_db(tmp_path, ai_url="http://llm:8080")
    add_project(c, 1, "alpha")
    add_project(c, 1, "beta")
    add_project(c, 2, "gamma")
    return s, c


def test_parse():
    assert aiproj.parse("why:redwood-staging:alpha:0123456789abcdef") == ("why", "redwood-staging", "alpha", "0123456789abcdef")
    assert aiproj.parse("sheet:redwood-staging:alpha") == ("sheet", "redwood-staging", "alpha", "")
    assert aiproj.parse("project:redwood-staging:alpha") is None


def test_view_kinds_follow_the_project_scope(tmp_path):
    s, c = _db(tmp_path)
    k = "sheet:redwood-staging:beta"
    assert aiproj.key_ok(c, user(c, "mm"), k)
    assert aiproj.key_ok(c, user(c, "dd"), k)          # S10: a developer opens any project of his server
    assert not aiproj.key_ok(c, user(c, "vv"), k)      # viewer: assigned projects only
    assert aiproj.key_ok(c, user(c, "vv"), "sheet:redwood-staging:alpha")
    assert not aiproj.key_ok(c, user(c, "out"), k)     # not a member
    assert not aiproj.key_ok(c, user(c, "out"), "sheet:redwood-staging:nosuch")


def test_why_needs_logs_and_dsplan_needs_datastore(tmp_path):
    s, c = _db(tmp_path)
    w = "why:redwood-staging:beta:0123456789abcdef"
    assert aiproj.key_ok(c, user(c, "mm"), w)
    assert not aiproj.key_ok(c, user(c, "dd"), w)      # developer: only assigned projects for logs
    assert aiproj.key_ok(c, user(c, "dd"), "why:redwood-staging:alpha:0123456789abcdef")
    assert not aiproj.key_ok(c, user(c, "vv"), "why:redwood-staging:alpha:0123456789abcdef")   # viewer never
    assert aiproj.key_ok(c, user(c, "mm"), "dsplan:redwood-staging:alpha:mysql")
    assert not aiproj.key_ok(c, user(c, "dd"), "dsplan:redwood-staging:alpha:mysql")


def test_archived_server_has_no_target(tmp_path):
    s, c = _db(tmp_path)
    c.execute("UPDATE servers SET archived_at = '2026-11-01T00:00:00Z' WHERE id = 2")
    assert aiproj.target(c, "sheet:meridian:gamma") == (None, None)
    assert aiproj.key_server(c, "sheet:redwood-staging:alpha") == 1


def test_note_route_refuses_other_project(tmp_path):
    from tests.roles_fixture import as_user
    from sentinel.web import create_app
    s, c = _db(tmp_path)
    app = create_app(s)
    tc = as_user(app, "vv")
    assert tc.get("/ai/note", params={"key": "sheet:redwood-staging:beta"}).status_code == 404
    assert tc.get("/ai/note", params={"key": "sheet:redwood-staging:alpha"}).status_code == 200
