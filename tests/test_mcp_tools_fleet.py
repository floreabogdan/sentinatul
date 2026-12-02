"""next6 plan 02: MCP tools list_servers and list_projects."""
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.mcp_fixture import call, rpc, token_for
from tests.roles_fixture import as_user, roles_app

STAGING = "redwood-staging"


def servers_of(tc, c, name):
    is_error, data = call(tc, token_for(c, name), "list_servers")
    assert is_error is False
    return {i["slug"]: i for i in data["items"]}


def keys(tc, c, name, server=STAGING):
    is_error, data = call(tc, token_for(c, name), "list_projects", {"server": server})
    return data if is_error else sorted(i["key"] for i in data["items"])


def test_list_servers_per_role(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    assert {"meridian", STAGING} <= set(servers_of(tc, c, "own"))
    for name in ("mm", "dd", "dn", "vv", "vs", "vh", "v0"):
        assert list(servers_of(tc, c, name)) == [STAGING], name
    assert list(servers_of(tc, c, "out")) == ["meridian"]
    mm, vv, v0 = (servers_of(tc, c, n)[STAGING] for n in ("mm", "vv", "v0"))
    assert set(mm) == {"slug", "name", "state", "summary", "open_p1", "open_p2", "last_scan", "url"}
    assert mm["url"] == s.base_url + "/s/redwood-staging/" and mm["state"] in ("ok", "warn", "bad")
    assert v0["open_p1"] == v0["open_p2"] == 0
    assert 0 <= vv["open_p1"] + vv["open_p2"] <= mm["open_p1"] + mm["open_p2"]
    assert "beta" not in str(vv) and "beta" not in str(v0)
    apitokens._hits.clear()
    r = rpc(tc, token_for(c, "mm"), "tools/call", {"name": "list_servers", "arguments": {"server": STAGING}})
    assert r.json()["error"] == {"code": -32602, "message": "Unknown argument: server"}


def test_list_projects_per_role(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    for name in ("own", "mm", "dn", "vs"):                 # owner, manager, developer and viewer of every project
        assert {"alpha", "beta"} <= set(keys(tc, c, name)), name
    for name in ("dd", "vv"):                              # developer and viewer of alpha
        assert keys(tc, c, name) == ["alpha"], name
    for name in ("vh", "v0"):                              # the host only, nothing
        assert keys(tc, c, name) == [], name
    assert keys(tc, c, "out") == "Not found."              # not a member of redwood-staging
    assert keys(tc, c, "vv", "meridian") == "Not found."
    assert keys(tc, c, "out", "meridian") == ["gamma"]
    _, data = call(tc, token_for(c, "vv"), "list_projects", {"server": STAGING})
    assert data["server"] == STAGING and "beta" not in str(data)
    item = data["items"][0]
    assert set(item) == {"key", "name", "sites", "open_p1", "open_p2", "open_total", "url"}
    assert item["url"] == s.base_url + "/s/redwood-staging/project/alpha" and isinstance(item["sites"], list)


def test_list_projects_shows_what_the_projects_page_shows(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    for name in ("mm", "dd", "vv", "vs"):
        page = as_user(app, name).get("/s/redwood-staging/projects").text
        got = keys(tc, c, name)
        for key in ("alpha", "beta"):
            assert (f"/project/{key}" in page) == (key in got), (name, key)


def test_list_projects_hostile_server(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    tok = token_for(c, "mm")
    for server in ("nope", "REDWOOD-STAGING", "1", "../redwood-staging", "redwood-staging' OR '1'='1", "%", "redwood-staging/"):
        assert call(tc, tok, "list_projects", {"server": server}) == (True, "Not found."), server
    for server in (1, "", "x" * 65, None, ["redwood-staging"], "redwood\nstaging"):
        apitokens._hits.clear()
        r = rpc(tc, tok, "tools/call", {"name": "list_projects", "arguments": {"server": server}})
        assert r.json()["error"]["code"] == -32602, server
