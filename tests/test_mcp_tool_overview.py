"""next6 plan 02: MCP tool project_overview."""
import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.links_fixture import links_app, put_link
from tests.mcp_fixture import STAFF_KEYS, call, keys_of, rpc, token_for
from tests.roles_fixture import A_CVE, B_CVE, as_user, make_client

STAGING = "redwood-staging"


@pytest.fixture
def env(tmp_path):
    app, s, c = links_app(tmp_path)
    put_link(c, 1, "alpha", owner="Ana Owner", notes="staff-note", env="staging", jira_key="AL-1",
             pair_server_id=2, pair_key="gamma", updated_by="mm")
    put_link(c, 1, "beta", owner="Bob Owner", repo_url="https://github.com/redwood/beta-secret")
    return TestClient(app), app, s, c


def overview(tc, c, name, project="alpha", server=STAGING):
    return call(tc, token_for(c, name), "project_overview", {"server": server, "project": project})


def test_overview_as_data(env):
    tc, app, s, c = env
    is_error, d = overview(tc, c, "mm")
    assert is_error is False
    assert (d["server"], d["key"], d["url"]) == (STAGING, "alpha", s.base_url + "/s/redwood-staging/project/alpha")
    assert isinstance(d["sites"], list)                    # the area's `vhosts`, as the Overview tab lists them
    assert {"name", "image", "status"} == set(d["containers"][0]) and "alpha-php" in [x["name"] for x in d["containers"]]
    assert isinstance(d["accepted_risks"], int) and d["level"]
    assert {"open_p1", "open_p2", "open_p3", "open_p4", "open_total"} <= set(d)
    ids = [v["id"] for v in d["top_vulnerabilities"]]
    assert B_CVE not in ids and len(ids) <= 5
    for v in d["top_vulnerabilities"]:
        assert v["url"] == s.base_url + f"/s/redwood-staging/vuln/{v['id']}" and 1 <= v["priority"] <= 3
    if d["open_p1"] + d["open_p2"] + d["open_p3"]:
        assert A_CVE in ids
    assert d["links"] == {"repo_url": "https://github.com/redwood/alpha-shop", "jira_url": d["links"]["jira_url"],
                          "env": "staging", "owner": "Ana Owner", "pair": "meridian/gamma", "notes": "staff-note",
                          "updated_by": "mm"}
    assert d["links"]["jira_url"].endswith("/browse/AL-1")


def test_overview_s14_client_gets_no_staff_keys(env):
    tc, app, s, c = env
    make_client(c, "vv")
    is_error, d = overview(tc, c, "vv")
    assert is_error is False and d["links"]["repo_url"] == "https://github.com/redwood/alpha-shop"
    assert set(d["links"]) == {"repo_url", "jira_url", "env"}
    assert not keys_of(d) & STAFF_KEYS
    for secret in ("Ana Owner", "staff-note", "meridian/gamma", "Bob Owner", "beta-secret"):
        assert secret not in str(d), secret
    assert set(overview(tc, c, "vv")[1]["links"]) == {"repo_url", "jira_url", "env"}
    assert STAFF_KEYS <= set(overview(tc, c, "mm")[1]["links"])           # staff still get them


def test_overview_roles(env):
    tc, app, s, c = env
    for name in ("own", "mm"):                             # owner and member (manager): both projects
        assert overview(tc, c, name)[0] is False and overview(tc, c, name, "beta")[0] is False, name
    assert overview(tc, c, "vv")[0] is False               # viewer of alpha
    assert overview(tc, c, "vv", "beta") == (True, "Not found.")
    assert overview(tc, c, "vv", "gamma", "meridian") == (True, "Not found.")
    assert overview(tc, c, "v0") == (True, "Not found.")
    assert overview(tc, c, "out") == (True, "Not found.")
    assert overview(tc, c, "out", "gamma", "meridian")[0] is False


@pytest.mark.parametrize("name", ["own", "mm", "dd", "dn", "vv", "vs", "vh", "v0", "out"])
def test_overview_opens_exactly_what_the_project_page_opens(env, name):
    tc, app, s, c = env
    web = as_user(app, name)
    tok = token_for(c, name)
    for server, key in ((STAGING, "alpha"), (STAGING, "beta"), ("meridian", "gamma"), (STAGING, "nope"), ("nope", "alpha")):
        page = web.get(f"/s/{server}/project/{key}", follow_redirects=False).status_code
        is_error, d = call(tc, tok, "project_overview", {"server": server, "project": key})
        assert is_error == (page != 200), (name, server, key, page)
        assert not is_error or d == "Not found."


def test_overview_hostile_project(env):
    tc, app, s, c = env
    tok = token_for(c, "vv")
    for key in ("../beta", "alpha/../beta", "beta'--", "ALPHA", "%", "alpha beta", "*"):
        assert call(tc, tok, "project_overview", {"server": STAGING, "project": key}) == (True, "Not found."), key
    for args in ({"server": STAGING}, {"project": "alpha"}, {"server": STAGING, "project": "x" * 65},
                 {"server": STAGING, "project": 5}, {"server": STAGING, "project": "alpha", "tab": "ai"}):
        apitokens._hits.clear()
        r = rpc(tc, tok, "tools/call", {"name": "project_overview", "arguments": args})
        assert r.json()["error"]["code"] == -32602, args
