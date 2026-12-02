"""next6 plan 02: MCP tool list_vulnerabilities."""
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.mcp_fixture import call, rpc, token_for
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, M_CVE, roles_app

STAGING = "redwood-staging"


def ids(tc, c, name, server=STAGING, **args):
    is_error, data = call(tc, token_for(c, name), "list_vulnerabilities", {"server": server, "priority": 4, **args})
    return data if is_error else {i["id"] for i in data["items"]}


def test_list_vulnerabilities_roles(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    for name in ("own", "mm", "dn"):                       # owner, manager, developer of everything
        assert {A_CVE, B_CVE, H_CVE} <= ids(tc, c, name), name
    got = ids(tc, c, "vv")                                 # viewer of alpha
    assert A_CVE in got and not got & {B_CVE, H_CVE, M_CVE}
    assert ids(tc, c, "dd") == {A_CVE, H_CVE}              # developer of alpha: alpha + host (access.view_scope)
    assert ids(tc, c, "vh") & {A_CVE, B_CVE} == set() and H_CVE in ids(tc, c, "vh")
    assert ids(tc, c, "v0") == set()
    assert ids(tc, c, "out") == "Not found."
    assert ids(tc, c, "vv", "meridian") == "Not found."
    assert ids(tc, c, "out", "meridian") == {M_CVE}
    assert ids(tc, c, "mm", project="beta") == {B_CVE}
    assert ids(tc, c, "vv", project="alpha") == {A_CVE}
    assert ids(tc, c, "vv", project="beta") == "Not found."
    assert ids(tc, c, "mm", project="nope") == "Not found."


def test_list_vulnerabilities_shape_priority_and_limit(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app)
    tok = token_for(c, "mm")
    _, data = call(tc, tok, "list_vulnerabilities", {"server": STAGING, "priority": 4})
    assert data["server"] == STAGING and data["priority"] == 4 and data["total"] == len(data["items"]) >= 3
    item = data["items"][0]
    assert set(item) == {"id", "priority", "title", "packages", "known_exploited", "ransomware", "epss", "cvss",
                         "fix_available", "targets", "first_seen", "internet_facing", "url"}
    assert item["url"] == s.base_url + f"/s/redwood-staging/vuln/{item['id']}"
    assert [i["priority"] for i in data["items"]] == sorted(i["priority"] for i in data["items"])
    _, urgent = call(tc, tok, "list_vulnerabilities", {"server": STAGING})
    assert urgent["priority"] == 2 and all(i["priority"] <= 2 for i in urgent["items"])
    _, one = call(tc, tok, "list_vulnerabilities", {"server": STAGING, "priority": 4, "limit": 1})
    assert len(one["items"]) == 1 and one["total"] == data["total"]
    for args in ({"priority": 0}, {"priority": 5}, {"priority": "1"}, {"limit": 101}, {"limit": -1},
                 {"project": "x" * 65}, {"order": "p; DROP TABLE users"}):
        apitokens._hits.clear()
        r = rpc(tc, tok, "tools/call", {"name": "list_vulnerabilities", "arguments": {"server": STAGING, **args}})
        assert r.json()["error"]["code"] == -32602, args
    for project in ("beta' OR '1'='1", "1) OR (1=1", "%"):
        assert call(tc, token_for(c, "vv"), "list_vulnerabilities", {"server": STAGING, "project": project}) == (True, "Not found.")
