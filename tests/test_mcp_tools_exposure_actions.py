"""next6 plan 02: MCP tools list_exposure and list_pending_actions."""
import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens, exposure, hostaudit, links
from tests.mcp_fixture import call, keys_of, rpc, token_for
from tests.roles_fixture import as_user, roles_app
from tests.test_exposure_web import SITES, finding
from tests.test_scope_leaks import seed

STAGING = "redwood-staging"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid: dict(SITES) if sid == 1 else {})
    app, s, c = roles_app(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    exposure.sync(c, srv, [finding("alpha.example.com", "git-head"), finding("beta.example.com", "dotenv"),
                           finding("11.22.33.44", "port:6379", title="Redis port 6379 open to the internet"),
                           finding("alpha.example.com", "headers", "low", "Missing security headers")],
                  set(SITES) | {"11.22.33.44"}, SITES)
    for site in set(SITES) | {"11.22.33.44"}:            # the site rows a real run stores (site page, site filter)
        exposure.save_site(c, 1, site, headers='{"server": "nginx"}')
    c.commit()
    seed(c)
    return TestClient(app), app, s, c


def sites(tc, c, name, **args):
    is_error, data = call(tc, token_for(c, name), "list_exposure", {"server": STAGING, **args})
    return data if is_error else sorted({i["site"] for i in data["items"]})


def test_list_exposure_roles(env):
    tc, app, s, c = env
    for name in ("own", "mm", "dd"):   # dd: a developer has host_view, so allowed_sites gives him every site
        assert sites(tc, c, name) == ["11.22.33.44", "alpha.example.com", "beta.example.com"], name
    for name in ("vv",):
        assert sites(tc, c, name) == ["alpha.example.com"], name
    assert sites(tc, c, "v0") == []
    assert sites(tc, c, "out") == "Not found."
    assert call(tc, token_for(c, "vv"), "list_exposure", {"server": "meridian"}) == (True, "Not found.")
    assert sites(tc, c, "mm", site="beta.example.com") == ["beta.example.com"]
    assert sites(tc, c, "vv", site="alpha.example.com") == ["alpha.example.com"]
    assert sites(tc, c, "vv", site="beta.example.com") == "Not found."
    assert sites(tc, c, "vv", site="11.22.33.44") == "Not found."
    for site in ("nope.example.com", "alpha.example.com/../beta.example.com", "%", "ALPHA.EXAMPLE.COM'--"):
        assert sites(tc, c, "mm", site=site) == "Not found.", site


def test_list_exposure_matches_the_site_page_and_hides_evidence(env):
    tc, app, s, c = env
    for name in ("mm", "dd", "vv", "vh", "v0"):
        web = as_user(app, name)
        for site in ("alpha.example.com", "beta.example.com"):
            page = web.get(links.site(STAGING, site), follow_redirects=False).status_code
            assert (sites(tc, c, name, site=site) == "Not found.") == (page != 200), (name, site, page)
    _, data = call(tc, token_for(c, "mm"), "list_exposure", {"server": STAGING})
    assert len(data["items"]) == 4 and data["server"] == STAGING
    assert keys_of(data["items"]) == {"id", "site", "check", "severity", "title", "first_seen", "last_seen", "url"}
    for secret in ("redacted fingerprint", "refs/heads/main", "sha256", "a" * 64):
        assert secret not in str(data), secret
    row = [i for i in data["items"] if i["check"] == "git-head"][0]
    assert row["url"] == s.base_url + links.site(STAGING, "alpha.example.com") and row["severity"] == "high"
    apitokens._hits.clear()
    r = rpc(tc, token_for(c, "mm"), "tools/call", {"name": "list_exposure", "arguments": {"server": STAGING, "site": "x" * 254}})
    assert r.json()["error"]["code"] == -32602


def summaries(tc, c, name, **args):
    is_error, data = call(tc, token_for(c, name), "list_pending_actions", args)
    return data if is_error else sorted(i["summary"] for i in data["items"])


def test_list_pending_actions_roles(env):
    tc, app, s, c = env
    alpha, beta, host = "Restart container alpha-php", "Restart container beta-php", "Block 9.9.9.9 on all sites for 24 hours"
    assert summaries(tc, c, "own") == summaries(tc, c, "mm") == sorted([alpha, beta, host])
    assert summaries(tc, c, "dd") == sorted([alpha, host])      # a developer has the host (access.view_scope)
    assert summaries(tc, c, "vv") == [alpha]
    assert summaries(tc, c, "vh") == [host]
    assert summaries(tc, c, "v0") == summaries(tc, c, "out") == []
    assert summaries(tc, c, "mm", server=STAGING) == sorted([alpha, beta, host])
    assert summaries(tc, c, "mm", server="meridian") == "Not found."
    assert summaries(tc, c, "out", server=STAGING) == "Not found."
    assert summaries(tc, c, "out", server="meridian") == []
    for name in ("mm", "dd", "vv", "vh"):                  # the same rows as the page /actions
        page = as_user(app, name).get("/s/redwood-staging/actions").text
        got = summaries(tc, c, name)
        for text in (alpha, beta, "Block 9.9.9.9"):
            assert (text in page) == any(text in g for g in got), (name, text)


def test_list_pending_actions_shape_and_writes_nothing(env):
    tc, app, s, c = env
    c.execute("UPDATE actions SET status = 'done' WHERE id = 'b1'")
    c.execute("UPDATE actions SET status = 'queued' WHERE id = 'h1'")
    c.commit()
    before = [tuple(r) for r in c.execute("SELECT * FROM actions ORDER BY id")]
    _, data = call(tc, token_for(c, "mm"), "list_pending_actions")
    assert {i["id"]: i["status"] for i in data["items"]} == {"a1": "proposed", "h1": "queued"}
    assert keys_of(data["items"]) == {"id", "server", "kind", "status", "summary", "proposed_at", "you_may_decide", "url"}
    a1 = [i for i in data["items"] if i["id"] == "a1"][0]
    assert a1["url"] == s.base_url + "/s/redwood-staging/actions/a1" and a1["server"] == STAGING and a1["you_may_decide"] is True
    _, viewer = call(tc, token_for(c, "vv"), "list_pending_actions")
    assert [i["you_may_decide"] for i in viewer["items"]] == [False]
    assert [tuple(r) for r in c.execute("SELECT * FROM actions ORDER BY id")] == before
    apitokens._hits.clear()
    r = rpc(tc, token_for(c, "mm"), "tools/call", {"name": "list_pending_actions", "arguments": {"server": 1}})
    assert r.json()["error"]["code"] == -32602
