"""next6 plan 02: the leak sweep over all nine MCP tools, the token's death, the rich seed."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from sentinel import access, apitokens, auth, db, exposure, hostaudit, loginips, mcp
from tests.links_fixture import links_app, put_link
from tests.mcp_fixture import STAFF_KEYS, call, keys_of, rpc, token_for
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, M_CVE, PW, as_user, make_client, roles_app, user
from tests.seed_rich import ROLES, rich_app
from tests.test_exposure_web import SITES, finding
from tests.test_phase45 import csrf_of
from tests.test_scope_leaks import B_MARKS, H_MARKS, seed

STAGING = "redwood-staging"
TOKEN = re.compile(r"sa_[A-Za-z0-9_-]{43}")
# texts of this fixture that the viewer of alpha may not see, on top of B_MARKS and H_MARKS
EXTRA = ["beta.example.com", "Redis port 6379", "port:6379", "Bob Owner", "beta-secret", "Bob Beta-Author",
         M_CVE, "gamma-php", "MERIDIAN corp", "Gina Owner", "gamma-note"]
EXTRA += ["/beta-cf-secret", "cf-conn-secret", "a" * 32]                # Cloudflare plan Task 16
STAFF_TEXT = ("Ana Owner", "staff-note", "meridian/gamma", "Bob Owner", "Gina Owner", "gamma-note")
TABLES = ("events", "triage", "triage_notes", "actions", "exposure_findings", "project_links", "audit", "users",
          "server_members", "user_projects")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid: dict(SITES) if sid == 1 else {})
    app, s, c = links_app(tmp_path)
    put_link(c, 1, "alpha", owner="Ana Owner", notes="staff-note", env="staging", jira_key="AL-1",
             pair_server_id=2, pair_key="gamma", updated_by="mm")
    put_link(c, 1, "beta", owner="Bob Owner", repo_url="https://github.com/redwood/beta-secret")
    put_link(c, 2, "gamma", owner="Gina Owner", notes="gamma-note", repo_url="https://github.com/redwood/gamma-shop")
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    exposure.sync(c, srv, [finding("alpha.example.com", "git-head"), finding("beta.example.com", "dotenv"),
                           finding("11.22.33.44", "port:6379", title="Redis port 6379 open to the internet")],
                  set(SITES) | {"11.22.33.44"}, SITES)
    for site in set(SITES) | {"11.22.33.44"}:            # the site rows a real run stores (site page, site filter)
        exposure.save_site(c, 1, site, headers='{"server": "nginx"}')
    c.commit()
    # Cloudflare plan Task 16: alpha and beta sit in a connected zone with blocked requests
    c.execute("INSERT INTO cf_conns(id, name, account_id, token_enc, token_hint, hook_id, created_by, created_at)"
              " VALUES(1, 'cf-conn-secret', ?, 'x', 'cfat_…XXXX', 'h1', 'own', ?)", ("a" * 32, db.now()))
    c.execute("INSERT INTO cf_zones(zone_id, conn_id, name, plan) VALUES(?, 1, 'example.com', 'free')", ("1" * 32,))
    for site, path in (("alpha.example.com", "/alpha-cf"), ("beta.example.com", "/beta-cf-secret")):
        c.execute("INSERT INTO cf_sites(zone_id, server_id, site, proxied) VALUES(?, 1, ?, 1)", ("1" * 32, site))
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
                  " VALUES(?, 1, ?, ?, 'block', 'waf', '198.51.100.5', 'RO', ?, 1)", ("1" * 32, site, db.now(), path))
        c.execute("INSERT INTO cf_counts VALUES(?, 1, ?, ?, 'block', 'waf', 'RO', 1, 0)",
                  ("1" * 32, site, db.now()[:13]))
    c.commit()
    seed(c)
    # seed() accepts A_CVE and B_CVE, which takes them out of every open list; revoke the acceptances (the rows and
    # their secret reasons stay) so the vulnerabilities are open again and the sweep can see them
    c.execute("UPDATE accepted_risks SET revoked_at = ?", (db.now(),))
    ids = {r["title"]: r["id"] for r in c.execute("SELECT id, title FROM events WHERE server_id = 1")}
    c.execute("INSERT INTO triage(object_kind, object_ref, server_id, status, owner_id, updated_by, updated_at)"
              " VALUES('event', ?, 1, 'investigating', ?, 'mm', ?)",
              (str(ids["alpha-event-ok"]), user(c, "mm")["id"], db.now()))
    c.commit()
    return TestClient(app), app, s, c, ids


def cases(ids: dict) -> list[tuple[str, dict, bool]]:
    """(tool, arguments, does the viewer of alpha see it): every tool at least once, hidden things included."""
    return [
        ("list_servers", {}, True),
        ("list_projects", {"server": STAGING}, True),
        ("list_projects", {"server": "meridian"}, False),
        ("project_overview", {"server": STAGING, "project": "alpha"}, True),
        ("project_overview", {"server": STAGING, "project": "beta"}, False),
        ("project_overview", {"server": "meridian", "project": "gamma"}, False),
        ("list_alerts", {"server": STAGING, "days": 30, "limit": 100}, True),
        ("list_alerts", {"server": STAGING, "project": "beta"}, False),
        ("list_alerts", {"server": "meridian"}, False),
        ("get_alert", {"id": ids["alpha-event-ok"]}, True),
        ("get_alert", {"id": ids["beta-event-secret"]}, False),
        ("get_alert", {"id": ids["host-event-secret"]}, False),
        ("get_alert", {"id": ids["host-event-secret null"]}, False),
        ("list_vulnerabilities", {"server": STAGING, "priority": 4, "limit": 100}, True),
        ("list_vulnerabilities", {"server": STAGING, "project": "beta", "priority": 4}, False),
        ("list_vulnerabilities", {"server": "meridian", "priority": 4}, False),
        ("list_exposure", {"server": STAGING}, True),
        ("list_exposure", {"server": STAGING, "site": "beta.example.com"}, False),
        ("list_exposure", {"server": STAGING, "site": "11.22.33.44"}, False),
        ("list_pending_actions", {}, True),
        ("list_pending_actions", {"server": STAGING}, True),
        ("list_pending_actions", {"server": "meridian"}, False),
        ("list_cloudflare", {"server": STAGING}, True),
        ("list_cloudflare", {"server": STAGING, "site": "beta.example.com"}, False),
        ("list_cloudflare", {"server": "meridian"}, False),
    ]


def dd_also(ids: dict) -> list[tuple[str, dict]]:
    """Ruling (Tasks 8-11, spec R7): what the developer of alpha sees beyond the viewer, as his pages show it: the
    host (access.view_scope), every site of the exposure pages (routes.exposure.allowed_sites) and any project page
    of his server (routes.project.hub_for). His lists stay on alpha and the host."""
    return [("project_overview", {"server": STAGING, "project": "beta"}),
            ("get_alert", {"id": ids["host-event-secret"]}), ("get_alert", {"id": ids["host-event-secret null"]}),
            ("list_cloudflare", {"server": STAGING}),      # F4: his answer holds beta too, as the site pages
            ("list_cloudflare", {"server": STAGING, "site": "beta.example.com"}),
            ("list_exposure", {"server": STAGING, "site": "beta.example.com"}),
            ("list_exposure", {"server": STAGING, "site": "11.22.33.44"})]


# texts the developer of alpha sees on no page: another project's events, actions, acceptances, authors; the audit;
# the server he is not on
DD_NEVER = ["beta-event-secret", "beta-reason-secret", "beta-all-secret", "Restart container beta-php", "audit-secret",
            "Bob Beta-Author", M_CVE, "gamma-php", "MERIDIAN corp", "Gina Owner", "gamma-note"]
CF_NEVER = ["cf-conn-secret", "a" * 32, "cfat_…XXXX"]       # Cloudflare connection: no role, no tool (F27)
DD_NEVER += CF_NEVER


def rows(c) -> dict:
    return {t: sorted(repr(tuple(r)) for r in c.execute(f"SELECT * FROM {t}")) for t in TABLES}


@pytest.mark.parametrize("name", ["vv", "dd"])           # viewer and developer of alpha
def test_no_tool_leaks_beta_or_the_host_to_the_alpha_viewer(env, name):
    tc, app, s, c, ids = env
    todo = cases(ids)
    assert {t for t, _, _ in todo} == set(mcp.TOOLS)    # a new tool joins this sweep
    tok = token_for(c, name)
    also = dd_also(ids) if name == "dd" else []
    seen, lists = [], []
    for tool, args, visible in todo:
        visible = visible or (tool, args) in also
        is_error, data = call(tc, tok, tool, args)
        assert is_error is (not visible), (name, tool, args, data)
        if is_error:
            assert data == mcp.NOT_FOUND == "Not found.", (tool, args)
        seen.append(json.dumps(data))
        if (tool, args) not in also and tool != "list_exposure":
            lists.append(json.dumps(data))                 # answers his project toggle filters
    text = "\n".join(seen)
    if name == "vv":
        assert [m for m in B_MARKS + H_MARKS + EXTRA if m in text] == []
    else:
        assert [m for m in DD_NEVER if m in text] == []
        beta = B_MARKS + ["beta.example.com", "Bob Owner", "beta-secret", "Bob Beta-Author"]
        assert [m for m in beta if m in "\n".join(lists)] == []
        for m in ("host-event-secret", H_CVE, "Block 9.9.9.9", "Redis port 6379", "/project/beta"):
            assert m in text, m                            # the host and the beta page are his, as on the web
        assert as_user(app, "dd").get("/s/redwood-staging/project/beta", follow_redirects=False).status_code == 200
    for m in ("alpha-event-ok", A_CVE, "alpha.example.com", "Restart container alpha-php", "/project/alpha"):
        assert m in text, m                                # what the user may see is there


def test_the_owner_sees_every_mark_so_the_sweep_can_fail(env):
    tc, app, s, c, ids = env
    tok = token_for(c, "own")
    got = [call(tc, tok, tool, args) for tool, args, _ in cases(ids)]
    assert [is_error for is_error, _ in got] == [False] * len(got)
    text = json.dumps([data for _, data in got])
    for m in ("beta-event-secret", "host-event-secret", B_CVE, H_CVE, M_CVE, "beta.example.com", "Redis port 6379",
              "Restart container beta-php", "Block 9.9.9.9", "Bob Owner", "Gina Owner"):
        assert m in text, m
    assert "/beta-cf-secret" in text and "/alpha-cf" in text          # Cloudflare plan Task 16: the marks are live


def test_tools_only_read(env):
    tc, app, s, c, ids = env
    toks = [token_for(c, name) for name in ("own", "mm", "vv", "vh", "out")]
    before = rows(c)
    for tok in toks:
        for tool, args, _ in cases(ids):
            call(tc, tok, tool, args)
    assert rows(c) == before


def test_no_staff_keys_anywhere_for_a_client(env):
    tc, app, s, c, ids = env
    make_client(c, "vv")
    make_client(c, "out")
    on_meridian = [("list_servers", {}), ("list_projects", {"server": "meridian"}),
               ("project_overview", {"server": "meridian", "project": "gamma"}), ("list_alerts", {"server": "meridian"}),
               ("list_vulnerabilities", {"server": "meridian", "priority": 4}), ("list_exposure", {"server": "meridian"}),
               ("list_cloudflare", {"server": "meridian"}),
               ("list_pending_actions", {})]
    todo = {"vv": [(t, a) for t, a, visible in cases(ids) if visible], "out": on_meridian}
    for name, pairs in todo.items():
        tok = token_for(c, name)
        for tool, args in pairs:
            is_error, data = call(tc, tok, tool, args)
            assert is_error is False, (name, tool, args, data)
            assert not keys_of(data) & STAFF_KEYS, (name, tool, sorted(keys_of(data) & STAFF_KEYS))
            for t in STAFF_TEXT:
                assert t not in json.dumps(data), (name, tool, t)
    vv = token_for(c, "vv")
    assert call(tc, vv, "get_alert", {"id": ids["alpha-event-ok"]})[1]["assigned_to"] == "Redwood"
    links = call(tc, vv, "project_overview", {"server": STAGING, "project": "alpha"})[1]["links"]
    assert set(links) == {"repo_url", "jira_url", "env"}
    links = call(tc, token_for(c, "out"), "project_overview", {"server": "meridian", "project": "gamma"})[1]["links"]
    assert set(links) == {"repo_url", "jira_url", "env"}
    _, d = call(tc, token_for(c, "mm"), "project_overview", {"server": STAGING, "project": "alpha"})
    assert STAFF_KEYS <= set(d["links"]) and "Ana Owner" in json.dumps(d)          # staff still get them
    _, d = call(tc, token_for(c, "own"), "project_overview", {"server": "meridian", "project": "gamma"})
    assert "Gina Owner" in json.dumps(d)


def test_token_dies_with_its_user(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    tc = TestClient(app)
    eid = c.execute("SELECT id FROM events WHERE title = 'alpha-event-ok'").fetchone()[0]

    def status(tok):
        return rpc(tc, tok, "tools/call", {"name": "list_servers", "arguments": {}}).status_code

    # 1. removed from the server: the token still opens /mcp, but every tool sees nothing there, at once
    uid = user(c, "vv")["id"]
    vv = token_for(c, "vv")
    assert call(tc, vv, "get_alert", {"id": eid})[0] is False
    assert access.remove_member(c, uid, 1)
    assert call(tc, vv, "list_servers") == (False, {"items": []})
    for tool, args in (("list_projects", {"server": STAGING}), ("get_alert", {"id": eid}),
                       ("list_alerts", {"server": STAGING}), ("list_pending_actions", {"server": STAGING})):
        assert call(tc, vv, tool, args) == (True, "Not found."), tool
    assert call(tc, vv, "list_pending_actions") == (False, {"items": []})
    access.set_member(c, uid, 1, "viewer", "test")
    access.set_projects(c, uid, 1, {"alpha"}, "test")
    c.commit()
    assert [p["key"] for p in call(tc, vv, "list_projects", {"server": STAGING})[1]["items"]] == ["alpha"]

    # 2. disabled (the "This wasn't me" lock): 401 at once, and the audit says why
    dd = token_for(c, "dd")
    assert status(dd) == 200
    c.execute("UPDATE users SET locked_until = ? WHERE username = 'dd'", (loginips.LOCKED_FOREVER,))
    c.commit()
    assert status(dd) == 401
    assert [r[0] for r in c.execute("SELECT detail FROM audit WHERE action = 'api token refused'")] == ["disabled"]

    # 3. deleted by the owner: 401; a newcomer who gets the same id gets neither the token nor the rights
    uid = user(c, "out")["id"]
    out = token_for(c, "out")
    assert call(tc, out, "list_projects", {"server": "meridian"})[1]["items"]
    own = as_user(app, "own")
    r = own.post(f"/admin/users/{uid}/delete", data={"csrf": csrf_of(own.get("/admin/tokens").text)},
                 follow_redirects=False)
    assert r.status_code == 303 and user(c, "out") is None
    assert status(out) == 401
    assert auth.create_user(c, "newbie", PW) == uid       # SQLite gives the highest free id again
    assert status(out) == 401
    assert call(tc, token_for(c, "newbie"), "list_servers") == (False, {"items": []})

    # 4. revoked by its maker on /me: 401 at once
    mm = token_for(c, "mm")
    tid = apitokens.lookup(c, mm)[0]["id"]
    web = as_user(app, "mm")
    assert web.post(f"/me/tokens/{tid}/revoke", data={"csrf": csrf_of(web.get("/me").text)}).status_code == 200
    assert status(mm) == 401


def test_every_tool_answers_on_the_rich_seed(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = TestClient(app)
    eid = app.state.seed["event_alpha"]
    todo = [("list_servers", {}), ("list_projects", {"server": STAGING}),
            ("project_overview", {"server": STAGING, "project": "alpha"}),
            ("list_alerts", {"server": STAGING, "days": 30}), ("get_alert", {"id": eid}),
            ("list_vulnerabilities", {"server": STAGING, "priority": 4}), ("list_exposure", {"server": STAGING}),
            ("list_pending_actions", {})]
    todo.append(("list_cloudflare", {"server": STAGING}))       # Cloudflare plan Task 16
    assert {t for t, _ in todo} == set(mcp.TOOLS)
    for name in ROLES:
        tok = token_for(c, name)
        for tool, args in todo:
            is_error, data = call(tc, tok, tool, args)
            assert is_error is False, (name, tool, data)
            assert not TOKEN.search(json.dumps(data)), (name, tool)       # no token value in an answer
    assert call(tc, token_for(c, "vv"), "get_alert", {"id": eid})[1]["id"] == eid


def test_rich_seed_has_an_agent_token(tmp_path):
    app, s, c = rich_app(tmp_path)
    tid = app.state.seed["agent_token"]
    row = c.execute("SELECT name, scopes, user_id, revoked_at FROM api_tokens WHERE id = ?", (tid,)).fetchone()
    assert tuple(row) == ("mm agent", "read", user(c, "mm")["id"], None)
    me = as_user(app, "mm").get("/me").text
    assert "mm agent" in me and f'action="/me/tokens/{tid}/revoke"' in me
    assert "mm agent" not in as_user(app, "vv").get("/me").text
    assert "mm agent" in as_user(app, "own").get("/admin/tokens").text


@pytest.mark.parametrize("name", ["own", "mm", "dd", "vv"])     # Cloudflare final batch (jj): every role
def test_no_role_gets_the_cloudflare_connection(env, name):
    tc, app, s, c, ids = env
    tok = token_for(c, name)
    text = json.dumps([call(tc, tok, tool, args)[1] for tool, args, _ in cases(ids)])
    assert [m for m in CF_NEVER if m in text] == [], name
    assert '"hook_id"' not in text and '"token_hint"' not in text and '"account_id"' not in text
