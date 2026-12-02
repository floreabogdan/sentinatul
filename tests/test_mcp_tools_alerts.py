"""next6 plan 02: MCP tools list_alerts and get_alert."""
import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens
from sentinel.db import now
from tests.mcp_fixture import STAFF_KEYS, call, keys_of, rpc, token_for
from tests.roles_fixture import as_user, make_client, roles_app, user
from tests.test_scope_leaks import seed

STAGING = "redwood-staging"


@pytest.fixture
def env(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    ids = {r["title"]: r["id"] for r in c.execute("SELECT id, title FROM events WHERE server_id = 1")}
    return TestClient(app), app, s, c, ids


def titles(tc, c, name, **args):
    is_error, data = call(tc, token_for(c, name), "list_alerts", {"server": STAGING, **args})
    return data if is_error else sorted(i["title"] for i in data["items"])


def test_list_alerts_roles(env):
    tc, app, s, c, ids = env
    everything = ["alpha-event-ok", "beta-event-secret", "host-event-secret", "host-event-secret null"]
    assert titles(tc, c, "own") == titles(tc, c, "mm") == everything          # owner, manager
    assert titles(tc, c, "vv") == ["alpha-event-ok"]                          # viewer of alpha
    # developer of alpha: his project plus the host, as /timeline shows him (tests/test_scope_leaks.py), never beta
    assert titles(tc, c, "dd") == ["alpha-event-ok", "host-event-secret", "host-event-secret null"]
    assert titles(tc, c, "vh") == ["host-event-secret", "host-event-secret null"]
    assert titles(tc, c, "v0") == []
    assert titles(tc, c, "out") == "Not found."
    assert call(tc, token_for(c, "vv"), "list_alerts", {"server": "meridian"}) == (True, "Not found.")
    assert titles(tc, c, "vv", project="beta") == "Not found."
    assert titles(tc, c, "mm", project="nope") == "Not found."
    assert titles(tc, c, "mm", project="beta") == ["beta-event-secret"]
    assert titles(tc, c, "mm", severity="high") == everything and titles(tc, c, "mm", severity="critical") == []


def test_list_alerts_shape_days_and_limit(env):
    tc, app, s, c, ids = env
    c.execute("UPDATE events SET ts = '2020-01-01T00:00:00+00:00' WHERE title = 'host-event-secret'")
    c.commit()
    _, data = call(tc, token_for(c, "mm"), "list_alerts", {"server": STAGING, "limit": 2})
    assert (data["server"], data["days"], data["total"], len(data["items"])) == (STAGING, 7, 3, 2)
    item = [i for i in call(tc, token_for(c, "mm"), "list_alerts", {"server": STAGING})[1]["items"]
            if i["title"] == "alpha-event-ok"][0]
    assert set(item) == {"id", "time", "severity", "source", "kind", "title", "projects", "triage", "url"}
    assert item["projects"] == ["alpha"] and item["triage"] == "new" and item["severity"] == "high"
    assert item["url"] == s.base_url + f"/s/redwood-staging/triage/event/{ids['alpha-event-ok']}"
    tok = token_for(c, "mm")
    for args in ({"days": 0}, {"days": 31}, {"limit": 0}, {"limit": 101}, {"severity": "urgent"}, {"days": "7"},
                 {"project": ""}, {"severity": "high' OR '1'='1"}, {"since": "2020"}):
        apitokens._hits.clear()
        r = rpc(tc, tok, "tools/call", {"name": "list_alerts", "arguments": {"server": STAGING, **args}})
        assert r.json()["error"]["code"] == -32602, args


def test_get_alert_roles_match_the_event_page(env):
    tc, app, s, c, ids = env
    for name in ("own", "mm", "dd", "vv", "vh", "v0", "out"):
        web, tok = as_user(app, name), token_for(c, name)
        for title, eid in ids.items():
            page = web.get(f"/s/redwood-staging/triage/event/{eid}", follow_redirects=False).status_code
            is_error, d = call(tc, tok, "get_alert", {"id": eid})
            assert is_error == (page != 200), (name, title, page)
            assert d == "Not found." if is_error else d["title"] == title
    assert call(tc, token_for(c, "vv"), "get_alert", {"id": ids["beta-event-secret"]}) == (True, "Not found.")
    assert call(tc, token_for(c, "out"), "get_alert", {"id": ids["alpha-event-ok"]}) == (True, "Not found.")
    assert call(tc, token_for(c, "own"), "get_alert", {"id": ids["beta-event-secret"]})[0] is False


def test_get_alert_detail_triage_and_s14(env):
    tc, app, s, c, ids = env
    eid = ids["alpha-event-ok"]
    c.execute("UPDATE events SET detail = ? WHERE id = ?", ("d" * 9000, eid))
    c.execute("INSERT INTO triage(object_kind, object_ref, server_id, status, owner_id, updated_by, updated_at)"
              " VALUES('event', ?, 1, 'investigating', ?, 'mm', ?)", (str(eid), user(c, "mm")["id"], now()))
    c.commit()
    _, d = call(tc, token_for(c, "dd"), "get_alert", {"id": eid})
    assert set(d) == {"id", "time", "severity", "source", "kind", "title", "projects", "triage", "url", "server",
                      "detail", "assigned_to", "triage_updated", "resolved_at"}
    assert (d["server"], d["triage"], d["assigned_to"], len(d["detail"])) == (STAGING, "investigating", "mm", 4000)
    assert titles(tc, c, "dd") == ["alpha-event-ok", "host-event-secret", "host-event-secret null"]
    assert {i["title"]: i["triage"] for i in call(tc, token_for(c, "dd"), "list_alerts", {"server": STAGING})[1]["items"]} \
        == {"alpha-event-ok": "investigating", "host-event-secret": "new", "host-event-secret null": "new"}
    make_client(c, "vv")
    _, d = call(tc, token_for(c, "vv"), "get_alert", {"id": eid})
    assert d["assigned_to"] == "Redwood" and not keys_of(d) & STAFF_KEYS and "mm" not in (d["assigned_to"], d["triage_updated"])


def test_get_alert_hostile_ids(env):
    tc, app, s, c, ids = env
    tok = token_for(c, "mm")
    for eid in (999999, 9007199254740991):
        assert call(tc, tok, "get_alert", {"id": eid}) == (True, "Not found.")
    for eid in (0, -1, "1", 1.5, True, None, 2 ** 63, [1], "1 OR 1=1"):
        apitokens._hits.clear()
        r = rpc(tc, tok, "tools/call", {"name": "get_alert", "arguments": {"id": eid}})
        assert r.json()["error"]["code"] == -32602, eid
