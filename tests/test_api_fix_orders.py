import json

import pytest

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_app, put_link
from tests.test_api_auth import H, mk

PR = "https://github.com/redwood/alpha-shop/pull-requests/12"


def setup(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    put_link(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    _, tok = mk(c, ("fix",), "laptop")
    from fastapi.testclient import TestClient
    return TestClient(app), c, oid, H(tok)


def test_list_open(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.get("/api/v1/fix-orders", headers=hdr)
    assert r.status_code == 200
    (o,) = r.json()["orders"]
    assert (o["id"], o["server"], o["project"], o["state"], o["branch"]) == \
        (oid, "redwood-staging", "alpha", "open", f"sentinel/fix-{oid}")
    assert o["repo_url"] == "https://github.com/redwood/alpha-shop" and o["lockfiles"] == ["composer.lock"]
    assert set(o["items"][0]) == set(fixorders.ITEM_KEYS) and "created_by" not in json.dumps(o)
    assert tc.get("/api/v1/fix-orders?state=closed", headers=hdr).json() == {"orders": []}
    assert tc.get("/api/v1/fix-orders?state=bogus", headers=hdr).json() == {"error": "Unknown state."}


def test_scope_and_archived(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    _, links_only = mk(c, ("links",), "links only")
    assert tc.get("/api/v1/fix-orders", headers=H(links_only)).status_code == 403
    assert tc.post(f"/api/v1/fix-orders/{oid}", headers=H(links_only), json={"state": "claimed"}).status_code == 403
    c.execute("UPDATE servers SET archived_at = '2026-11-28T00:00:00+00:00' WHERE id = 1")
    c.commit()
    assert tc.get("/api/v1/fix-orders", headers=hdr).json() == {"orders": []}
    assert tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "claimed"}).status_code == 404


def test_report_flow(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    u = f"/api/v1/fix-orders/{oid}"
    assert tc.post(u, headers=hdr, json={"state": "claimed", "branch": f"sentinel/fix-{oid}"}).status_code == 200
    r = tc.post(u, headers=hdr, json={"state": "pr_open", "pr_url": PR, "note": "PR opened, tests pass"})
    assert r.status_code == 200 and r.json()["order"]["pr_url"] == PR and r.json()["order"]["state"] == "pr_open"
    a = c.execute("SELECT username, detail FROM audit WHERE action = 'fix order updated' ORDER BY id DESC").fetchone()
    assert a[0] == "api:laptop" and a[1] == f"#{oid} claimed -> pr_open {PR}"
    r = tc.post(u, headers=hdr, json={"state": "claimed"})
    assert r.status_code == 409 and r.json()["error"] == f"Fix order #{oid} is pr open; it cannot become claimed."
    assert tc.post("/api/v1/fix-orders/99999", headers=hdr, json={"state": "claimed"}).json() == \
        {"error": "Unknown fix order."}


@pytest.mark.parametrize("pr_url", ["https://evil.example.com/redwood/alpha-shop/pull-requests/1",
                                    "http://github.com/redwood/alpha-shop/pull-requests/1",
                                    "https://user@github.com/redwood/alpha-shop/pull-requests/1",
                                    "https://github.com:8443/redwood/alpha-shop/pull-requests/1",
                                    "javascript:alert(1)", "https://github.com/a b", "",
                                    "https://github.com.evil.example.com/x", "https://github.com/" + "x" * 300])
def test_report_pr_url_rules(tmp_path, pr_url):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "pr_open", "pr_url": pr_url})
    assert r.status_code == 400 and r.json() == {"error": "pr_url must be https on the host of repo_url."}
    assert c.execute("SELECT state, pr_url FROM fix_orders WHERE id = ?", (oid,)).fetchone()[:] == ("open", "")


@pytest.mark.parametrize("body,status,error", [
    ([1, 2], 400, "Body must be a JSON object."),
    ({"state": "merged"}, 400, "Unknown state."),
    ({"state": "claimed", "branch": "main"}, 400, None),
    ({"state": "claimed", "note": {"x": 1}}, 400, "note must be text."),
])
def test_report_hostile(tmp_path, body, status, error):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json=body)
    assert r.status_code == status
    assert r.json()["error"] == (error or f"branch must be sentinel/fix-{oid}.")
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0] == "open"


def test_note_is_cleaned(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "claimed", "note": "ok\x00<b>" + "y" * 900})
    note = c.execute("SELECT note FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0]
    assert "\x00" not in note and len(note) <= 500
