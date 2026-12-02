from tests.seed_rich import ALPHA_SITE, ROLES, rich_app, seed_rich
from tests.roles_fixture import as_user, roles_app


def test_rich_seed_fills_every_page(tmp_path):
    app, s, c = rich_app(tmp_path)
    ids = app.state.seed if hasattr(app.state, "seed") else None
    assert ids and ids["fp"] == "SHA256:aaa" and ids["site_alpha"] == ALPHA_SITE
    tc = as_user(app, "own")
    base = "/s/redwood-staging"
    for path in ("/host", "/access", "/threats", "/host/exposure", "/host/indicators", "/actions",
                 f"/actions/{ids['action_alpha']}", f"/triage/event/{ids['event_alpha']}",
                 f"/access/key?fp=SHA256%3Aaaa", f"/site/{ALPHA_SITE}", "/project/alpha"):
        r = tc.get(base + path)
        assert r.status_code == 200, (path, r.status_code)
    assert "198.51.100.77" in tc.get(base + "/threats").text
    assert set(ROLES) == {"own", "mm", "dd", "vv"}


def test_seed_has_data_store_rows(tmp_path):
    app, s, c = roles_app(tmp_path)                 # seed_rich once (rich_app already runs it; it is not re-runnable)
    ids = seed_rich(c, s)
    assert ids["datastore_check"] == "magento.admins"
    assert c.execute("SELECT COUNT(*) FROM datastore_results").fetchone()[0] == 2


def test_seed_has_traffic(tmp_path):
    from tests.seed_rich import rich_app
    app, s, c = rich_app(tmp_path)
    assert c.execute("SELECT COUNT(*) FROM traffic_site_hours WHERE wave = 1").fetchone()[0] == 1
    assert c.execute("SELECT COUNT(*) FROM traffic_patterns WHERE state = 'proposed'").fetchone()[0] >= 1
    assert c.execute("SELECT COUNT(*) FROM traffic_samples").fetchone()[0] == 4


def test_rich_seed_has_links_and_a_fix_order(tmp_path):
    app, s, c = rich_app(tmp_path)
    oid = app.state.seed["fix_order"]
    assert c.execute("SELECT repo_url FROM project_links WHERE server_id = 1 AND project_key = 'alpha'"
                     ).fetchone()[0] == "https://github.com/redwood/alpha-shop"
    assert c.execute("SELECT state, branch FROM fix_orders WHERE id = ?", (oid,)).fetchone()[:] == \
        ("pr_open", f"sentinel/fix-{oid}")
    tc = as_user(app, "own")
    assert "https://github.com/redwood/beta" in tc.get("/admin/links").text
    assert "seed laptop" in tc.get("/admin/tokens").text


def test_seed_has_a_soft404_site(tmp_path):
    from tests.seed_rich import SOFT_SITE
    app, s, c = rich_app(tmp_path)
    assert c.execute("SELECT soft404 FROM exposure_sites WHERE server_id = 1 AND site = ?",
                     (SOFT_SITE,)).fetchone()[0] == 1
    own = as_user(app, "own")
    page = own.get(f"/s/redwood-staging/site/{SOFT_SITE}")
    assert page.status_code == 200 and 'data-test="soft404"' in page.text and 'data-test="not-counted"' in page.text
    assert 'data-test="not-counted"' in own.get("/s/redwood-staging/traffic?period=24h").text
    assert 'data-test="soft404"' in own.get("/s/redwood-staging/host/exposure").text
    assert as_user(app, "vv").get(f"/s/redwood-staging/site/{SOFT_SITE}").status_code == 404
