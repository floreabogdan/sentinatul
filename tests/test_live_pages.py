import time

from tests.live_fixture import seed_pages
from tests.roles_fixture import as_user, roles_app

BASE = "/s/redwood-staging/project"


def app_now(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed_pages(c, s, int(time.time()))
    return app, c


def test_strip_roles_and_numbers(tmp_path):
    app, c = app_now(tmp_path)
    tc = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}     # a second login of a user has no TOTP secret
    for who in ("own", "mm", "dd", "vv"):
        html = tc[who].get(f"{BASE}/alpha").text
        assert 'data-test="live-strip"' in html, who
        assert 'data-test="live-sites">1 / 1<' in html and 'data-test="live-up">1 / 1<' in html
        assert 'data-test="live-errors">1<' in html and 'data-test="live-attacks">2<' in html
        assert "beta.example.com" not in html and "beta-php" not in html          # scope leak
    beta = tc["dd"].get(f"{BASE}/beta").text
    assert 'data-test="live-sites">0 / 1<' in beta and 'data-test="live-up">0 / 1<' in beta
    assert tc["vv"].get(f"{BASE}/beta").status_code == 404


def test_strip_empty_state_names_beat(tmp_path):
    app, c = app_now(tmp_path)
    html = as_user(app, "own").get("/s/meridian/project/gamma").text
    assert 'data-test="live-empty"' in html and "<code>beat</code>" in html
    assert 'data-test="live-strip"' not in html


def test_containers_tab_sparklines(tmp_path):
    app, c = app_now(tmp_path)
    tc = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv", "v0")}
    for who in ("own", "mm", "dd", "vv"):
        html = tc[who].get(f"{BASE}/alpha/containers").text
        row = html.split('data-test="live-c-alpha-php"', 1)[1].split("</tr>", 1)[0]
        assert row.count("<svg") == 2 and 'data-test="restarts">0<' in row, who
        assert 'data-test="live-c-beta-php"' not in html                          # scope leak
    beta = tc["dd"].get(f"{BASE}/beta/containers").text
    assert 'data-test="live-c-beta-php"' in beta and "exited" in beta
    assert tc["v0"].get(f"{BASE}/alpha/containers").status_code == 404
    empty = tc["own"].get("/s/meridian/project/gamma/containers").text
    assert 'data-test="live-empty"' in empty and "<code>beat</code>" in empty


def test_sites_tab_chart(tmp_path):
    app, c = app_now(tmp_path)
    tc = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}
    for who in ("own", "mm", "dd", "vv"):
        html = tc[who].get(f"{BASE}/alpha/sites").text
        row = html.split('data-test="live-s-alpha.example.com"', 1)[1].split("</tr>", 1)[0]
        assert "<svg" in row and ">200<" in row and "100%" in row, who
        assert "beta.example.com" not in html                                      # scope leak
    beta = tc["dd"].get(f"{BASE}/beta/sites").text
    assert "HTTP 503" in beta and ">0%<" in beta
    assert tc["vv"].get(f"{BASE}/beta/sites").status_code == 404


# ---- final review: the Overview verdict counts a site as down the way the site page and site_down do ----
def _verdict(html):
    import re
    m = re.search(r'<p class="vline vline-(bad|warn|ok|info)" data-test="verdict">([^<]*)</p>', html)
    return (m.group(1), m.group(2)) if m else None


def test_overview_a_401_site_is_not_down(tmp_path):
    app, c = app_now(tmp_path)
    c.execute("INSERT INTO site_samples(server_id, site, at, status, ms, tls_ok, tls_days, error)"
              " VALUES(1, 'alpha.example.com', ?, 401, 90, 1, 60, '')", (int(time.time()),))
    c.commit()
    html = as_user(app, "own").get(f"{BASE}/alpha").text
    assert 'data-test="live-sites">0 / 1<' in html                 # the strip stays as it is
    assert "site down" not in _verdict(html)[1] and "sites down" not in _verdict(html)[1]


def test_overview_a_site_marked_down_is_named_first(tmp_path):
    import json
    from sentinel import db
    app, c = app_now(tmp_path)
    states = json.loads(db.kv_get(c, "live_sites:1") or "{}")
    states["alpha.example.com"] = {"bad": 3, "down": True, "cert": None}
    db.kv_set(c, "live_sites:1", json.dumps(states))
    c.commit()
    tone, text = _verdict(as_user(app, "own").get(f"{BASE}/alpha").text)
    assert tone == "bad" and text.startswith("1 site down")
