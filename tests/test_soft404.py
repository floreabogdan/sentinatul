"""Soft 404 (next6 plan 04): a site that answers 200 for any address. No test touches the network."""
import datetime as dt
import time

import httpx
import pytest

from sentinel import exposure, hostaudit, traffic, trafficpages
from tests.roles_fixture import as_user, make_roles_db, roles_app
from tests.test_exposure import SEAMS, _server, transport

TOKEN = "ab" * 8
PROBE = f"/{TOKEN}-sentinel-check"
SHOP = "shop.example.com"


def test_columns_and_soft404_sites(tmp_path):
    s, c = make_roles_db(tmp_path)
    exposure.save_site(c, 1, "alpha.example.com")
    exposure.save_site(c, 1, "beta.example.com")
    row = exposure.site_row(c, 1, "alpha.example.com")
    assert row["soft404"] == 0 and row["soft404_at"] is None
    assert exposure.soft404_sites(c, 1) == set()
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'beta.example.com'")
    assert exposure.soft404_sites(c, 1) == {"beta.example.com"}
    assert exposure.soft404_sites(c, 2) == set()


def _run(s, c, srv, pages, seen=None, tr=None):
    return exposure.run_server(c, s, srv, transport=tr or transport(pages, seen),
                               resolver=lambda h: ["93.184.216.34"] if h == SHOP else [],
                               opener=lambda a, p: False, rand=lambda: TOKEN, **SEAMS)


def _flag(c):
    r = c.execute("SELECT soft404, soft404_at FROM exposure_sites WHERE server_id = 2 AND site = ?", (SHOP,)).fetchone()
    return r[0], r[1]


def test_soft404_path_uses_the_injected_function():
    assert exposure.soft404_path(lambda: TOKEN) == PROBE
    p = exposure.soft404_path()
    assert p.endswith("-sentinel-check") and len(p) == 1 + 16 + len("-sentinel-check")
    assert all(ch in "0123456789abcdef" for ch in p[1:17])


def test_soft404_200_sets_the_flag(tmp_path):
    s, c = make_roles_db(tmp_path)
    seen = []
    _run(s, c, _server(c), {(SHOP, PROBE): (200, b"<html>home</html>", {})}, seen)
    flag, at = _flag(c)
    assert flag == 1 and at
    assert seen.count(f"https://{SHOP}{PROBE}") == 1          # one request, through the injected transport


def test_soft404_404_clears_the_flag(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    _run(s, c, srv, {(SHOP, PROBE): (200, b"x", {})})
    assert _flag(c)[0] == 1
    _run(s, c, srv, {})                                       # the mock answers 404 to every unknown path
    assert _flag(c)[0] == 0


def test_soft404_301_is_not_followed(tmp_path):
    s, c = make_roles_db(tmp_path)
    seen = []
    _run(s, c, _server(c), {(SHOP, PROBE): (301, b"", {"location": f"https://{SHOP}/landing"})}, seen)
    assert _flag(c)[0] == 0
    assert seen.count(f"https://{SHOP}{PROBE}") == 1 and f"https://{SHOP}/landing" not in seen


def test_soft404_timeout_keeps_old_value(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    _run(s, c, srv, {(SHOP, PROBE): (200, b"x", {})})
    before = _flag(c)
    assert before[0] == 1
    inner = transport({})

    def handler(req):
        if req.url.path == PROBE:
            raise httpx.ReadTimeout("slow", request=req)
        return inner.handler(req)
    out = _run(s, c, srv, {}, tr=httpx.MockTransport(handler))
    assert _flag(c) == before                                 # value and time unchanged
    assert SHOP not in out["skipped"]                         # the site itself was checked


def test_soft404_request_waits_for_the_limiter(tmp_path):
    s, c = make_roles_db(tmp_path)
    order = []
    inner = transport({})

    def handler(req):
        order.append(str(req.url))
        return inner.handler(req)
    seams = {**SEAMS, "wait": lambda: order.append("wait")}
    exposure.run_server(c, s, _server(c), transport=httpx.MockTransport(handler),
                        resolver=lambda h: ["93.184.216.34"] if h == SHOP else [],
                        opener=lambda a, p: False, rand=lambda: TOKEN, **seams)
    i = order.index(f"https://{SHOP}{PROBE}")
    assert i > 0 and order[i - 1] == "wait"                   # the run's limiter ran just before the extra request


def test_catch_all_true_for_soft404_site(tmp_path):
    s, c = make_roles_db(tmp_path)
    now = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)
    exposure.save_site(c, 1, "alpha.example.com")
    assert traffic._catch_all(c, 1, "alpha.example.com", now) is False
    assert traffic._catch_all(c, 1, "never-checked.example.com", now) is False
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'alpha.example.com'")
    assert traffic._catch_all(c, 1, "alpha.example.com", now) is True
    assert traffic._catch_all(c, 2, "alpha.example.com", now) is False      # another server: not its site


def test_no_attack_hit_event_for_soft404_site(tmp_path):
    from sentinel import trafficdict
    s, c = make_roles_db(tmp_path)
    trafficdict.ensure_seed(c)
    pid = c.execute("SELECT id FROM traffic_patterns WHERE state = 'approved' AND family = 'sensitive-file' "
                    "ORDER BY id LIMIT 1").fetchone()[0]
    now = dt.datetime.now(dt.timezone.utc)
    day = now.date().isoformat()
    for site in ("alpha.example.com", "beta.example.com"):
        exposure.save_site(c, 1, site)
        c.execute("INSERT INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits, ips,"
                  " last_ip, last_at, sample) VALUES(1, '', ?, ?, ?, '2xx', 3, 1, '203.0.113.50', ?, 'GET /x')",
                  (site, pid, day, now.isoformat(timespec="seconds")))
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'alpha.example.com'")
    assert traffic.raise_attack_hits(c, 1, "alpha.example.com", day, now) == 0
    assert traffic.raise_attack_hits(c, 1, "beta.example.com", day, now) == 1
    kinds = [r[0] for r in c.execute("SELECT kind FROM events WHERE source = 'traffic'")]
    assert kinds == ["attack_hit"]


A, B = "alpha.example.com", "beta.example.com"
SRV = "/s/redwood-staging"


@pytest.fixture
def web(tmp_path, monkeypatch):
    """Two sites with traffic in the last hour; alpha answers 200 for any address."""
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: {A: "alpha", B: "beta"} if sid == 1 else {})
    app, s, c = roles_app(tmp_path)
    h = int(time.time()) // 3600 - 1
    for site, hits in ((A, 7), (B, 5)):
        exposure.save_site(c, 1, site)
        c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
                  "VALUES(1, ?, ?, 500, 40, ?, 10)", (site, h, hits))
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (A,))
    c.commit()
    return app, c


def test_exposure_list_shows_the_badge(web):
    app, c = web
    html = as_user(app, "own").get(f"{SRV}/host/exposure").text
    assert html.count('data-test="soft404"') == 1 and "Answers 200 for any address" in html
    assert f'href="{SRV}/site/{A}"' in html and f'href="{SRV}/site/{B}"' in html
    vv = as_user(app, "vv").get(f"{SRV}/host/exposure?project=alpha").text
    assert vv.count('data-test="soft404"') == 1 and B not in vv


def test_traffic_table_says_not_counted(web):
    app, c = web
    html = as_user(app, "own").get(f"{SRV}/traffic?period=24h").text
    assert html.count('data-test="not-counted"') == 1
    assert 'data-l="Attack hits">5</td>' in html and 'data-l="Attack hits">7</td>' not in html
    vv = as_user(app, "vv").get(f"{SRV}/traffic?period=24h").text
    assert vv.count('data-test="not-counted"') == 1 and B not in vv


def test_summary_leaves_out_soft404_sites(web):
    app, c = web
    now_hour = int(time.time()) // 3600
    t = trafficpages.summary(c, 1, [A, B], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 5 and t["soft_sites"] == [A] and t["not_counted"] is False
    t = trafficpages.summary(c, 1, [A], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 0 and t["soft_sites"] == [A] and t["not_counted"] is True
    t = trafficpages.summary(c, 1, [B], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 5 and t["soft_sites"] == [] and t["not_counted"] is False
    assert t["reqs"] == 500                                          # requests are still counted


def test_project_tab_says_not_counted(web):
    app, c = web
    alpha = as_user(app, "vv").get(f"{SRV}/project/alpha/traffic?period=24h").text
    assert "not counted" in alpha and "Answers 200 for any address" in alpha
    beta = as_user(app, "own").get(f"{SRV}/project/beta/traffic?period=24h").text
    assert "not counted" not in beta and "Answers 200 for any address" not in beta


def test_traffic_page_summary_names_the_sites_left_out(web):
    app, c = web
    own = as_user(app, "own")
    both = own.get(f"{SRV}/traffic?period=24h").text
    assert 'data-test="soft-sites"' in both and "Attack hits are not counted for" in both
    one = own.get(f"{SRV}/traffic?period=24h&site={A}").text
    assert 'data-test="soft-sites"' not in one and "not counted" in one
