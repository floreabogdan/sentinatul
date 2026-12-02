"""One page per site (sentinel/sitepage.py, /site/<site>; next6 plan 04): blocks, roles, empty states."""
from __future__ import annotations

import datetime as dt
import time

import pytest

from sentinel import exposure, hostaudit, live, sitepage, trafficdict, trafficpages
from tests.roles_fixture import as_user, roles_app, user
from tests.test_exposure_web import finding

S = "/s/redwood-staging"
ALPHA, BETA, HOSTSITE = "alpha.example.com", "beta.example.com", "host.example.com"
SITES = {ALPHA: "alpha", BETA: "beta", HOSTSITE: "server"}


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES) if sid == 1 else {})
    a, s, c = roles_app(tmp_path)
    exposure.sync(c, _srv(c), [finding(ALPHA, "git-head"), finding(ALPHA, "headers", "low", "Missing security headers")],
                  set(SITES), SITES)
    for site in SITES:
        exposure.save_site(c, 1, site)
    c.commit()
    return a, s, c


def _srv(c):
    return c.execute("SELECT * FROM servers WHERE id = 1").fetchone()


def _build(app, name, site):
    a, s, c = app
    return sitepage.build(c, s, user(c, name), _srv(c), site)


def test_build_has_every_key(app):
    sp = _build(app, "own", ALPHA)
    assert set(sp) == {"site", "soft404", "verdict", "identity", "exposure", "cert", "traffic", "attacks", "hosts"}
    assert sp["site"] == ALPHA and sp["soft404"] is False
    assert set(sp["verdict"]) == {"tone", "text"}


def test_identity_block(app, monkeypatch):
    sp = _build(app, "own", ALPHA)
    assert sp["identity"]["project"] == "alpha" and sp["identity"]["project_url"].endswith("/project/alpha")
    assert sp["identity"]["project_url"].startswith(S + "/") and sp["identity"]["live"] is None
    host = _build(app, "own", HOSTSITE)["identity"]
    assert host["project"] == "" and host["project_url"] == "" and host["area"] == "server"
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 2, "down": True, "cert": 9}})
    assert _build(app, "vv", ALPHA)["identity"]["live"] == {"bad": 2, "down": True, "cert": 9}
    assert _build(app, "vv", ALPHA)["identity"]["project_url"].endswith("/project/alpha")


def test_exposure_block_and_who_may_run(app):
    ex = _build(app, "own", ALPHA)["exposure"]
    assert {r["check_key"] for r in ex["rows"]} == {"git-head", "headers"}
    assert ex["counts"] == {"high": 1, "low": 1} and ex["checked_at"] and ex["soft404_at"] is None
    assert ex["can_run"] is True
    assert _build(app, "mm", ALPHA)["exposure"]["can_run"] is True
    assert _build(app, "dd", ALPHA)["exposure"]["can_run"] is False
    assert _build(app, "vv", ALPHA)["exposure"]["can_run"] is False
    empty = _build(app, "own", BETA)["exposure"]
    assert empty["rows"] == [] and empty["counts"] == {}


def test_hosts_block(app):
    a, s, c = app
    h = _build(app, "own", ALPHA)["hosts"]
    assert h["rows"] == [] and h["headers"] == {} and h["inventory"] == {} and h["list_commit"]
    assert h["can_accept"] is True and _build(app, "vv", ALPHA)["hosts"]["can_accept"] is False
    c.execute("UPDATE exposure_sites SET headers = '{\"x-frame-options\": \"DENY\"}' WHERE server_id = 1 AND site = ?",
              (ALPHA,))
    assert _build(app, "own", ALPHA)["hosts"]["headers"] == {"x-frame-options": "DENY"}


def test_soft404_flag_in_build(app):
    a, s, c = app
    c.execute("UPDATE exposure_sites SET soft404 = 1, soft404_at = '2026-11-30T02:00:00+00:00' "
              "WHERE server_id = 1 AND site = ?", (ALPHA,))
    sp = _build(app, "own", ALPHA)
    assert sp["soft404"] is True and sp["exposure"]["soft404_at"] == "2026-11-30T02:00:00+00:00"


def _traffic_rows(c, site, attack_hits=3, wave=1):
    h = int(time.time()) // 3600
    c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
              "VALUES(1, ?, ?, 1000, 50, ?, 10)", (site, h - 1, attack_hits))
    c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
              "VALUES(1, ?, ?, 1000, 0, 0, 10)", (site, h - 200))                    # older than 7 days: not counted
    c.execute("UPDATE traffic_site_hours SET wave = ? WHERE server_id = 1 AND site = ? AND hour = ?", (wave, site, h - 1))


def _hit(c, site, days_ago=0, status="2xx", hits=4):
    trafficdict.ensure_seed(c)
    pid, label = c.execute("SELECT id, label FROM traffic_patterns WHERE state = 'approved' AND "
                           "family = 'sensitive-file' ORDER BY id LIMIT 1").fetchone()
    now = dt.datetime.now(dt.timezone.utc)
    day = (now.date() - dt.timedelta(days=days_ago)).isoformat()
    c.execute("INSERT OR REPLACE INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits,"
              " ips, last_ip, last_at, sample) VALUES(1, 'alpha', ?, ?, ?, ?, ?, 2, '203.0.113.50', ?,"
              " 'GET /app/etc/env.php')", (site, pid, day, status, hits, now.isoformat(timespec="seconds")))
    return label


def test_traffic_block(app):
    a, s, c = app
    assert _build(app, "own", ALPHA)["traffic"] is None              # no row: no block
    _traffic_rows(c, ALPHA)
    t = _build(app, "own", ALPHA)["traffic"]
    assert t == {"reqs": 1000, "share": 5.0, "attack_hits": 3, "waves": 1, "not_counted": False,
                 "url": f"{S}/traffic?period=7d&site=alpha.example.com"}
    assert _build(app, "vv", ALPHA)["traffic"]["reqs"] == 1000       # a viewer of alpha sees alpha's traffic
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    assert _build(app, "own", ALPHA)["traffic"]["not_counted"] is True


def test_attacks_block(app):
    a, s, c = app
    assert _build(app, "own", ALPHA)["attacks"] is None
    label = _hit(c, ALPHA)
    _hit(c, ALPHA, days_ago=9)                                       # older than 7 days
    _hit(c, ALPHA, status="4xx", hits=50)                            # not answered with 2xx
    rows = _build(app, "own", ALPHA)["attacks"]
    assert len(rows) == 1 and rows[0]["hits"] == 4 and rows[0]["label"] == label
    assert rows[0]["family"] == "sensitive-file" and rows[0]["sample"] == "GET /app/etc/env.php"
    assert rows[0]["url"] == ""                                      # CrowdSec never reported that label
    c.execute("INSERT INTO cs_alerts(uuid, created_at, label, server_id) VALUES('u-1', '2026-11-30T00:00:00+00:00', ?, 1)",
              (label,))
    assert _build(app, "own", ALPHA)["attacks"][0]["url"].startswith(f"{S}/threats/attack/")
    assert _build(app, "vv", ALPHA)["attacks"][0]["url"] == ""       # no host_view: no link
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    assert _build(app, "own", ALPHA)["attacks"] is None              # soft 404: not counted


def test_no_traffic_blocks_without_traffic_access(app, monkeypatch):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    sp = _build(app, "own", ALPHA)
    assert sp["traffic"] is None and sp["attacks"] is None


def _tls(c, site, days, at=None):
    """A probe sample of the site with the served certificate's days left (live.py stores it in site_samples)."""
    c.execute("INSERT INTO site_samples(server_id, site, at, status, ms, tls_ok, tls_days) VALUES(1, ?, ?, 200, 80, 1, ?)",
              (site, at or int(time.time()), days))


def test_cert_block(app, monkeypatch):
    a, s, c = app
    monkeypatch.setattr(sitepage, "_has_ct", lambda: False)
    assert _build(app, "own", ALPHA)["cert"] is None                 # nothing known: no block
    _tls(c, ALPHA, 30, at=int(time.time()) - 600)                    # older sample: not the served certificate
    _tls(c, ALPHA, 9)
    assert _build(app, "own", ALPHA)["cert"] == {"days": 9, "issued": None}
    monkeypatch.setattr(sitepage, "_issued", lambda conn, sid, site: [{"serial": "0a"}, {"serial": "0b"}])
    assert _build(app, "own", ALPHA)["cert"] == {"days": 9, "issued": [{"serial": "0a"}, {"serial": "0b"}]}
    c.execute("DELETE FROM site_samples WHERE server_id = 1 AND site = ?", (ALPHA,))
    assert _build(app, "own", ALPHA)["cert"]["days"] is None


def test_issued_is_none_without_plan_03(app, monkeypatch):
    a, s, c = app
    monkeypatch.setattr(sitepage, "_has_ct", lambda: False)
    assert sitepage._issued(c, 1, ALPHA) is None


def test_verdict_uses_only_what_the_user_may_see(app, monkeypatch):
    a, s, c = app
    assert _build(app, "own", BETA)["verdict"] == {"tone": "ok", "text": "Nothing urgent."}
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    v = _build(app, "own", ALPHA)["verdict"]
    assert v == {"tone": "bad", "text": "1 critical or high finding open, 1 attack pattern answered with 2xx in 7 days, "
                                        "1 lower finding open."}
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    v = _build(app, "own", ALPHA)["verdict"]
    assert v == {"tone": "bad", "text": "1 critical or high finding open, 1 lower finding open."}
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 3, "down": True, "cert": 1764460800}})
    _tls(c, ALPHA, -1)
    assert _build(app, "own", ALPHA)["verdict"]["text"] == \
        "Site is down, 1 critical or high finding open, certificate expired."


def test_owner_opens_the_site_page(app):
    a, s, c = app
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}")
    assert html.status_code == 200
    html = html.text
    assert f"<h1>{ALPHA}</h1>" in html and 'data-test="verdict"' in html
    for block in ("site-identity", "site-exposure", "exp-hosts", "exp-headers"):
        assert f'data-test="{block}"' in html, block
    assert "git-head exposed" in html and "Open the exposure check" in html
    assert '/project/alpha"' in html


def test_viewer_of_alpha_gets_404_for_beta_site(app):
    a, s, c = app
    vv = as_user(a, "vv")
    ok = vv.get(f"{S}/site/{ALPHA}")
    assert ok.status_code == 200 and "Open the exposure check" not in ok.text and "Accept host" not in ok.text
    assert vv.get(f"{S}/site/{BETA}").status_code == 404
    assert vv.get(f"{S}/site/{HOSTSITE}").status_code == 404          # a site of the server: host viewers only
    assert as_user(a, "v0").get(f"{S}/site/{ALPHA}").status_code == 404
    assert as_user(a, "out").get(f"{S}/site/{ALPHA}").status_code == 404
    assert as_user(a, "mm").get(f"{S}/site/{BETA}").status_code == 200


def test_unknown_and_hostile_site_names_are_404(app):
    a, s, c = app
    tc = as_user(a, "own")
    for name in ("nope.example.com", "%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a" * 300, "'%20OR%201=1--",
                 "ALPHA.EXAMPLE.COM%20"):
        r = tc.get(f"{S}/site/{name}")
        assert r.status_code == 404, name
        assert "<script>alert(1)" not in r.text


def test_empty_site_renders(app):
    a, s, c = app
    r = as_user(a, "own").get(f"{S}/site/{BETA}")                     # no finding, no traffic, no certificate
    assert r.status_code == 200 and "No open finding on this site." in r.text
    assert "Nothing urgent." in r.text
    for block in ("site-cert", "site-traffic", "site-attacks", "soft404", "not-counted"):
        assert f'data-test="{block}"' not in r.text, block


def test_full_site_renders_every_block(app, monkeypatch):
    a, s, c = app
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 0, "down": False, "cert": 9}})
    _tls(c, ALPHA, 9)                                                # days left come from site_samples (ruling T7)
    _traffic_rows(c, ALPHA)
    label = _hit(c, ALPHA)
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    for block in ("site-cert", "site-traffic", "site-attacks"):
        assert f'data-test="{block}"' in html, block
    assert "9 days left" in html and "1,000" in html and "5.0%" in html and "GET /app/etc/env.php" in html
    assert label                                                     # the pattern has a label; the row shows it escaped
    assert f'href="{S}/traffic?period=7d&amp;site={ALPHA}"' in html


def test_soft404_site_shows_badge_and_not_counted(app):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="soft404"' in html and "Answers 200 for any address" in html
    assert 'data-test="not-counted"' in html and "not counted" in html
    assert 'data-test="site-attacks"' not in html


def test_no_traffic_block_without_traffic_access(app, monkeypatch):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    c.commit()
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    html = as_user(a, "vv").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="site-traffic"' not in html and 'data-test="site-attacks"' not in html
    assert "/traffic?" not in html and "answered with 2xx" not in html


def test_old_url_redirects_and_keeps_the_server_prefix(app):
    a, s, c = app
    from sentinel import links
    assert links.site("redwood-staging", ALPHA) == f"{S}/site/{ALPHA}"
    assert links.site("meridian", "a b.example.com") == "/s/meridian/site/a%20b.example.com"
    r = as_user(a, "own").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{S}/site/{ALPHA}"
    r = as_user(a, "vv").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{S}/site/{ALPHA}"


def test_old_url_404_for_other_project(app):
    a, s, c = app
    vv = as_user(a, "vv")
    for url in (f"{S}/host/exposure/site/{BETA}", f"{S}/site/{BETA}", f"{S}/host/exposure/site/nope.example.com"):
        assert vv.get(url, follow_redirects=False).status_code == 404, url
    assert as_user(a, "out").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False).status_code == 404


def test_lists_link_to_the_new_page(app):
    a, s, c = app
    html = as_user(a, "own").get(f"{S}/host/exposure").text
    assert f'href="{S}/site/{ALPHA}"' in html and "/host/exposure/site/" not in html


def test_certificates_issued_block_moved(app, monkeypatch):
    import pathlib
    a, s, c = app
    old = pathlib.Path("sentinel/templates/exposure_site.html")
    assert not old.exists() or "Certificates issued" not in old.read_text()
    assert "CT-BLOCK" in pathlib.Path("sentinel/templates/site.html").read_text()
    if not sitepage._has_ct():
        return
    c.execute("INSERT INTO ct_certs(server_id, site, serial, issuer, names, not_before, not_after, first_seen, baseline)"
              " VALUES(1, ?, '0a1b2c', 'C=US, O=Test CA', '[\"alpha.example.com\"]', '2026-11-01T00:00:00+00:00',"
              " '2027-02-01T00:00:00+00:00', '2026-11-02T00:00:00+00:00', 1)", (ALPHA,))
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="site-cert"' in html and 'data-test="site-ct-count"' in html
    assert "0a1b2c" in html or "Test CA" in html                    # a row of plan 03's block is on the new page
    assert as_user(a, "vv").get(f"{S}/site/{ALPHA}").status_code == 200
