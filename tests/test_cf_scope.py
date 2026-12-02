"""Cloudflare plan: who sees Cloudflare data (spec R14). Extended by Task 16 (MCP)."""
import datetime as dt

import pytest

from sentinel import cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, Z1, standard
from tests.roles_fixture import as_user, roles_app
from tests.test_cf_edge import seed_events
from tests.test_exposure_web import finding
from tests.test_scope_leaks import crawl

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
S = "/s/redwood-staging"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else
                        {"gamma.example.com": "gamma"} if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else
                        ["gamma.example.com"])
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    srv = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    exposure.sync(c, srv, [finding("alpha.example.com", "git-head"), finding("beta.example.com", "git-head")],
                  set(SITES1), SITES1)
    for site in SITES1:
        exposure.save_site(c, 1, site)
    cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)
    seed_events(c, dt.datetime.now(dt.timezone.utc))                   # the pages read the real clock
    return a, s, c


def test_viewer_sees_cloudflare_only_for_his_sites(env):
    a, s, c = env
    vv = as_user(a, "vv")                                              # viewer of project alpha
    page = vv.get(f"{S}/site/alpha.example.com").text
    assert 'data-test="site-cloudflare"' in page and "estimate (sampled)" in page
    card = page.split('data-test="site-cloudflare"')[1].split("</section>")[0]
    assert "198.51.100.20" in card and "/ip/" not in card              # a viewer gets no IP page link
    assert vv.get(f"{S}/site/beta.example.com").status_code == 404
    assert vv.get("/admin/cloudflare").status_code == 403
    own = as_user(a, "own")
    assert f"{S}/ip/198.51.100.20" in own.get(f"{S}/site/alpha.example.com").text
    ip = own.get(f"{S}/ip/198.51.100.20").text
    assert 'data-test="ip-cloudflare"' in ip and "alpha.example.com" in ip and "gamma.example.com" in ip
    mm_ip = as_user(a, "mm").get(f"{S}/ip/198.51.100.20").text
    assert "alpha.example.com" in mm_ip and "gamma.example.com" not in mm_ip


def test_no_card_without_a_zone(env):
    a, s, c = env
    c.execute("DELETE FROM cf_sites")
    c.commit()
    assert 'data-test="site-cloudflare"' not in as_user(a, "own").get(f"{S}/site/alpha.example.com").text


def test_no_edge_data_of_other_projects_or_servers_in_a_crawl(env):
    """Edge rows of beta (another project) and of meridian (a server the user is not on) never reach vv or mm."""
    a, s, c = env
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    for sid, site, path, ip in ((1, "beta.example.com", "/beta-edge-secret", "203.0.113.77"),
                                (2, "gamma.example.com", "/gamma-edge-secret", "198.51.100.20"),
                                (0, "stray.example.com", "/stray-edge-secret", "198.51.100.20")):
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
                  " VALUES(?, ?, ?, ?, 'block', 'waf', ?, 'RO', ?, 1)", (Z1, sid, site, ts, ip, path))
    c.commit()
    other = ["gamma.example.com", "/gamma-edge-secret", "stray.example.com", "/stray-edge-secret"]
    beta = ["/beta-edge-secret", "203.0.113.77"]
    for name, start, marks in (
            ("vv", [f"{S}/site/alpha.example.com", f"{S}/host/exposure"], other + beta),
            ("mm", [f"{S}/site/alpha.example.com", f"{S}/ip/198.51.100.20"], other)):
        pages = crawl(as_user(a, name), start, depth=1)
        assert len(pages) > 5
        bad = {p: [m for m in marks if m in t] for p, t in pages.items()}
        assert not {p: m for p, m in bad.items() if m}, name
    own = as_user(a, "own").get(f"{S}/ip/198.51.100.20").text
    assert "stray.example.com" not in own and "gamma.example.com" in own


def test_mcp_list_cloudflare_follows_the_site_page_rule(env):
    from fastapi.testclient import TestClient
    from tests.mcp_fixture import call, token_for
    a, s, c = env
    tc = TestClient(a)
    vv = token_for(c, "vv")
    err, data = call(tc, vv, "list_cloudflare", {"server": "redwood-staging"})
    assert err is False and [i["site"] for i in data["items"]] == ["alpha.example.com"]
    item = data["items"][0]
    assert item["estimate"] is True and item["blocked"] == 10 and item["link"].endswith("/site/alpha.example.com")
    text = str(data)
    for secret in (TOKEN, ACC, "cfat_", "Redwood"):                   # no token, account or connection name
        assert secret not in text
    assert call(tc, vv, "list_cloudflare", {"server": "redwood-staging", "site": "beta.example.com"}) == \
        (True, "Not found.")
    assert call(tc, vv, "list_cloudflare", {"server": "meridian"}) == (True, "Not found.")
    own = token_for(c, "own")
    assert call(tc, own, "list_cloudflare", {"server": "meridian"})[1]["items"][0]["site"] == "gamma.example.com"


def test_mcp_list_cloudflare_one_site(env):
    """`site`: a visible site in a zone gives its card, a visible site in no zone an empty list, an unknown site
    "Not found."; the card of the tool is the card of the page."""
    from fastapi.testclient import TestClient
    from sentinel import cfedge
    from tests.mcp_fixture import call, token_for
    a, s, c = env
    c.execute("DELETE FROM cf_sites WHERE site = 'host.example.com'")
    c.commit()
    tc, own = TestClient(a), token_for(c, "own")
    err, data = call(tc, own, "list_cloudflare", {"server": "redwood-staging", "site": " Alpha.Example.com "})
    assert err is False and len(data["items"]) == 1 and data["window"] == "last 24 h (whole hours)"
    since = dt.datetime.fromisoformat(data["since"])                # final review N1: the card's whole-hour start
    assert since.utcoffset() == dt.timedelta(0) and (since.minute, since.second) == (0, 0)
    assert dt.timedelta(hours=24) <= dt.datetime.now(dt.timezone.utc) - since <= dt.timedelta(hours=25, minutes=1)
    item, card = data["items"][0], cfedge.site_card(c, 1, "alpha.example.com")
    for k in ("blocked", "challenged", "logged"):
        assert item[k] == card[k], k
    assert [p["path"] for p in item["paths"]] == [p for p, _, _ in card["paths"]] and item["url"] == item["link"]
    err, data = call(tc, own, "list_cloudflare", {"server": "redwood-staging", "site": "host.example.com"})
    assert (err, data["window"], data["items"]) == (False, "last 24 h (whole hours)", [])
    assert call(tc, own, "list_cloudflare", {"server": "redwood-staging", "site": "nope.example.com"}) == \
        (True, "Not found.")


# ---------------------------------------------------------------- final batch B

def card_of(client, site="alpha.example.com") -> str:
    page = client.get(f"{S}/site/{site}").text
    return page.split('data-test="site-cloudflare"')[1].split("</section>")[0]


def test_site_card_logged_only_when_some_and_an_empty_path_shows_a_dash(env):
    """(x)/F32, (z), (s)"""
    a, s, c = env
    own = as_user(a, "own")
    card = card_of(own)
    assert "<dt>Logged</dt>" not in card and "last 24 h (hourly)" in card and "Window truncated" not in card
    hour = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', ?, 'log', 'waf', 'RO', 7, 0)", (Z1, hour[:13]))
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
              " VALUES(?, 1, 'alpha.example.com', ?, 'block', 'waf', '198.51.100.30', 'RO', '', 50)", (Z1, hour))
    c.execute("INSERT INTO kv(k, v) VALUES(?, ?)", (f"cf_ev_cut:{Z1}", hour))
    c.commit()
    card = card_of(own)
    assert "<dt>Logged</dt>" in card and 'small">—</td>' in card and "Window truncated" in card


def test_ip_page_links_only_sites_with_a_page(env):
    """(y): gamma has edge rows but no exposure_sites row: its name shows, unlinked (the link would 404)."""
    a, s, c = env
    ip = as_user(a, "own").get(f"{S}/ip/198.51.100.20").text
    card = ip.split('data-test="ip-cloudflare"')[1].split("</section>")[0]
    assert 'href="/s/redwood-staging/site/alpha.example.com"' in card and "gamma.example.com" in card
    assert "/site/gamma.example.com" not in card


def test_mcp_item_without_a_site_page_has_no_link(env):
    """(jj)"""
    from fastapi.testclient import TestClient
    from tests.mcp_fixture import call, token_for
    a, s, c = env
    own = token_for(c, "own")
    item = call(TestClient(a), own, "list_cloudflare", {"server": "meridian"})[1]["items"][0]
    assert item["site"] == "gamma.example.com" and item["link"] is None and item["url"] is None
    item = call(TestClient(a), own, "list_cloudflare", {"server": "redwood-staging"})[1]["items"][0]
    assert item["link"].endswith("/site/alpha.example.com")


def test_threats_page_lists_cves_stopped_at_cloudflare(env):
    """(aa): the edge's CVE rows of this server only; "attacked & vulnerable" when the server has an open finding."""
    from tests.roles_fixture import A_CVE
    a, s, c = env
    ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    for sid, site, cve in ((1, "alpha.example.com", A_CVE), (2, "gamma.example.com", "CVE-2021-44228")):
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve, weight)"
                  " VALUES(?, ?, ?, ?, 'block', 'waf', '198.51.100.40', 'RO', '/x', ?, 3)", (Z1, sid, site, ts, cve))
    c.commit()
    page = as_user(a, "own").get(f"{S}/threats").text
    card = page.split('data-test="threats-cloudflare"')[1].split("</section>")[0]
    assert "CVE-2017-9841" in card and "probed, not vulnerable" in card
    assert A_CVE in card and "attacked &amp; vulnerable" in card
    assert card.index(A_CVE) < card.index("CVE-2017-9841")            # vulnerable first
    assert "CVE-2021-44228" not in card                                # another server's


def test_ip_verdict_says_seen_at_cloudflare(env):
    """Review: with edge data the headline is not "Nothing recorded"; the counts are those of the visible sites."""
    a, s, c = env
    tc = as_user(a, "own")
    own = tc.get(f"{S}/ip/198.51.100.20").text
    assert "Nothing recorded" not in own
    assert ("Seen only at Cloudflare: blocked or challenged about 11 times on 2 sites you can see;"
            " never blocked on this server (protected).") in own            # alpha 10 + gamma 1 (61 days: out)
    mm = as_user(a, "mm").get(f"{S}/ip/198.51.100.20").text                # manager of srv 1: no gamma
    assert "about 10 times on 1 site you can see" in mm
    assert "Nothing recorded about this address" in tc.get(f"{S}/ip/198.51.100.99").text


def test_vuln_page_says_who_saw_the_attack(env, monkeypatch):
    """Review: "Being attacked now" names the source stored in cve_attacks.sources."""
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "on")                    # cve_hits reads the switch
    from sentinel import cshub
    from tests.roles_fixture import A_CVE
    a, s, c = env
    now = dt.datetime.now(dt.timezone.utc)
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve, weight)"
              " VALUES(?, 1, 'alpha.example.com', ?, 'block', 'waf', '45.155.205.233', 'RO', '/x', ?, 3)",
              (Z1, (now - dt.timedelta(minutes=5)).isoformat(timespec="seconds"), A_CVE))
    c.commit()
    assert cshub.refresh_attacks(c)
    own = as_user(a, "own")
    banner = own.get(f"{S}/vuln/{A_CVE}").text.split('data-test="vuln-attacked"')[1].split("</div></div>")[0]
    assert "seen at Cloudflare" in banner and "CrowdSec" not in banner
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id)"
              " VALUES('u1', ?, ?, 'x', 'high', '45.155.205.233', 1)",
              ((now - dt.timedelta(minutes=1)).isoformat(timespec="seconds"), f"crowdsecurity/vpatch-{A_CVE}"))
    c.commit()
    assert cshub.refresh_attacks(c)
    banner = own.get(f"{S}/vuln/{A_CVE}").text.split('data-test="vuln-attacked"')[1].split("</div></div>")[0]
    assert "seen by CrowdSec and at Cloudflare" in banner
    c.execute("DELETE FROM cf_events")
    c.commit()
    assert cshub.refresh_attacks(c)
    banner = own.get(f"{S}/vuln/{A_CVE}").text.split('data-test="vuln-attacked"')[1].split("</div></div>")[0]
    assert "seen by CrowdSec:" in banner and "Cloudflare" not in banner
