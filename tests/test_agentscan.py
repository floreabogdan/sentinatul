"""Automated scan detection from shipped web logs (sentinel/agentscan.py)."""
import datetime as dt

import pytest

from sentinel import access, agentscan, intel, mutes, remotelogs, today
from tests.roles_fixture import M_CVE, as_user, make_client, make_roles_db, roles_app, user

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
SCANNER = "45.83.64.10"


def line(ip, t, path, status=200, ua=CHROME):
    return f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def ship(s, slug, lines):
    d = remotelogs.server_dir(s, slug) / "nginx"
    with open(d / f"nginx-{NOW.date().isoformat()}.log", "a") as f:
        f.write("\n".join(lines) + "\n")


@pytest.fixture
def db(tmp_path):
    return make_roles_db(tmp_path)


def burst(ip=SCANNER, ua="Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))",
          start=None):
    t = start or NOW - dt.timedelta(minutes=8)
    out = [line(ip, t + dt.timedelta(seconds=i), f"/fuzz-{i}.php", 404, ua) for i in range(60)]
    out += [line(ip, t + dt.timedelta(seconds=70 + i), p, 404, ua)
            for i, p in enumerate(["/.env", "/.git/config", "/app/etc/env.php", "/backup.sql", "/phpinfo.php"])]
    return out


def end_quiet(c):
    from sentinel.db import kv_set
    kv_set(c, agentscan.QUIET_KEY, (NOW - dt.timedelta(minutes=1)).isoformat())
    c.commit()


def events(c, kind="agent_scan"):
    return c.execute("SELECT * FROM events WHERE kind = ? ORDER BY id", (kind,)).fetchall()


def test_classify_ua():
    assert agentscan.classify_ua("Mozilla/5.0 (compatible; Nuclei - Open-source project)") == ("scanner", "Nuclei")
    assert agentscan.classify_ua("sqlmap/1.8#stable (https://sqlmap.org)") == ("scanner", "sqlmap")
    assert agentscan.classify_ua("Mozilla/5.0 (compatible; Nmap Scripting Engine)")[0] == "scanner"
    assert agentscan.classify_ua("Fuzz Faster U Fool v2.1.0")[1] == "ffuf"
    assert agentscan.classify_ua("curl/8.5.0") == ("client", "curl")
    assert agentscan.classify_ua("Wget/1.21")[1] == "Wget"
    assert agentscan.classify_ua("python-requests/2.32")[1] == "python-requests"
    assert agentscan.classify_ua("Go-http-client/1.1")[1] == "Go-http-client"
    assert agentscan.classify_ua("Mozilla/5.0 HeadlessChrome/120.0 Safari/537.36")[0] == "headless"
    assert agentscan.classify_ua("Mozilla/5.0+(compatible; UptimeRobot/2.0)")[0] == "monitor"
    assert agentscan.classify_ua("Mozilla/5.0 (compatible; Googlebot/2.1)")[0] == "crawler"
    assert agentscan.classify_ua(CHROME) == ("browser", "")
    assert agentscan.classify_ua("-")[0] == "client"
    assert agentscan.classify_ua("Sentinel-ExposureCheck/1.0 (outside-in)")[0] == "ours"


def test_parse_formats():
    p = agentscan.parse(line("1.2.3.4", NOW, "/a?b=1", 404))
    assert (p["ip"], p["target"], p["status"], p["ua"]) == ("1.2.3.4", "/a?b=1", 404, CHROME)
    vhost = 'shop.ro 5.6.7.8 - - [26/Nov/2026:10:00:00 +0200] "POST /x HTTP/2.0" 500 1 "-" "curl/8"'
    p = agentscan.parse(vhost)
    assert p["ip"] == "5.6.7.8" and p["ts"].hour == 8 and p["ua"] == "curl/8"
    assert agentscan.parse("garbage") is None


def test_scanner_burst_high_once_per_day(db):
    s, c = db
    ship(s, "redwood-staging", burst())
    out = agentscan.run(s, c)
    assert out["flagged"] == 1 and out["events"] == 1
    e = events(c)[0]
    assert e["severity"] == "high" and e["server_id"] == 1
    assert e["title"] == f"Automated scan in progress from {SCANNER} (Nuclei)"
    assert "secret/config paths" in e["detail"] and "not found" in e["detail"]
    ship(s, "redwood-staging", burst(start=NOW - dt.timedelta(minutes=2)))     # more of it: same day, no new event
    agentscan.run(s, c)
    assert len(events(c)) == 1
    assert agentscan.run(s, c)["lines"] == 0                                  # offsets: nothing read twice
    assert c.execute("SELECT 1 FROM observed WHERE value = ? AND source = 'agent-scan'", (SCANNER,)).fetchone()


def test_slow_paced_agent_with_browser_ua(db):
    s, c = db
    t0 = NOW - dt.timedelta(minutes=45)         # ~2 req/s with jitter for 45 min, ffuf-style misses
    ship(s, "redwood-staging", [line(SCANNER, t0 + dt.timedelta(seconds=i // 2 + (i % 3) * 0.1), f"/w/{i}", 404)
                              for i in range(45 * 120)])
    res = agentscan.score(_state(s, c))
    texts = " ".join(t for _, t in res["reasons"])
    assert "steady" in texts and agentscan.flagged(res)
    assert res["tool"] == ""
    agentscan.run(s, c)
    assert "(unknown agent)" in events(c)[0]["title"]


def _state(s, c, ip=SCANNER):
    states = {}
    for slug, path in agentscan.files(s):
        agentscan.ingest(c, {"id": 1, "address": "11.22.33.44", "name": "x"}, path.read_text().splitlines(),
                         states, agentscan.Exempt(s, c), [], NOW)
    st = states[(1, ip)]
    agentscan.prune(st)
    return st


def test_normal_shopper_and_integration_not_flagged(db):
    s, c = db
    t0 = NOW - dt.timedelta(minutes=30)
    shop = []
    for page in range(25):                       # a page view every minute: html + 30 assets, one missing image
        t = t0 + dt.timedelta(minutes=page)
        shop.append(line("81.0.0.7", t, f"/product-{page}.html"))
        shop += [line("81.0.0.7", t, f"/static/v/{page}-{a}.js") for a in range(30)]
        shop.append(line("81.0.0.7", t, f"/media/missing-{page}.jpg", 404))
    # an ERP feed: python-requests, steady 1 req/s on hundreds of product URLs, all 200
    feed = [line("81.0.0.8", t0 + dt.timedelta(seconds=i), f"/rest/V1/products/SKU{i}", 200, "python-requests/2.31")
            for i in range(1800)]
    ship(s, "redwood-staging", shop + feed)
    assert agentscan.run(s, c)["flagged"] == 0
    assert not events(c)


def test_googlebot_and_our_exposure_check_exempt(db):
    s, c = db
    intel.store(c, "intel-googlebot", "googlebot", [("66.249.64.0/19", 0, "")])
    lines = burst(ip="66.249.66.1", ua="Mozilla/5.0 (compatible; Googlebot/2.1)")
    ours = burst(ip="91.92.93.94", ua="Sentinel-ExposureCheck/1.0 (outside-in security check run by the site's owner)")
    c.execute("INSERT INTO exposure_runs(server_id, started_at, finished_at, trigger) VALUES(1, ?, ?, 'night')",
              ((NOW - dt.timedelta(minutes=9)).isoformat(), (NOW - dt.timedelta(minutes=6)).isoformat()))
    vpn = burst(ip="66.77.77.30")                # the Redwood VPN (trusted net)
    ship(s, "redwood-staging", lines + ours + vpn)
    assert agentscan.run(s, c)["flagged"] == 0


def test_spoofed_sentinel_ua_outside_a_run_is_flagged(db):
    s, c = db
    ship(s, "redwood-staging", burst(ip="91.92.93.94", ua="Sentinel-ExposureCheck/1.0"))
    assert agentscan.run(s, c)["flagged"] == 1
    assert "Sentinel UA outside an exposure run" in events(c)[0]["title"]


def test_recon_then_exploit_of_open_cve_is_critical(db):
    s, c = db
    ship(s, "meridian", burst())
    agentscan.run(s, c)
    assert [e["severity"] for e in events(c)] == ["high"]
    # later the same address goes for a CVE this server really has (CrowdSec alert on its scenario)
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id)"
              " VALUES('u1', ?, ?, 'x', 'high', ?, 2)", (NOW.isoformat(), f"crowdsecurity/http-{M_CVE.lower()}", SCANNER))
    ship(s, "meridian", [line(SCANNER, NOW, "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", 404, "curl/8")])
    agentscan.run(s, c)
    sev = [(e["severity"], e["server_id"]) for e in events(c)]
    assert sev == [("high", 2), ("critical", 2)]
    assert M_CVE in events(c)[1]["title"]
    row = c.execute("SELECT level, cves FROM agent_scans WHERE ip = ?", (SCANNER,)).fetchone()
    assert (row["level"], row["cves"]) == ("critical", M_CVE)


def test_exploit_signatures():
    assert agentscan.exploit_of("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php")[0] == "CVE-2017-9841"
    assert agentscan.exploit_of("/cgi-bin/.%2e/.%2e/etc/passwd")[0] == "CVE-2021-41773"
    assert agentscan.exploit_of("/?x=${jndi:ldap://a/b}")[0] == "CVE-2021-44228"
    assert agentscan.exploit_of("/rest/V1/guest-carts/abc/estimate-shipping-methods") is None


def test_client_never_sees_other_servers_scans(tmp_path):
    app, s, c = roles_app(tmp_path)
    make_client(c, "out")
    access.set_projects(c, user(c, "out")["id"], 2, {"*", "server"}, "test")     # host access on meridian
    c.commit()
    ship(s, "redwood-staging", burst())
    ship(s, "meridian", burst(ip="45.83.64.99"))
    agentscan.run(s, c)
    assert agentscan.recent(c, 2)[0]["ip"] == "45.83.64.99" and len(agentscan.recent(c, 2)) == 1
    tc = as_user(app, "out")
    for path in ("/s/meridian/threats", "/s/meridian/ip/45.83.64.99", "/", "/s/meridian/"):
        r = tc.get(path)
        assert r.status_code == 200 and SCANNER not in r.text, path
    assert "45.83.64.99" in tc.get("/s/meridian/threats").text
    assert 'data-test="ip-scans"' in tc.get("/s/meridian/ip/45.83.64.99").text
    meridian = c.execute("SELECT * FROM servers WHERE id = 2").fetchone()
    assert today.intel_items(c, meridian, "MERIDIAN corp") == []                  # quiet week: Threats only
    end_quiet(c)
    assert today.intel_items(c, meridian, "MERIDIAN corp", staff=False) == []     # clients: never in the bell
    items = today.intel_items(c, meridian, "MERIDIAN corp")
    assert [i["why"] for i in items] == ["automated scan"]
    exp = (NOW + dt.timedelta(days=7)).date().isoformat()
    mutes.mute(c, 2, "event:agent_scan", "pentest week", exp, "mm")       # muted: no bell, event kept
    assert today.intel_items(c, c.execute("SELECT * FROM servers WHERE id = 2").fetchone(), "MERIDIAN corp") == []
    assert tc.get(f"/s/redwood-staging/ip/{SCANNER}").status_code in (403, 404)


def test_quiet_week_then_mail_to_staff_only(tmp_path, monkeypatch):
    from sentinel import mailer
    app, s, c = roles_app(tmp_path)
    make_client(c, "out")
    access.set_projects(c, user(c, "out")["id"], 2, {"*", "server"}, "test")
    c.commit()
    ship(s, "meridian", burst(ip="45.83.64.99"))
    agentscan.run(s, c)
    assert agentscan.quiet(c) and all(e["notified_at"] for e in events(c))     # first week: never mailed
    end_quiet(c)
    c.execute("UPDATE events SET notified_at = NULL WHERE kind = 'agent_scan'")
    c.commit()
    sent = []
    monkeypatch.setattr(mailer, "_send_event_mail", lambda conn, st, addr, rows, h, srv: sent.append(addr) or "s")
    monkeypatch.setattr(mailer, "recipients", lambda conn, st, srv: [("out@redwood.example", {"*", "server"}),
                                                                     ("mm@redwood.example", {"*", "server"})])
    monkeypatch.setattr(mailer.mailkinds, "for_address", lambda *a: {})
    monkeypatch.setattr(mailer.mailkinds, "wants", lambda k, sev: True)
    mailer.send_events(c, s)
    assert sent == ["mm@redwood.example"]


CLOUDFLARE = "172.71.131.170"


def _cloudflare(c):
    intel.store(c, "intel-cloudflare-v4", "cdn", [("172.64.0.0/13", 0, "")])
    c.commit()


def test_cdn_list_is_separate_from_the_blocklists(db):
    s, c = db
    _cloudflare(c)
    assert intel.cdn(c, CLOUDFLARE).list == "cdn" and intel.cdn(c, SCANNER) is None
    assert intel.lookup(c, CLOUDFLARE) == []            # never shown as a listed address, never "alarming"
    assert "intel-cloudflare-v4" in intel.CDN_SRCS and "intel-cloudflare-v6" in intel.CDN_SRCS


def test_a_cloudflare_address_is_not_a_scanner(db):
    s, c = db
    _cloudflare(c)
    end_quiet(c)
    ship(s, "redwood-staging", burst(ip=CLOUDFLARE) + burst())
    out = agentscan.run(s, c)
    assert out["flagged"] == 1 and [SCANNER in e["title"] for e in events(c)] == [True]
    assert events(c, "real_ip_missing") == []           # 65 lines: below the threshold


def test_many_cloudflare_lines_say_once_that_real_ip_is_missing(db):
    s, c = db
    _cloudflare(c)
    end_quiet(c)
    t = NOW - dt.timedelta(minutes=30)
    visitors = [line(CLOUDFLARE, t + dt.timedelta(seconds=i), f"/product-{i}.html") for i in range(agentscan.CDN_LINES)]
    ship(s, "redwood-staging", visitors)
    agentscan.run(s, c, now=NOW)       # NOW, not the clock: the suite may reach this test minutes after import
    got = events(c, "real_ip_missing")
    assert len(got) == 1 and got[0]["severity"] == "medium" and got[0]["ref"] == "/host"
    assert "Cloudflare" in got[0]["title"] and "real_ip" in got[0]["detail"]
    ship(s, "redwood-staging", visitors)
    agentscan.run(s, c, now=NOW)
    assert len(events(c, "real_ip_missing")) == 1       # once per 30 days per server
    later = NOW + agentscan.CDN_NOTICE + dt.timedelta(minutes=5)
    ship(s, "redwood-staging", [line(CLOUDFLARE, later - dt.timedelta(seconds=i + 1), f"/p-{i}.html")
                              for i in range(agentscan.CDN_LINES)])
    agentscan.run(s, c, now=later)
    assert len(events(c, "real_ip_missing")) == 2       # 30 days on: said again


def test_real_ip_missing_mails_staff_only(tmp_path, monkeypatch):
    from sentinel import mailer
    app, s, c = roles_app(tmp_path)
    make_client(c, "out")
    access.set_projects(c, user(c, "out")["id"], 2, {"*", "server"}, "test")
    _cloudflare(c)
    end_quiet(c)
    t = NOW - dt.timedelta(minutes=30)
    ship(s, "meridian", [line(CLOUDFLARE, t + dt.timedelta(seconds=i), f"/p-{i}.html") for i in range(agentscan.CDN_LINES)])
    agentscan.run(s, c)
    assert len(events(c, "real_ip_missing")) == 1
    sent = []
    monkeypatch.setattr(mailer, "_send_event_mail", lambda conn, st, addr, rows, h, srv: sent.append(addr) or "s")
    monkeypatch.setattr(mailer, "recipients", lambda conn, st, srv: [("out@redwood.example", {"*", "server"}),
                                                                     ("mm@redwood.example", {"*", "server"})])
    monkeypatch.setattr(mailer.mailkinds, "for_address", lambda *a: {})
    monkeypatch.setattr(mailer.mailkinds, "wants", lambda k, sev: True)
    mailer.send_events(c, s)
    assert sent == ["mm@redwood.example"]
