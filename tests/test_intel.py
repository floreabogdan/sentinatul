"""Threat intel lists (sentinel/intel.py): every feed format from fixtures (no network), lookup, guard."""
import shutil
from pathlib import Path

import pytest

from sentinel import feeds, intel
from sentinel.db import connect

FIX = Path(__file__).parent / "fixtures" / "intel"


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "t.db")
    yield c
    c.close()


def load(conn, folder: Path, only=None) -> dict:
    """Run every intel feed offline over the fixtures (feeds.fetch with client=None re-parses the raw file)."""
    folder.mkdir(exist_ok=True)
    out = {}
    for f in intel.feeds():
        if only and f.name not in only:
            continue
        if not (folder / f.file).exists():
            shutil.copy(FIX / f.file, folder / f.file)
        out[f.name] = feeds.fetch(conn, f, folder, None, force=True)
    return out


def labels(conn, ip):
    return [h.label for h in intel.lookup(conn, ip)]


def test_every_feed_format_parses(conn, tmp_path):
    res = load(conn, tmp_path / "f")
    assert {k: v.get("rows") for k, v in res.items()} == {
        "intel-ipsum": 6,              # 3+ lists only: the 1 and 2 rows are dropped
        "intel-drop-v4": 4,            # 203.0.113.128/25 folds into 203.0.113.0/24, metadata line skipped
        "intel-drop-v6": 3, "intel-feodo": 3, "intel-tor": 4, "intel-scanner": 5,
        "intel-mining": 4,             # ip:port rows; the pool domain is skipped
        "intel-googlebot": 3, "intel-bingbot": 2, "intel-stripe-api": 3, "intel-stripe-webhooks": 3,
        "intel-webshells": 3,          # domain rows skipped
        "intel-sslbl": 2,              # certificate SHA1s, lower-cased; the junk row skipped
        "intel-cloudflare-v4": 3, "intel-cloudflare-v6": 2}


def test_lookup_ranges_scores_and_ipv6(conn, tmp_path):
    load(conn, tmp_path / "f")
    assert labels(conn, "3.129.187.38") == ["IPsum 9"]
    assert labels(conn, "1.1.220.166") == ["IPsum 3"]
    assert not intel.lookup(conn, "1.1.220.166")[0].high and intel.lookup(conn, "198.51.100.7")[0].high
    assert labels(conn, "203.0.113.200") == ["DROP"]                 # inside the folded /24
    assert intel.lookup(conn, "203.0.113.200")[0].note == "SBL000001"
    assert labels(conn, "2001:db8:bad:1::5") == ["DROP"]
    assert labels(conn, "203.0.114.1") == [] and labels(conn, "not an ip") == []
    assert labels(conn, "192.0.2.66") == ["Feodo C2"]
    assert set(labels(conn, "192.0.2.9")) == {"Tor exit"}
    assert labels(conn, "192.0.2.10") == ["mass scanner"]
    assert intel.lookup(conn, "192.0.2.10")[0].note == "scanner.example.net"
    assert labels(conn, "192.0.2.77") == ["crypto mining"]
    assert labels(conn, "192.178.4.5") == ["Googlebot"] and labels(conn, "157.55.39.9") == ["Bingbot"]
    assert labels(conn, "3.18.12.63") == ["Stripe"]
    assert intel.good(conn, "157.55.39.9").label == "Bingbot" and intel.good(conn, "192.0.2.66") is None
    assert labels(conn, "172.71.131.170") == [] and intel.cdn(conn, "172.71.131.170").label == "Cloudflare"
    assert intel.cdn(conn, "2606:4700::1").label == "Cloudflare" and intel.cdn(conn, "192.0.2.66") is None


def test_direction_aware_wording_and_alarms(conn, tmp_path):
    load(conn, tmp_path / "f")
    feodo, tor, scan = (intel.lookup(conn, ip)[0] for ip in ("192.0.2.66", "192.0.2.9", "192.0.2.10"))
    ipsum = intel.lookup(conn, "1.1.220.166")[0]
    assert feodo.says("out").startswith("connects to a botnet command and control server")
    assert tor.says("in") == "is a Tor exit node"
    assert intel.alarming([feodo, tor, scan, ipsum], "out") == [feodo]
    assert intel.alarming([tor, scan, ipsum, intel.lookup(conn, "3.18.12.63")[0]], "in") == [tor, scan, ipsum]
    assert intel.alarming(intel.lookup(conn, "192.0.2.77"), "in") == []     # mining pools are outbound news


def test_host_of_and_webshell_match(conn, tmp_path):
    assert intel.host_of("1.2.3.4:443") == "1.2.3.4" and intel.host_of("[2001:db8::1]:22") == "2001:db8::1"
    assert intel.host_of("2001:db8::1:443", with_port=True) == "2001:db8::1" and intel.host_of("x.y") is None
    load(conn, tmp_path / "f", {"intel-webshells"})
    names = intel.webshell_paths(conn)
    assert intel.webshell_match("/wp-content/uploads/WSO.php?x=1", names) == "/wso.php"
    assert intel.webshell_match("/webshell/shell.php", names) == "/webshell/shell.php"
    assert intel.webshell_match("/shell.php", names) is None and intel.webshell_match("/xwso.php", names) is None


def test_refresh_keeps_first_seen_and_guard_refuses_a_truncated_list(conn, tmp_path):
    folder = tmp_path / "f"
    load(conn, folder, {"intel-tor"})
    conn.execute("UPDATE intel_nets SET first_seen = '2026-01-01T00:00:00+00:00'")
    (folder / "tor-exits.txt").write_text("192.0.2.9\n192.0.2.11\n")      # 4 rows -> 2: tiny list, accepted
    load(conn, folder, {"intel-tor"})
    seen = dict(conn.execute("SELECT net, first_seen FROM intel_nets").fetchall())
    assert set(seen) == {"192.0.2.9/32", "192.0.2.11/32"}
    assert seen["192.0.2.9/32"] == "2026-01-01T00:00:00+00:00" < seen["192.0.2.11/32"]
    (folder / "tor-exits.txt").write_text("")
    assert "refused: 0 rows" in load(conn, folder, {"intel-tor"})["intel-tor"]["error"]
    assert labels(conn, "192.0.2.9") == ["Tor exit"]                      # old rows kept


def test_never_ban_good_bots_and_payment_gateways(conn, tmp_path):
    import ipaddress
    from sentinel import actions
    from sentinel.config import Settings
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    load(conn, tmp_path / "f", {"intel-googlebot", "intel-bingbot", "intel-stripe-webhooks"})
    why = actions.protected(s, ipaddress.ip_network("192.178.4.5"), None, conn)
    assert why.startswith("known good bot / payment gateway (Googlebot")
    assert "Stripe" in actions.protected(s, ipaddress.ip_network("3.18.12.63"), None, conn)
    assert "Bingbot" in actions.protected(s, ipaddress.ip_network("157.55.0.0/16"), None, conn)   # overlaps
    assert actions.protected(s, ipaddress.ip_network("157.56.0.0/16"), None, conn) is None
    assert actions.protected(s, ipaddress.ip_network("192.178.4.5"), None) is None               # no conn
    with pytest.raises(actions.ActionError, match="known good bot / payment gateway"):
        actions.validate(conn, s, "ban_ip", {"ip": "157.55.39.9", "hours": 24})


def events(conn, kind=None):
    return [dict(r) for r in conn.execute("SELECT * FROM events WHERE source = 'intel'"
                                          + (" AND kind = ?" if kind else "") + " ORDER BY id",
                                          (kind,) if kind else ()).fetchall()]


def test_observe_counts_and_reports_each_list_once(conn, tmp_path):
    load(conn, tmp_path / "f", {"intel-tor", "intel-feodo", "intel-scanner"})
    assert [h.label for h in intel.observe(conn, 1, "192.0.2.9", "ssh-login", "2026-11-20T10:00:00+00:00")] == ["Tor exit"]
    assert intel.observe(conn, 1, "192.0.2.9", "ssh-login", "2026-11-21T10:00:00+00:00") == []    # told already
    intel.observe(conn, 1, "192.0.2.9", "ssh-login", "2026-11-21T10:00:00+00:00")                 # same sighting
    r = conn.execute("SELECT count, first_seen, last_seen, listed FROM observed").fetchone()
    assert tuple(r) == (2, "2026-11-20T10:00:00+00:00", "2026-11-21T10:00:00+00:00", "tor")
    assert intel.observe(conn, 1, "192.0.2.10", "outbound") == []          # scanner: inbound news only
    assert [h.list for h in intel.observe(conn, 1, "192.0.2.66:443", "outbound")] == ["feodo"]
    assert intel.observe(conn, 1, "192.0.2.66", "alert") == []             # an attacker: label only
    assert conn.execute("SELECT value FROM observed WHERE source = 'outbound' ORDER BY value").fetchall()[1][0] \
        == "192.0.2.66"


def test_retro_match_raises_one_event_per_sighting_when_a_list_adds_an_ip(conn, tmp_path):
    folder = tmp_path / "f"
    load(conn, folder, {"intel-tor"})
    import datetime as dt
    recent = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)).isoformat(timespec="seconds")
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=120)).isoformat(timespec="seconds")
    intel.observe(conn, 1, "198.51.100.20", "login", recent)
    intel.observe(conn, 1, "198.51.100.21", "login", old)                  # outside the 90 days
    intel.observe(conn, 1, "198.51.100.22", "failed", recent)              # attackers: label only
    intel.observe(conn, 1, "198.51.100.23", "outbound", recent)
    conn.commit()
    (folder / "tor-exits.txt").write_text("192.0.2.9\n198.51.100.20\n198.51.100.21\n198.51.100.22\n198.51.100.23\n")
    (folder / "feodo.json").write_text('[{"ip_address": "198.51.100.23", "malware": "Emotet"}]')
    load(conn, folder, {"intel-tor", "intel-feodo"})
    assert intel.retro_match(conn) == 2
    ev, name = events(conn, "intel_retro"), conn.execute("SELECT name FROM servers WHERE id = 1").fetchone()[0]
    assert [e["title"] for e in ev] == [                                 # outbound Tor: not news
        f"IP 198.51.100.20 seen on {name} on {recent[:10]} is now listed as Tor exit",
        f"IP 198.51.100.23 seen on {name} on {recent[:10]} is now listed as Feodo C2"]
    assert ev[1]["detail"].startswith("outbound connection: 198.51.100.23 connects to a botnet")
    assert ev[0]["severity"] == "high" and ev[0]["ref"] == "/ip/198.51.100.20"
    assert intel.retro_match(conn) == 0                                   # once
    intel.observe(conn, 1, "198.51.100.24", "login", "2025-01-01T00:00:00+00:00")
    intel.retro_match(conn)
    assert not conn.execute("SELECT 1 FROM observed WHERE value = '198.51.100.24'").fetchone()   # forgotten


def test_refresh_runs_the_retro_match_when_a_list_changed(conn, tmp_path):
    from tests.test_feeds import settings_for
    s = settings_for(tmp_path)
    folder = feeds.feeds_dir(s)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tor-exits.txt").write_text("198.51.100.30\n")
    intel.observe(conn, 1, "198.51.100.30", "ssh-login")
    conn.commit()
    out = feeds.refresh(conn, s, offline=True, feeds=[f for f in intel.feeds() if f.name == "intel-tor"])
    assert {"intel_retro": 1} in out and len(events(conn, "intel_retro")) == 1


def test_ssh_login_from_tor_after_the_baseline_is_a_high_event(conn, tmp_path):
    from sentinel import hostaudit
    from sentinel.config import Settings
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    load(conn, tmp_path / "f", {"intel-tor", "intel-ipsum"})
    login = lambda ip, ts: {"user": "dev", "ip": ip, "ts": ts, "method": "publickey"}
    base = {"collected_at": "a", "logins": {"accepted": [login("192.0.2.9", "2026-11-20T10:00:00+00:00")],
                                            "failed": {"top_ips_7d": [["3.129.187.38", 40]]}}}
    hostaudit.ingest(conn, base, s)
    assert events(conn) == []                                  # baseline: recorded, told by the next retro match
    nxt = {"collected_at": "b", "logins": {"accepted": [login("192.0.2.9", "2026-11-20T10:00:00+00:00"),
                                                        login("198.51.100.7", "2026-11-26T09:00:00+00:00"),
                                                        login("203.0.113.5", "2026-11-26T09:05:00+00:00")]}}
    hostaudit.ingest(conn, nxt, s)
    ev = events(conn)
    assert [(e["kind"], e["severity"], e["title"]) for e in ev] == [
        ("intel_ssh_login", "high", "dev logged in over SSH from 198.51.100.7, listed as IPsum 5")]
    assert ev[0]["ref"] == "/ip/198.51.100.7" and "is on 5 public blocklists" in ev[0]["detail"]
    assert intel.retro_match(conn) == 1                        # the baseline Tor login, once
    assert conn.execute("SELECT source FROM observed WHERE value = '3.129.187.38'").fetchone()[0] == "failed"


def test_sentinel_signin_from_a_listed_ip(conn, tmp_path):
    load(conn, tmp_path / "f", {"intel-tor"})
    assert intel.signin(conn, "alix", "192.0.2.9") == 1
    assert intel.signin(conn, "alix", "192.0.2.9") == 0       # once per IP and list
    assert intel.signin(conn, "alix", "198.51.100.99") == 0
    assert events(conn)[0]["title"] == "alix signed in to Sentinel from 192.0.2.9, listed as Tor exit"


def test_outbound_to_c2_from_netstat_and_container_sockets(conn, tmp_path, monkeypatch):
    load(conn, tmp_path / "f", {"intel-feodo", "intel-mining", "intel-ipsum", "intel-drop-v6"})
    srv = {"id": 1, "name": "web-1"}
    net = lambda path, rule="network-unusual-outbound": {"area": "network", "rule": rule, "path": path,
                                                         "detail": "outbound to port 443, user www, process php"}
    findings = [net("192.0.2.66:443"), net("3.129.187.38:22", "network-outbound-known-port"),
                net("2001:db8:bad::9:443"), {"area": "webroot", "rule": "x", "path": "192.0.2.66:1"}]
    containers = [{"name": "shop", "sockets": [{"remote": "192.0.2.77:3333", "process": "xmrig"}]},
                  {"name": "api", "remote": ["192.0.2.66:8080"]}, "junk", {"name": "x", "remote": "notalist"}]
    monkeypatch.setattr(intel, "_public", lambda ip: True)     # documentation ranges stand in for real ones
    assert intel.outbound(conn, srv, findings, containers) == 3
    t = [e["title"] for e in events(conn, "intel_outbound")]
    assert t == ["web-1 connects to 192.0.2.66:443, listed as Feodo C2",
                 "web-1 connects to 2001:db8:bad::9:443, listed as DROP",
                 "web-1 connects to 192.0.2.77:3333, listed as crypto mining"]           # IPsum outbound: label only
    assert "container shop, process xmrig" in events(conn, "intel_outbound")[2]["detail"]
    assert intel.outbound(conn, srv, findings, containers) == 0                         # told once


def test_webshell_answered_2xx_in_shipped_logs_is_critical(conn, tmp_path):
    load(conn, tmp_path / "f", {"intel-webshells"})
    srv = {"id": 1, "name": "web-1"}
    line = lambda ip, path, st: f'{ip} - - [26/Nov/2026:10:00:00 +0000] "GET {path} HTTP/1.1" {st} 512 "-" "x"'
    lines = [line("198.51.100.1", "/wp-content/uploads/wso.php?cmd=id", 200),
             line("198.51.100.2", "/webshell/shell.php", 404),                        # probing only
             line("198.51.100.3", "/index.php", 200)]
    assert intel.webshells(conn, srv, [("/var/log/nginx/access.log", lines)]) == 1
    e = events(conn, "intel_webshell")[0]
    assert (e["severity"], e["title"]) == ("critical", "Web shell /wp-content/uploads/wso.php answered 200 on web-1")
    assert e["ref"] == "/ip/198.51.100.1"
    assert intel.webshells(conn, srv, [("a.log", lines)]) == 0                         # once per path
    catch_all = [line("198.51.100.9", f"/{n}", 200) for n in ("wso.php", "webshell/shell.php",
                                                              "aspnet_client/0q1iS7mn.aspx", "a/wso.php", "b/wso.php")]
    assert intel.webshells(conn, srv, [("a.log", catch_all)]) == 1
    assert events(conn, "intel_webshell_catchall")[0]["severity"] == "high"


def test_critical_events_are_mailed_like_high_ones_and_reach_today(conn, tmp_path):
    from sentinel import mailkinds, today
    assert mailkinds.wants({"high": "on", "medium": "off"}, "critical")
    from sentinel.hostaudit import add_event
    add_event(conn, "intel", "intel_webshell", "critical", "Web shell /wso.php answered 200 on web-1", ref="/ip/1.2.3.4")
    add_event(conn, "intel", "intel_retro", "medium", "quiet")
    srv = dict(conn.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    items = today.intel_items(conn, srv, "web-1")
    assert [(i["title"], i["why"]) for i in items] == [("Web shell /wso.php answered 200 on web-1", "web shell")]
    assert items[0]["url"].endswith("/ip/1.2.3.4")


def test_dossier_chips_fleet_table_and_lookup_respect_client_scope(tmp_path):
    from tests.roles_fixture import as_user, make_client, roles_app
    app, s, c = roles_app(tmp_path)
    from sentinel import access
    make_client(c, "out")                                       # external client, viewer on meridian only,
    access.set_projects(c, c.execute("SELECT id FROM users WHERE username = 'out'").fetchone()[0], 2,
                        {"*", access.HOST}, "test")             # with the host pages there
    load(c, tmp_path / "f", {"intel-tor"})
    intel.observe(c, 1, "192.0.2.9", "ssh-login", "2026-11-20T10:00:00+00:00")
    intel.observe(c, 2, "192.0.2.9", "alert", "2026-11-21T10:00:00+00:00")
    c.commit()
    own = as_user(app, "own")
    r = own.get("/s/redwood-staging/ip/192.0.2.9")
    assert r.status_code == 200 and 'title="is a Tor exit node">Tor exit</span>' in r.text
    fleet = r.text.split('data-test="ip-fleet"')[1].split("</section>")[0]
    assert "SSH login" in fleet and "MERIDIAN corp" in fleet and "attack" in fleet
    import datetime as dt
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id) VALUES('u1', ?,"
              " 'crowdsecurity/ssh-bf', 'SSH brute force', 'high', '192.0.2.9', 1)",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    c.commit()
    assert 'data-test="intel" title="is a Tor exit node"' in own.get("/s/redwood-staging/threats").text
    r = own.get("/s/redwood-staging/ip", params={"q": " 192.0.2.9 "}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/redwood-staging/ip/192.0.2.9"
    assert "is not an IP address" in own.get("/s/redwood-staging/ip", params={"q": "nope"}).text
    out = as_user(app, "out")
    r = out.get("/s/meridian/ip/192.0.2.9")
    assert r.status_code == 200 and "Tor exit" in r.text
    fleet = r.text.split('data-test="ip-fleet"')[1].split("</section>")[0]
    assert "MERIDIAN corp" in fleet and "SSH login" not in fleet and "redwood-staging" not in r.text.lower()
    assert out.get("/s/redwood-staging/ip/192.0.2.9").status_code in (403, 404)
