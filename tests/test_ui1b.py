"""UI part 1b: drill-downs (threat filters, poll history, check pages, project page, /me, audit filters)."""
import json
import re
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from sentinel import access, auth, hostaudit, importer, insights, servers, threats
from sentinel.db import connect
from tests.test_phase23 import FIXTURES, audit, settings_for
from tests.test_sentinel import csrf, login, member, write_infra_run

ALERTS = json.loads((FIXTURES / "crowdsec-alerts.json").read_text())


def add_alert(c, **repl):
    """Copy the first stored alert with some columns replaced."""
    cols = [r[1] for r in c.execute("PRAGMA table_info(cs_alerts)") if r[1] != "id"]
    sel = ", ".join("?" if col in repl else col for col in cols)
    args = [repl[col] for col in cols if col in repl]
    c.execute(f"INSERT INTO cs_alerts({', '.join(cols)}) SELECT {sel} FROM cs_alerts ORDER BY id LIMIT 1", args)


@pytest.fixture
def web(tmp_path):
    s = settings_for(tmp_path, crowdsec_url="http://cs:8080", crowdsec_password="pw")
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'bob'", (auth.SUPERADMIN_EMAIL,))   # the owner
    auth.create_user(c, "ana", "a-long-enough-password", "viewer", server_ids=(1,))
    access.set_projects(c, c.execute("SELECT id FROM users WHERE username = 'ana'").fetchone()[0], 1, {"*", "server"}, "test")   # roles: all projects and the host, as before
    c.execute("UPDATE users SET email = 'ana@example.com' WHERE username = 'ana'")
    c.execute("INSERT INTO user_scopes(user_id, server_id, scope) SELECT id, 1, 'shop' FROM users WHERE username = 'ana'")
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(2, 'meridian', 'MERIDIAN corp',"
              " '80,443', 1)")
    member(c, "bob", 2)
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    importer.import_run(c, write_infra_run(tmp_path / "in"))
    # the remote server runs a project "secret"
    d = write_infra_run(tmp_path / "in" / "meridian")
    meta = json.loads((d / "meta.json").read_text())
    meta["server"] = "meridian"
    meta["projects"][0]["name"] = "secret"
    for ct in meta["containers"]:
        if ct.get("project") == "shop":
            ct["project"] = "secret"
    (d / "meta.json").write_text(json.dumps(meta))
    importer.import_run(c, d)
    for srv, name in ((None, "staging-host"), (servers.get(c, 2), "meridian-host")):
        out = hostaudit.audit_dir(s, srv)
        out.mkdir(parents=True, exist_ok=True)
        (out / "audit.json").write_text(json.dumps(audit(hostname=name)))
    threats.store(c, ALERTS)
    add_alert(c, uuid="extra-1", ip="198.51.100.77", country="DE", severity="low", label="SSH brute force",
              created_at="2026-11-20T10:00:00+00:00")
    c.commit()
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def alert_ips(page):
    """IPs in the alerts table only (the other cards list IPs too)."""
    part = page.split('id="alerts"', 1)[1].split('id="events"', 1)[0]
    return set(re.findall(r"\d+\.\d+\.\d+\.\d+", part))


# ---------- 1. threats filters ----------
def test_threat_filters_combine_and_show_chips(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/threats?days=90").text
    assert alert_ips(page) >= {"203.0.113.7", "198.51.100.77"}
    assert "label=SSH+brute+force" in page and "country=DE" in page and "day=2026-11-20" in page
    page = tc.get("/threats?days=90&country=DE").text
    assert alert_ips(page) == {"198.51.100.77"} and "Country DE" in page
    page = tc.get("/threats?days=90&label=Magento+admin+brute+force").text
    assert "Magento admin brute force" in page and "198.51.100.77" not in alert_ips(page)
    page = tc.get("/threats?days=90&day=2026-11-23&country=RO&sev=medium").text
    assert alert_ips(page) == {"203.0.113.7"} and "Probing for Magento secrets" in page.split('id="alerts"')[1]
    assert "Day 2026-11-23" in page and "Severity medium" in page and "× clear" not in page.split("chips")[0]
    assert "Clear</a>" in page
    # combined filters with no match
    assert "for this filter" in tc.get("/threats?days=90&day=2026-11-20&country=RO").text


def test_threat_filters_invalid_values_are_ignored(web):
    tc, _ = web
    login(tc, "bob")
    for q in ("day=yesterday", "day=2026-13-45", "sev=critical", "country=" + "X" * 500, "period=abc",
              "label=%00%27%22<script>", "days=-4", "days=9999"):
        r = tc.get("/threats?" + q)
        assert r.status_code in (200, 422), q
        assert "<script>" not in r.text


def test_threat_tiles_link_to_filtered_detail(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/threats").text
    assert "sev=high" in page and 'href="#attackers"' in page and 'href="/s/redwood-staging/access#failed"' in page
    assert 'href="#polls"' in page and 'id="attackers"' in page and 'id="polls"' in page


def test_threats_are_per_server(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/threats?server=meridian&country=RO").text      # the alerts are the local server's
    assert "Threats" in page and "203.0.113.7" not in page and "sent by its probe" in page


def test_remote_alert_on_its_server_pages_only(web):
    """logs-part5: an alert split to meridian shows on meridian's threats, dossier, timeline and dashboard only."""
    tc, s = web
    c = connect(s.db_path)
    now = threats.since_iso(0)
    add_alert(c, uuid="r-1:meridian", ip="192.0.2.99", server_id=2, n_events=3, mixed="redwood-staging",
              events_count=10, severity="high", created_at=now)
    c.commit()
    c.close()
    login(tc, "bob")
    remote = tc.get("/threats?server=meridian").text
    assert "192.0.2.99" in remote and "also 7 from redwood-staging" in remote
    local = tc.get("/threats?server=redwood-staging").text
    assert "/s/redwood-staging/ip/192.0.2.99" not in local and "also 7" not in local
    assert "192.0.2.99" in tc.get("/ip/192.0.2.99?server=meridian").text
    assert "1 CrowdSec alert(s) on" in tc.get("/timeline?server=meridian").text
    local_dossier = tc.get("/ip/192.0.2.99?server=redwood-staging").text
    assert "r-1" not in local_dossier and "also 7" not in local_dossier


# ---------- 3. poll history + update now ----------
def test_poll_history_and_update_now(web, monkeypatch):
    tc, s = web
    calls = []

    class FakeLapi:
        def __init__(self, settings, client=None, timeout=15):
            self.timeout = timeout

        def alerts(self, since):
            calls.append(self.timeout)
            return []

    monkeypatch.setattr(threats, "Lapi", FakeLapi)
    c = connect(s.db_path)
    threats.poll_logged(c, Quiet(), "watch")               # the watcher polled a moment ago
    c.close()
    login(tc, "bob")
    page = tc.get("/threats").text
    assert "Update now" in page and "disabled" not in page.split('action="/s/redwood-staging/threats/poll"')[1][:400]
    r = tc.post("/threats/poll", data={"csrf": csrf(page)}, follow_redirects=False)
    assert r.status_code == 303 and calls == [5]            # the request-thread poll uses the short timeout
    page = tc.get("/threats").text
    assert "CrowdSec polled: 0 new event(s)." in page
    assert "disabled" in page.split('action="/s/redwood-staging/threats/poll"')[1][:400]
    r = tc.post("/threats/poll", data={"csrf": csrf(page)}, follow_redirects=True)  # within a minute
    assert len(calls) == 1 and "try again" in r.text
    assert tc.post("/threats/poll", data={"csrf": "wrong"}).status_code == 400
    c = connect(s.db_path)
    assert [p["manual"] for p in threats.poll_history(c)] == [True, False]
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'crowdsec poll'").fetchone()[0] == 1
    c.close()


def test_poll_history_records_failures_and_caps(tmp_path):
    c = connect(tmp_path / "t.db")

    class Boom:
        def alerts(self, since):
            raise RuntimeError("down")

    for _ in range(threats.POLL_HISTORY + 3):
        entry = threats.poll_logged(c, Boom(), "watch")
    assert entry["ok"] is False and "down" in entry["error"]
    hist = threats.poll_history(c)
    assert len(hist) == threats.POLL_HISTORY and hist[0]["by"] == "watch"   # every failure is kept
    assert threats.poll_wait(c) == 0                                        # watcher polls never block


class Quiet:
    def __init__(self, found=()):
        self.found = list(found)

    def alerts(self, since):
        return self.found


def test_routine_watcher_polls_are_not_logged(tmp_path):
    c = connect(tmp_path / "t.db")
    for _ in range(5):
        threats.poll_logged(c, Quiet(), "watch")
    assert len(threats.poll_history(c)) == 1             # the first one, then "same result" is skipped
    threats.poll_logged(c, Quiet(ALERTS), "watch")       # a different result is kept
    threats.poll_logged(c, Quiet(), "watch")             # and so is going back to 0
    threats.poll_logged(c, Quiet(), "watch")
    assert [p["n"] for p in threats.poll_history(c)] == [0, 2, 0]
    threats.poll_logged(c, Quiet(), "bob", manual=True)
    threats.poll_logged(c, Quiet(), "watch")
    h = threats.poll_history(c)
    assert h[0]["by"] == "bob" and h[0]["manual"] and len(h) == 4
    assert 50 < threats.poll_wait(c) <= threats.POLL_MIN_GAP


def test_poll_wait_counts_manual_polls_only_and_is_clamped(tmp_path):
    import datetime as dt
    c = connect(tmp_path / "t.db")
    now = dt.datetime.now(dt.timezone.utc)
    iso = lambda d: d.isoformat(timespec="seconds")
    hist = [{"ts": iso(now - dt.timedelta(seconds=10)), "ok": True, "n": 0, "by": "watch", "manual": False}]
    threats.kv_set(c, "crowdsec_polls", json.dumps(hist))
    assert threats.poll_wait(c) == 0                      # a watcher poll 10 s ago does not block Update now
    hist.insert(0, {"ts": iso(now + dt.timedelta(hours=3)), "ok": True, "n": 0, "by": "bob", "manual": True})
    threats.kv_set(c, "crowdsec_polls", json.dumps(hist))
    assert threats.poll_wait(c) == 0                      # clock skew (future ts): never locks the button


def test_poll_needs_admin_and_config(web, tmp_path):
    tc, _ = web
    login(tc, "ana")
    page = tc.get("/threats").text
    assert 'action="/threats/poll"' not in page
    assert tc.post("/threats/poll", data={"csrf": csrf(page)}).status_code == 403
    # not configured: no button, 404
    (tmp_path / "other").mkdir()
    s2 = settings_for(tmp_path / "other")
    c = connect(s2.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.close()
    from sentinel.web import create_app
    tc2 = TestClient(create_app(s2))
    login(tc2)
    page = tc2.get("/threats").text
    assert "Update now" not in page
    assert tc2.post("/threats/poll", data={"csrf": csrf(page)}).status_code == 404


def test_poll_error_text_is_for_admins_only(web):
    tc, s = web

    class Boom:
        def alerts(self, since):
            raise RuntimeError("lapi-detail-xyz")

    c = connect(s.db_path)
    threats.poll_logged(c, Boom(), "watch")
    c.close()
    login(tc, "ana")
    page = tc.get("/threats").text
    assert "Last CrowdSec poll failed." in page and "failed</span>" in page and "lapi-detail-xyz" not in page
    tc.cookies.clear()
    login(tc, "bob")
    assert tc.get("/threats").text.count("lapi-detail-xyz") == 2   # the notice and the history row


# ---------- 4/5. tiles and check pages ----------
def test_access_and_host_link_tiles_and_checks(web):
    tc, s = web
    login(tc, "ana")
    acc = tc.get("/access").text
    host = tc.get("/host").text
    assert 'href="#keys"' in acc and 'href="#failed"' in acc and 'id="failed"' in acc
    assert 'href="#certs"' in host and 'id="certs"' in host
    keys = re.findall(r'href="/s/redwood-staging/check/([^"]+)"', acc + host)
    assert keys
    for k in set(keys):
        r = tc.get(f"/check/{k}")
        assert r.status_code == 200, k
        assert "What is checked" in r.text and "Evidence" in r.text
    ssh = next(k for k in keys if k.startswith("ssh-"))
    page = tc.get(f"/check/{ssh}").text
    assert "passwordauthentication" in page.lower()
    # ui-redesign A9: an SSH check belongs to Access; crumbs and the back link go there, under /s/<slug>/
    page = tc.get(f"/s/redwood-staging/check/{ssh}").text
    assert '<a class="backlink" href="/s/redwood-staging/access">' in page and "Access</a>" in page
    assert not re.search(r'href="/(host|access)[#"]', page)
    assert tc.get("/check/nope-not-a-check").status_code == 404
    assert tc.get("/check/" + "x" * 3000).status_code == 404


def keyed(cs):
    return {c["key"]: c for c in cs if c["key"]}


def test_check_keys_are_stable_and_unique(web):
    _, s = web
    a, b = hostaudit.checks(audit(), s), hostaudit.checks(audit(), s)
    assert [c["key"] for c in a] == [c["key"] for c in b]
    assert all(c["key"] for c in a) and len({c["key"] for c in a}) == len(a)
    # numbers in the title do not change the key
    more = audit(sudo={"rules": [{"file": "/x", "rule": "a", "nopasswd": True}] * 3, "groups": {}})
    assert keyed(a)["sudo-nopasswd"]["title"] != keyed(hostaudit.checks(more, s))["sudo-nopasswd"]["title"]
    # a state flip keeps the key: the same link shows the check, now bad
    bad = keyed(hostaudit.checks(audit(sshd={"passwordauthentication": "yes"}), s))
    assert keyed(a)["ssh-passwords"]["level"] == "good" and bad["ssh-passwords"]["level"] == "bad"
    ports = keyed(hostaudit.checks(audit(listeners=[{"proto": "tcp", "addr": "0.0.0.0", "port": 9999,
                                                     "public": True, "process": ""}]), s))
    assert keyed(a)["ports-public"]["level"] == "good" and ports["ports-public"]["level"] == "bad"


def test_two_cert_warnings_never_swap(web):
    tc, s = web
    import datetime as dt
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=5)).isoformat()
    two = [{"cn": "a.example.com", "expires": exp, "days_left": 5}, {"cn": "b.example.com", "expires": exp, "days_left": 7}]
    ks = keyed(hostaudit.checks(audit(certs=two), s))
    assert "a.example.com" in ks["certs-a.example.com"]["title"] and "b.example.com" in ks["certs-b.example.com"]["title"]
    # a is renewed: its old link must not show b
    ks = keyed(hostaudit.checks(audit(certs=two[1:]), s))
    assert "certs-a.example.com" not in ks and "b.example.com" in ks["certs-b.example.com"]["title"]
    out = hostaudit.audit_dir(s, None)
    (out / "audit.json").write_text(json.dumps(audit(certs=two[1:])))
    hostaudit._cache.clear()
    login(tc, "bob")
    assert tc.get("/check/certs-a.example.com").status_code == 404
    assert "b.example.com" in tc.get("/check/certs-b.example.com").text
    # two checks with the same key (same Match line twice): ambiguous, so no link at all
    m = {"match": "Address 192.0.2.1", "file": "/x", "settings": {"passwordauthentication": "yes"}}
    cs = hostaudit.checks(audit(sshd={"passwordauthentication": "no", "match": [m, dict(m, file="/y")]}), s)
    assert [c["key"] for c in cs if "Match" in c["title"]] == ["", ""]


def test_check_page_follows_server_scope(web):
    tc, s = web
    login(tc, "bob")
    key = re.findall(r'href="/s/meridian/check/([^"]+)"', tc.get("/host?server=meridian").text)[0]
    assert tc.get(f"/check/{key}").status_code == 200
    assert "meridian" in tc.get(f"/check/{key}").text.lower()


def test_host_cert_links_to_project(web):
    tc, _ = web
    login(tc, "bob")
    host = tc.get("/host").text
    assert 'href="/s/redwood-staging/project/shop"' in host


# ---------- 6. project page ----------
def test_project_page(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/project/shop").text
    assert "Project · " in page and "/var/www/docker/shop" in page
    assert "shop-php" in tc.get("/project/shop/containers").text and "shop.example.com" in page
    assert "/findings?area=shop&amp;p=1" in page
    sites = tc.get("/project/shop/sites").text
    assert "Certificates" in sites and "Days left" in sites        # cert of shop.example.com
    assert "ana" in tc.get("/project/shop/people").text.split("Mails go to")[1][:400]   # ana is mailed about shop
    for path in ("/areas", "/targets", "/map"):
        assert 'href="/project/shop"' in tc.get(path).text or "/project/shop" in tc.get(path).text, path
    assert tc.get("/project/secret").status_code == 404           # lives on meridian only
    assert tc.get("/project/secret?server=meridian").status_code == 200
    assert tc.get("/project/%3Cscript%3E").status_code == 404


def test_project_page_leaves_out_accepted_risks(web):
    from sentinel import accepted
    tc, s = web
    login(tc, "bob")
    c = connect(s.db_path)
    snap = insights.snapshot(c, 1)
    tids = snap.areas_by_key["shop"]["tids"]
    vid = c.execute(f"SELECT vuln_id FROM v_findings WHERE server_id = 1 AND priority <= 3 AND target_id IN"
                    f" ({','.join('?' * len(tids))}) ORDER BY priority LIMIT 1", tids).fetchone()[0]
    page = tc.get("/project/shop/vulns").text
    assert f"/vuln/{vid}" in page and "accepted</a> not counted" not in page
    accepted.accept(c, 1, vid, None, "not reachable", "", "bob")
    c.close()
    page = tc.get("/project/shop/vulns").text
    assert f'href="/vuln/{vid}"' not in page
    assert "/findings?area=shop&amp;p=4&amp;acc=1" in page and "accepted</a> not counted" in page

def test_project_page_viewer_cannot_reach_other_server(web):
    tc, _ = web
    login(tc, "ana")
    assert tc.get("/project/secret?server=meridian").status_code == 404
    assert tc.get("/areas/secret?server=meridian").status_code == 404
    page = tc.get("/project/shop/people").text
    assert "SENTINEL_MAIL_TO" not in page
    mails = page.split("Mails go to")[1][:400]
    assert "you" in mails and "bob" not in mails and "ana" not in mails   # no other usernames for viewers


# ---------- 7. my page ----------
def test_me_page(web):
    tc, s = web
    login(tc, "ana")
    page = tc.get("/").text
    assert 'href="/me"' in page
    me = tc.get("/me")
    assert me.status_code == 200 and "ana@example.com" in me.text and "shop" in me.text
    assert "Reset access" not in me.text and 'action="/admin/' not in me.text
    c = connect(s.db_path)
    row = c.execute("SELECT * FROM users WHERE username = 'ana'").fetchone()
    c.close()
    for col in ("password_hash", "totp_secret"):
        if col in row.keys() and row[col]:
            assert row[col] not in me.text, col
    assert tc.get("/admin/users").status_code == 403
    tc2 = TestClient(tc.app)
    login(tc2, "bob")
    r = tc2.get("/me", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/admin/users/")


# ---------- 8. audit filters ----------
def test_audit_log_filters(web):
    tc, s = web
    c = connect(s.db_path)
    from sentinel.db import audit as log
    log(c, "ana", "192.0.2.5", "login", "")
    log(c, "bob", "192.0.2.9", "key removed", "SHA256:x")
    c.close()
    login(tc, "bob")
    page = tc.get("/audit").text
    assert "user=ana" in page and "ip=192.0.2.9" in page and "action=key+removed" in page
    page = tc.get("/audit?user=ana").text
    assert "192.0.2.5" in page and "192.0.2.9" not in page and "User ana" in page
    page = tc.get("/audit?ip=192.0.2.9&action=key+removed").text
    assert "SHA256:x" in page and "192.0.2.5" not in page and "Clear all</a>" in page
    assert "Nothing for this filter" in tc.get("/audit?user=ana&ip=192.0.2.9").text
    assert tc.get("/audit?user=" + "x" * 5000).status_code == 200
    login(tc, "ana")
    page = tc.get("/audit?user=bob")             # roles: a viewer reads only his own rows
    assert page.status_code == 200 and "192.0.2.9" not in page.text


# ---------- XSS through CrowdSec data ----------
def test_hostile_crowdsec_data_is_escaped(web):
    tc, s = web
    evil = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
    c = connect(s.db_path)
    add_alert(c, uuid="evil-1", ip=evil[:40], country=evil, label=evil, scenario=evil, severity="high",
              created_at="2026-11-22T10:00:00+00:00")
    c.commit()
    c.close()
    login(tc, "bob")
    for q in ("/threats?days=90", "/threats?days=90&label=" + quote(evil) + "&country=" + quote(evil)
              + "&ip=" + quote(evil[:40]) + "&q=" + quote(evil), "/threats?days=90&sev=high&period=1"):
        r = tc.get(q)
        assert r.status_code == 200, q
        assert "<script>alert" not in r.text and "<img src=x" not in r.text, q
        assert "&lt;script&gt;" in r.text, q
