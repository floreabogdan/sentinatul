"""/fleet and /timeline: read-only pages, server scope and roles."""
import datetime as dt
import re

from fastapi.testclient import TestClient

from sentinel import access, accepted, auth, fleet, hostaudit, insights, servers, timeline
from sentinel.db import audit, connect
from tests.test_phase23 import settings_for
from tests.test_servers_web import web  # noqa: F401  (fixture)
from tests.test_sentinel import login


def ago(**kw):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(**kw)).isoformat(timespec="seconds")


def server_rows(page):
    """Slugs in the order the fleet table lists them."""
    main = page.split("<main", 1)[-1]                         # not the side menu
    return list(dict.fromkeys(re.findall(r'href="/s/([\w-]+)/"', main)))


def alert(c, uuid, created_at, sev="medium", ip="203.0.113.9"):
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, severity, ip) VALUES(?, ?, 'x/ssh-bf', ?, ?)",
              (uuid, created_at, sev, ip))


# ---------- fleet ----------

def test_fleet_admin_sees_all_worst_first(web):
    tc, s = web
    login(tc, "bob")
    r = tc.get("/fleet")
    assert r.status_code == 200
    assert set(server_rows(r.text)) == {"redwood-staging", "meridian"}
    assert '>← Fleet</a>' not in r.text and 'data-nav="fleet"' in r.text    # v2: Fleet sits in the home menu
    assert " style=" not in r.text and "<script>" not in r.text
    # one more P1 on meridian makes it the worst server
    c = connect(s.db_path)
    vis = servers.visible(c, c.execute("SELECT * FROM users WHERE username='bob'").fetchone())
    rows = fleet.rows(c, s, vis, {v["id"]: access.FULL for v in vis})
    assert [x["p1"] for x in rows] == sorted([x["p1"] for x in rows], reverse=True)
    snap = {x["s"]["slug"]: x for x in rows}
    assert snap["meridian"]["p1"] == insights.snapshot(c, 2).total.counts[1]
    assert snap["meridian"]["targets"] == 1 and snap["meridian"]["kind"].endswith("probe")
    assert snap["redwood-staging"]["kind"] == "local collector"
    c.close()


def test_fleet_order_follows_open_p1(web):
    tc, s = web
    c = connect(s.db_path)
    # accept the local P1 risk: the dashboard no longer counts it, so meridian is now the worst server
    accepted.accept(c, 1, "CVE-2026-1111", None, "test", (dt.date.today() + dt.timedelta(days=30)).isoformat(), "bob")
    insights._cache.clear()
    c.close()
    login(tc, "bob")
    assert server_rows(tc.get("/fleet").text) == ["meridian", "redwood-staging"]


def test_fleet_viewer_sees_only_local(web):
    tc, _ = web
    login(tc, "ana")
    r = tc.get("/fleet")                  # v2: Fleet is a page of its own, even with one server
    assert r.status_code == 200
    assert "meridian" not in r.text and "MERIDIAN corp" not in r.text


def test_fleet_stale_marks(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("UPDATE servers SET last_upload_at = ?, last_poll_at = ?, actions = '[\"ssh_key_add\"]'"
              " WHERE id = 2", (ago(hours=5), ago(hours=1)))
    c.commit()
    rows = {x["s"]["slug"]: x for x in fleet.rows(c, s, [servers.get(c, 1), servers.get(c, 2)], {1: access.FULL, 2: access.FULL})}
    c.close()
    assert rows["meridian"]["fresh"]["upload"]["stale"] and rows["meridian"]["fresh"]["poll"]["stale"]
    assert not rows["redwood-staging"]["fresh"]["upload"]["applies"]
    login(tc, "bob")
    page = tc.get("/fleet").text                                  # ui-redesign: the card's health says what is stale
    assert 'class="dot warn"' in page and re.search(r"stale: (scan, )?upload, poll<", page)


def test_fleet_escapes_names(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("UPDATE servers SET name = '<b>evil</b>' WHERE id = 2")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/fleet").text
    assert "<b>evil</b>" not in page and "&lt;b&gt;evil&lt;/b&gt;" in page


# ---------- timeline ----------

def test_timeline_merges_sources(web):
    tc, s = web
    c = connect(s.db_path)
    hostaudit.add_event(c, "host", "port", "high", "New public port 5432", ref="/host")
    c.commit()
    audit(c, "bob", "127.0.0.1", "server changed", "redwood-staging name")
    audit(c, "bob", "127.0.0.1", "server changed", "redwood-staging-2 name")   # another slug: not this server
    accepted.accept(c, 1, "CVE-2026-1111", None, "fixed upstream", (dt.date.today() + dt.timedelta(days=9)).isoformat(),
                    "bob")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline").text
    assert "Scan imported" in page and "New public port 5432" in page
    assert "Risk accepted: CVE-2026-1111" in page and 'href="/s/redwood-staging/vuln/CVE-2026-1111"' in page
    assert "redwood-staging name" in page and "redwood-staging-2 name" not in page
    assert " style=" not in page and "<script>" not in page
    # newest first
    stamps = re.findall(r'<td class="mono nowrap">(\d{4}-\d\d-\d\d \d\d:\d\d)</td>', page)
    assert stamps == sorted(stamps, reverse=True)


def test_timeline_type_filter_and_bad_values(web):
    tc, s = web
    c = connect(s.db_path)
    hostaudit.add_event(c, "host", "port", "high", "New public port 5432")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?type=event").text
    assert "New public port 5432" in page and "Scan imported" not in page
    assert 'aria-current="true"' in page
    page = tc.get("/timeline?type=nonsense&days=9999").text                    # unknown type: everything
    assert "New public port 5432" in page and "Scan imported" in page
    assert "last 90 days" in page
    assert tc.get("/timeline?days=0").status_code == 200
    assert timeline.clamp_days(0) == 7 and timeline.clamp_days(500) == 90 and timeline.clamp_days(-3) == 1


def test_timeline_days_window(web):
    tc, s = web
    c = connect(s.db_path)
    hostaudit.add_event(c, "host", "port", "high", "Old event", ts=ago(days=20))
    c.commit()
    c.close()
    login(tc, "bob")
    assert "Old event" not in tc.get("/timeline").text
    assert "Old event" in tc.get("/timeline?days=30").text


def test_timeline_viewer_scope_and_no_audit(web):
    tc, s = web
    c = connect(s.db_path)
    audit(c, "bob", "127.0.0.1", "server changed", "redwood-staging secret-audit-detail")
    hostaudit.add_event(c, "host", "port", "high", "meridian-only event", server_id=2)
    c.commit()
    c.close()
    login(tc, "ana")
    page = tc.get("/timeline").text
    assert "secret-audit-detail" not in page and "type=audit" not in page
    assert tc.get("/timeline?type=audit").status_code == 200
    assert "secret-audit-detail" not in tc.get("/timeline?type=audit").text
    page = tc.get("/timeline?server=meridian").text
    assert "No access to that server." in page and "meridian-only event" not in page


def test_timeline_admin_remote_server(web):
    tc, s = web
    c = connect(s.db_path)
    audit(c, "bob", "127.0.0.1", "vuln note", "CVE-2026-2222 on meridian")
    alert(c, "a1", ago(hours=1))
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?server=meridian").text
    assert "CVE-2026-2222 on meridian" in page
    assert "CrowdSec alert(s) on" not in page      # the local server's alert is not meridian's (logs-part5: per server)


def test_timeline_crowdsec_one_row_per_day(web):
    tc, s = web
    c = connect(s.db_path)
    today = dt.datetime.now(dt.timezone.utc).date()
    for i in range(5):
        alert(c, f"t{i}", f"{today.isoformat()}T00:0{i}:00Z", sev="high" if i == 0 else "medium", ip=f"203.0.113.{i}")
    for i in range(3):
        alert(c, f"y{i}", f"{(today - dt.timedelta(days=1)).isoformat()}T12:00:0{i}Z")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?type=attacks").text
    assert f"5 CrowdSec alert(s) on {today.isoformat()}" in page
    assert "1 high · 5 IP(s)" in page
    assert f"3 CrowdSec alert(s) on {(today - dt.timedelta(days=1)).isoformat()}" in page
    assert page.count("CrowdSec alert(s) on") == 2


def test_timeline_actions(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("INSERT INTO actions(id, kind, params, summary, reason, proposed_by, proposed_at, status, decided_by,"
              " decided_at, done_at, result, server_id) VALUES('abc123', 'ssh_key_remove', '{}', 'Remove key k1',"
              " 'gone', 'bob', ?, 'failed', 'bob', ?, ?, 'boom', 1)", (ago(hours=3), ago(hours=2), ago(hours=1)))
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?type=action").text
    for st in ("proposed", "approved", "failed"):
        assert f"Action {st}: Remove key k1" in page
    assert 'href="/s/redwood-staging/actions/abc123"' in page


def test_timeline_escapes_and_unsafe_refs(web):
    tc, s = web
    c = connect(s.db_path)
    hostaudit.add_event(c, "host", "x", "high", "<img src=x>", ref="javascript:alert(1)")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline").text
    assert "<img src=x>" not in page and "&lt;img src=x&gt;" in page
    assert "javascript:" not in page


def test_timeline_paging(web):
    tc, s = web
    c = connect(s.db_path)
    for i in range(30):
        hostaudit.add_event(c, "host", "x", "low", f"event number {i:02d}", ts=ago(minutes=i + 1))
        c.commit()
    c.close()
    login(tc, "bob")
    p1 = tc.get("/timeline?type=event&per=25").text
    p2 = tc.get("/timeline?type=event&per=25&page=2").text
    assert "event number 00" in p1 and "event number 29" not in p1
    assert "event number 29" in p2 and "event number 00" not in p2


def test_empty_db(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.close()
    insights._cache.clear()
    hostaudit._cache.clear()
    from sentinel.web import create_app
    tc = TestClient(create_app(s))
    login(tc, "bob")
    r = tc.get("/s/redwood-staging/")       # one server, no scan yet: its Overview says how to get one
    assert r.status_code == 200 and "sentinel sync" in r.text
    r = tc.get("/timeline")
    assert r.status_code == 200 and "Nothing recorded for this server" in r.text


def test_anonymous_redirected(web):
    tc, _ = web
    for url in ("/fleet", "/timeline"):
        r = tc.get(url, follow_redirects=False)
        assert r.status_code in (302, 303, 401)


def test_fleet_leaves_out_disabled_servers(web):
    tc, s = web
    c = connect(s.db_path)
    servers.set_enabled(c, 2, False)
    c.close()
    login(tc, "bob")
    r = tc.get("/fleet")                  # the only server left
    assert r.status_code == 200 and "MERIDIAN corp" not in r.text


def test_fleet_accepted_risk_lowers_p1_and_kev(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("INSERT OR REPLACE INTO vuln_meta(vuln_id, kev) VALUES('CVE-2026-1111', 1)")
    c.commit()
    insights._cache.clear()
    local = servers.get(c, 1)
    before = fleet.rows(c, s, [local], {local["id"]: access.FULL})[0]
    assert before["p1"] >= 1 and before["kev"] == 1
    accepted.accept(c, 1, "CVE-2026-1111", None, "mitigated", (dt.date.today() + dt.timedelta(days=5)).isoformat(),
                    "bob")
    insights._cache.clear()
    after = fleet.rows(c, s, [local], {local["id"]: access.FULL})[0]
    c.close()
    assert after["p1"] == before["p1"] - 1 and after["kev"] == 0
    login(tc, "bob")
    assert tc.get("/fleet").status_code == 200


def test_timeline_helpers():
    assert timeline.utc_iso("2026-11-24T10:00:00Z") == "2026-11-24T10:00:00+00:00"
    assert timeline.utc_iso("2026-11-24T12:00:00+02:00") == "2026-11-24T10:00:00+00:00"
    assert timeline.utc_iso("2026-11-24T10:00:00") == "2026-11-24T10:00:00+00:00"
    assert timeline.utc_iso("garbage") == "garbage" and timeline.utc_iso(None) == ""
    for bad in ("//evil.com", "/\\evil.com", "/a\\b", "javascript:x", "https://x", ""):
        assert timeline._local_link(bad) is None
    assert timeline._local_link("/check/ssh") == "/check/ssh"
    assert timeline.with_server("/threats?day=d#alerts", "meridian") == "/s/meridian/threats?day=d#alerts"
    assert timeline.with_server("/actions/a1", "meridian") == "/s/meridian/actions/a1"
    assert timeline.with_server("/admin/servers/2", "meridian") == "/admin/servers/2"      # not a server page
    assert timeline.with_server(None, "meridian") is None


def test_timeline_links_carry_server(web):
    tc, s = web
    c = connect(s.db_path)
    accepted.accept(c, 2, "CVE-2026-2222", None, "ok", (dt.date.today() + dt.timedelta(days=5)).isoformat(), "bob")
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?server=meridian").text
    assert 'href="/s/meridian/vuln/CVE-2026-2222"' in page
    assert 'href="/s/meridian/findings?sort=first&amp;dir=desc"' in page


def test_timeline_probe_updates(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at) VALUES"
              " (2, 8, 'swapped', '', '', ?), (2, 8, 'rolled_back', '<b>no check-in</b> within 1 hour', '', ?)",
              (ago(hours=3), ago(hours=1)))
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/timeline?server=meridian&type=probe").text
    assert "probe rolled back seq 8" in page and "probe swapped seq 8" in page
    assert "&lt;b&gt;no check-in&lt;/b&gt; within 1 hour" in page and "<b>no check-in" not in page
    assert "Probe updates" in page


def test_timeline_probe_updates_need_the_host(web):
    """Merge roles-core × probe-updater: probe updates are host data (limited scope without the host: none);
    the link to the server page only for who may open it (the owner)."""
    tc, s = web
    c = connect(s.db_path)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at) VALUES"
              " (2, 8, 'rolled_back', 'no check-in', '', ?)", (ago(hours=1),))
    from tests.test_sentinel import member
    member(c, "ana", 2, "developer")
    c.commit()
    assert "probe" not in timeline.types_for(servers.get(c, 2), False, host=False)
    assert "probe" in timeline.types_for(servers.get(c, 2), False, host=True)
    c.close()
    login(tc, "bob")
    assert 'href="/admin/servers/2#probe"' in tc.get("/timeline?server=meridian&type=probe").text
    login(tc, "ana")                                   # developer, no projects: the host, not the server page
    page = tc.get("/timeline?server=meridian&type=probe").text
    assert "probe rolled back seq 8" in page and "/admin/servers/2" not in page
    c = connect(s.db_path)
    member(c, "ana", 2, "viewer", ["no-such-project"])  # a viewer without the host
    c.close()
    page = tc.get("/timeline?server=meridian&type=probe").text
    assert "probe rolled back seq 8" not in page and "Probe updates" not in page
