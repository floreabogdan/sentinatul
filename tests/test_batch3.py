"""Batch 3 read-only pages: KEV deadlines, IP dossier, software search."""
import datetime as dt

from sentinel import access, enrich, insights, mailer, servers
from sentinel.db import connect
from tests.test_servers_web import web  # noqa: F401  (fixture)
from tests.test_sentinel import login


def day(n):
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=n)).isoformat()


# ---------- KEV deadlines ----------

def test_kev_deadline_helper():
    today = dt.date(2026, 11, 24)
    assert enrich.kev_deadline(None) is None and enrich.kev_deadline("garbage") is None
    late = enrich.kev_deadline("2026-11-20", today)
    assert late["overdue"] and late["short"] == "overdue 4d" and late["long"] == "overdue 4 days"
    soon = enrich.kev_deadline("2026-11-25", today)
    assert not soon["overdue"] and soon["short"] == "due in 1d" and soon["long"] == "1 day left"
    assert enrich.kev_deadline("2026-11-24T00:00:00", today)["short"] == "due today"


def set_kev(s, due, ransomware="Unknown"):
    c = connect(s.db_path)
    c.execute("INSERT OR REPLACE INTO vuln_meta(vuln_id, kev, kev_added, kev_due, kev_ransomware)"
              " VALUES('CVE-2026-1111', 1, '2026-01-02', ?, ?)", (due, ransomware))
    c.commit()
    insights._cache.clear()
    c.close()


def test_kev_deadline_on_pages(web):
    tc, s = web
    set_kev(s, day(-3), "Known")
    login(tc, "ana")
    page = tc.get("/vuln/CVE-2026-1111").text
    assert "CISA KEV: added 2026-01-02" in page and f"federal due date {day(-3)}" in page
    assert "overdue 3 days" in page and "used by ransomware" in page and "not our SLA" in page
    assert "overdue 3d" in tc.get("/findings").text
    assert "overdue 3d" in tc.get("/s/redwood-staging/").text
    set_kev(s, day(10))
    assert "10 days left" in tc.get("/vuln/CVE-2026-1111").text
    assert "due in 10d" in tc.get("/findings").text


def test_kev_without_due_date(web):
    tc, s = web
    set_kev(s, None)
    login(tc, "ana")
    page = tc.get("/vuln/CVE-2026-1111").text
    assert "CISA KEV: added" in page and "federal due date" not in page
    assert tc.get("/findings").status_code == 200


def test_digest_marks_overdue_kev(web):
    _, s = web
    set_kev(s, day(-1))
    c = connect(s.db_path)
    since = "2000-01-01"
    _, text, html = mailer.build_digest(c, since, "https://s.test", server=servers.local(c))
    assert "CISA deadline overdue" in text and "(KEV overdue)" in html
    c.close()
    set_kev(s, day(5))
    c = connect(s.db_path)
    _, text, html = mailer.build_digest(c, since, "https://s.test", server=servers.local(c))
    c.close()
    assert "EXPLOITED (CISA KEV)" in text and "overdue" not in text and "(KEV overdue)" not in html


# ---------- IP dossier ----------

def seed_ip(s, ip="203.0.113.9"):
    c = connect(s.db_path)
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, targets, paths)"
              " VALUES('u1', ?, 'x/http-probing', 'Probing', 'high', ?, '[\"shop.test\"]', '[\"/<b>x</b>\"]')",
              (day(-1) + "T10:00:00+00:00", ip))
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, severity, ip) VALUES('u2', ?, 'x', 'low', '198.51.100.1')",
              (day(-1) + "T10:00:00+00:00",))
    for aid, sid, net in (("a1", 1, ip), ("a2", 2, ip), ("a3", 1, "203.0.113.0/24"), ("a4", 1, "198.51.100.1")):
        c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, status, server_id)"
                  " VALUES(?, 'ban_ip', ?, ?, 'bob', ?, 'proposed', ?)",
                  (aid, f'{{"ip": "{net}"}}', f"Block {net} ({aid})", day(-1), sid))
    c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, server_id)"
              f" VALUES(?, 'host', 'x', 'high', 'Brute force <script>x</script> from {ip}', '', 1)", (day(-1),))
    c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, server_id)"
              f" VALUES(?, 'host', 'x', 'high', 'Other {ip}5 here', '', 1)", (day(-1),))
    c.commit()
    c.close()


def test_ip_dossier_local(web):
    tc, s = web
    seed_ip(s)
    login(tc, "ana")
    r = tc.get("/ip/203.0.113.9")
    assert r.status_code == 200
    page = r.text
    assert "Probing" in page and "shop.test" in page and "198.51.100.1" not in page
    assert "(a1)" in page and "(a3)" in page and "(a2)" not in page and "(a4)" not in page   # this server, nets cover it
    assert "waiting for approval" in page                       # open ban
    assert "Brute force" in page and "Other 203" not in page    # whole-IP match only
    assert "<script>x" not in page and "&lt;script&gt;" in page and "<b>x</b>" not in page
    assert " style=" not in page and "<script>" not in page


def test_ip_dossier_validation_and_scope(web):
    tc, s = web
    seed_ip(s)
    login(tc, "ana")
    for bad in ("garbage", "203.0.113.0%2F24", "1.2.3.4.5", "%3Cscript%3E"):
        assert tc.get(f"/ip/{bad}").status_code == 404
    assert tc.get("/ip/2001:db8::1").status_code == 200
    r = tc.get("/ip/10.0.0.1")         # protected; the reason is for admins only (M1)
    assert r.status_code == 200 and "private or special address" not in r.text and 'tag blu">yes' in r.text
    page = tc.get("/ip/203.0.113.9?server=meridian").text      # viewer: no access to meridian, stays local
    assert "No access to that server." in page and "(a1)" in page
    login(tc, "bob")
    page = tc.get("/ip/203.0.113.9?server=meridian").text.split('<main class="content">')[-1]   # the bell lists every server
    assert "(a2)" in page and "(a1)" not in page and "Probing" not in page and "local server only" in page


def test_ip_dossier_empty_db_and_login_required(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel import auth
    from sentinel.web import create_app
    from tests.test_phase23 import settings_for
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.close()
    tc = TestClient(create_app(s))
    assert tc.get("/ip/203.0.113.9", follow_redirects=False).status_code in (302, 303, 401)
    login(tc, "bob")
    page = tc.get("/ip/203.0.113.9").text
    assert "No CrowdSec alerts" in page and "No block was ever proposed" in page and "no host audit" in page


def test_ip_links(web):
    tc, s = web
    seed_ip(s)
    login(tc, "bob")
    assert 'href="/s/redwood-staging/ip/203.0.113.9"' in tc.get("/threats").text
    assert 'href="/s/redwood-staging/ip/203.0.113.9"' in tc.get("/threats?ip=203.0.113.9").text
    assert 'href="/s/redwood-staging/ip/203.0.113.9"' in tc.get("/timeline").text
    assert 'href="/s/redwood-staging/ip/203.0.113.9"' in tc.get("/actions/a1").text


# ---------- software search ----------

def test_software_like_escapes():
    from sentinel import software
    assert software.like("a_b%c\\") == "%a\\_b\\%c\\\\%"


def pkgs_of(page):
    import re
    return [(p, s) for s, p in re.findall(r'href="/s/([\w-]+)/findings\?pkg=([^&"]+)&amp;target=\d+&amp;acc=1"', page)]


def test_software_search_scope_and_roles(web):
    tc, s = web
    c = connect(s.db_path)
    pkg = c.execute("SELECT pkg FROM findings LIMIT 1").fetchone()[0]
    c.close()
    login(tc, "ana")
    page = tc.get(f"/software?q={pkg[:3]}").text
    assert ("redwood-staging" in {srv for _, srv in pkgs_of(page)}) and "all servers" not in page
    assert {srv for _, srv in pkgs_of(tc.get(f"/software?q={pkg[:3]}&all=1").text)} == {"redwood-staging"}  # viewer: ignored
    page = tc.get(f"/software?q={pkg[:3]}&server=meridian").text     # viewer: no access, stays on the local server
    assert "No access to that server." in page and {srv for _, srv in pkgs_of(page)} == {"redwood-staging"}
    login(tc, "bob")
    assert {srv for _, srv in pkgs_of(tc.get(f"/software?q={pkg[:3]}&all=1").text)} == {"redwood-staging", "meridian"}
    assert {srv for _, srv in pkgs_of(tc.get(f"/software?q={pkg[:3]}&server=meridian").text)} == {"meridian"}


def test_software_search_validation_and_escaping(web):
    tc, s = web
    login(tc, "ana")
    assert "at least 2 characters" in tc.get("/software?q=a").text
    assert tc.get("/software").status_code == 200
    for q in ("%25", "__", "%25%25"):          # LIKE wildcards are literal: nothing is named like that
        assert pkgs_of(tc.get(f"/software?q={q}").text) == []
    page = tc.get("/software?q=%3Cscript%3Ealert(1)%3C/script%3E").text
    assert "<script>alert" not in page and "&lt;script&gt;alert" in page and "Nothing matches" in page


def test_software_search_empty_db(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel import auth
    from sentinel.web import create_app
    from tests.test_phase23 import settings_for
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.close()
    tc = TestClient(create_app(s))
    assert tc.get("/software?q=openssl", follow_redirects=False).status_code in (302, 303, 401)
    login(tc, "bob")
    r = tc.get("/software?q=openssl&all=1")
    assert r.status_code == 200 and "Nothing matches" in r.text
    assert 'href="/software"' in r.text


# ---------- review fixes (M1-M8) ----------

def test_ip_parse_zone_ids_and_mapped():
    from sentinel import ipdossier
    assert ipdossier.parse("fe80::1%eth0") is None and ipdossier.parse('fe80::1%"><b>x') is None
    assert ipdossier.parse("::ffff:1.2.3.4") == "1.2.3.4"
    assert ipdossier.parse("2001:DB8::0001") == "2001:db8::1"
    assert ipdossier.parse("1.2.3.0/24") is None and ipdossier.parse("x" * 500) is None


def test_ip_word_match():
    from sentinel import ipdossier
    w4 = ipdossier._word("1.2.3.4", 4)
    for t in ("from 1.2.3.4:443.", "blocked 1.2.3.4.", "(1.2.3.4)", "ip=1.2.3.4,"):
        assert w4.search(t), t
    for t in ("1.2.3.45", "11.2.3.4", "1.2.3.4.5", "1.2.3.4a"):
        assert not w4.search(t), t
    w6 = ipdossier._word("fe80::1", 6)
    assert w6.search("from [fe80::1]:22.") and w6.search("FE80::1 here")
    assert not w6.search("fe80::1:5") and not w6.search("2fe80::1")


def test_ip_dossier_mapped_and_zone_routes(web):
    tc, s = web
    seed_ip(s)
    login(tc, "ana")
    assert tc.get("/ip/fe80::1%25eth0").status_code == 404
    assert "(a1)" in tc.get("/ip/::ffff:203.0.113.9").text


def test_ip_protected_reason_admins_only(web):
    tc, s = web
    login(tc, "ana")
    assert "private or special address" not in tc.get("/ip/10.0.0.1").text
    login(tc, "bob")
    assert "private or special address" in tc.get("/ip/10.0.0.1").text


def test_timeline_survives_bad_action_params(web):
    tc, s = web
    c = connect(s.db_path)
    c.execute("INSERT INTO actions (kind, params, summary, proposed_by, proposed_at, status, server_id)"
              " VALUES ('ban_ip', '{not json', 'broken', 'bob', ?, 'proposed', 1)", (dt.datetime.utcnow().isoformat(),))
    c.commit(); c.close()
    login(tc, "bob")
    r = tc.get("/timeline")
    assert r.status_code == 200 and "broken" in r.text


def test_software_more_counts_packages_only(web):
    tc, s = web
    from sentinel import software
    c = connect(s.db_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    pkg = c.execute("SELECT pkg FROM v_findings WHERE server_id = 1 LIMIT 1").fetchone()[0]
    n = len(software.search(c, [srv], pkg[:3], {srv["id"]: access.FULL})["rows"])
    r = software.search(c, [srv], pkg[:3], {srv["id"]: access.FULL}, limit=1)
    assert r["more"] == (n > 1 + sum(1 for x in r["rows"] if x["type"] != "package"))
    assert sum(1 for x in r["rows"] if x["type"] == "package") <= 1
    c.close()


def test_software_all_excludes_disabled_server(web):
    tc, s = web
    c = connect(s.db_path)
    pkg = c.execute("SELECT pkg FROM findings LIMIT 1").fetchone()[0]
    c.execute("UPDATE servers SET enabled = 0 WHERE slug = 'meridian'"); c.commit(); c.close()
    login(tc, "bob")
    assert {srv for _, srv in pkgs_of(tc.get(f"/software?q={pkg[:3]}&all=1").text)} == {"redwood-staging"}
