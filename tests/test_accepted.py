"""Accepted risks: accept / revoke, who may do it, server scope, expiry and what they leave out."""
import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import accepted, fixplan, importer, insights, mailer, servers
from sentinel.db import connect
from tests.test_fixplan import lock_run
from tests.test_sentinel import csrf, login, vuln, write_run
from tests.test_servers_web import web  # noqa: F401  (fixture: admin bob, viewer ana, servers staging(1) + meridian(2))

CVE = "CVE-2026-1111"      # on nginx:1 of redwood-staging (server 1)


def both_servers_have_it(s):
    """meridian (server 2) gets CVE-2026-1111 too, on php:8."""
    c = connect(s.db_path)
    d = write_run(s.db_path.parent / "in2" / "meridian", "remote2", {
        "php:8": [vuln("CVE-2026-2222", sev="CRITICAL"), vuln(CVE, sev="CRITICAL")]})
    (d / "meta.json").write_text(json.dumps({**json.loads((d / "meta.json").read_text()), "server": "meridian"}))
    importer.import_run(c, d)
    c.close()


def admin_client(tc):
    login(tc, "bob")
    return tc


def form(tc, path="/vuln/" + CVE, **data):
    page = tc.get(path).text
    return {"csrf": csrf(page), **data}


def due_count(s, server_id, vuln_id=CVE):
    c = connect(s.db_path)
    n = c.execute("SELECT COUNT(*) FROM v_findings_due WHERE server_id = ? AND vuln_id = ?",
                  (server_id, vuln_id)).fetchone()[0]
    c.close()
    return n


def test_accept_and_revoke_flow(web):  # noqa: F811
    tc, s = web
    admin_client(tc)
    page = tc.get("/vuln/" + CVE).text
    assert "Accept risk" in page and 'action="/s/redwood-staging/accepted/add"' in page
    assert "P1" in tc.get("/findings?p=2").text and CVE in tc.get("/s/redwood-staging/").text
    r = tc.post("/accepted/add", data=form(tc, vuln_id=CVE, reason="vendor image, not reachable", server_id=1),
                follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/redwood-staging/vuln/" + CVE
    page = tc.get("/vuln/" + CVE).text
    until = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=90)).isoformat()
    assert f"accepted until {until}" in page and "vendor image, not reachable" in page
    assert due_count(s, 1) == 0
    # gone from the urgent views, the list says so instead of hiding it silently
    ov = tc.get("/s/redwood-staging/").text
    assert CVE not in ov[ov.index("<main"):]                          # v2: the Overview lists only what counts
    lst = tc.get("/findings?p=4").text
    assert f"/vuln/{CVE}" not in lst and "1 accepted</a> not shown" in lst
    lst = tc.get("/findings?p=4&acc=1").text
    assert f"/vuln/{CVE}" in lst and f"accepted until {until}" in lst
    page = tc.get("/accepted").text
    assert CVE in page and "vendor image" in page and "bob" in page and until in page and "Revoke" in page
    c = connect(s.db_path)
    assert c.execute("SELECT detail FROM audit WHERE action = 'risk accepted'").fetchone()[0].startswith(
        f"{CVE} on redwood-staging (all targets) until {until}")
    aid = c.execute("SELECT id FROM accepted_risks").fetchone()[0]
    c.close()
    r = tc.post(f"/accepted/{aid}/revoke", data=form(tc, "/accepted"), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/redwood-staging/accepted"
    assert due_count(s, 1) == 1 and f"/vuln/{CVE}" in tc.get("/findings?p=4").text
    assert "No accepted risks in force" in tc.get("/accepted").text
    old = tc.get("/accepted?old=1").text
    assert "revoked" in old and CVE in old
    c = connect(s.db_path)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'accepted risk revoked'").fetchone()[0] == 1
    c.close()


def test_accept_one_target_and_reaccept(web):  # noqa: F811
    tc, s = web
    both_servers_have_it(s)
    admin_client(tc)
    c = connect(s.db_path)
    tid = c.execute("SELECT id FROM targets WHERE name = 'php:8'").fetchone()[0]
    c.close()
    r = tc.post("/accepted/add", data=form(tc, "/vuln/" + CVE + "?server=meridian", vuln_id=CVE, target_id=str(tid),
                                           reason="php image from vendor", expires="2099-01-01", server_id=2))
    assert r.status_code == 400 and "at most 365 days" in r.text
    data = form(tc, "/vuln/" + CVE + "?server=meridian", vuln_id=CVE, target_id=str(tid), reason="php vendor",
                server_id=2)
    assert tc.post("/accepted/add", data=data, follow_redirects=False).status_code == 303
    data["reason"] = "php vendor, updated"
    assert tc.post("/accepted/add", data=data, follow_redirects=False).status_code == 303
    c = connect(s.db_path)
    rows = c.execute("SELECT reason, revoked_at FROM accepted_risks ORDER BY id").fetchall()
    c.close()
    assert [r["revoked_at"] is None for r in rows] == [False, True]      # re-accepting replaces the old one
    page = tc.get("/accepted?server=meridian").text
    assert "php vendor, updated" in page and "php:8" in page
    # a target of the other server is refused
    c = connect(s.db_path)
    other = c.execute("SELECT id FROM targets WHERE name = 'nginx:1'").fetchone()[0]
    c.close()
    data["target_id"] = str(other)
    assert tc.post("/accepted/add", data=data).status_code == 400


def test_server_scope(web):  # noqa: F811
    tc, s = web
    both_servers_have_it(s)
    admin_client(tc)
    data = form(tc, "/vuln/" + CVE + "?server=meridian", vuln_id=CVE, reason="not reachable on meridian", server_id=2)
    assert tc.post("/accepted/add", data=data, follow_redirects=False).status_code == 303
    assert due_count(s, 2) == 0 and due_count(s, 1) == 1          # meridian acceptance does not hide staging
    assert f"/vuln/{CVE}" in tc.get("/findings?p=4&server=redwood-staging").text
    assert "No accepted risks in force" in tc.get("/accepted?server=redwood-staging").text
    assert "not reachable on meridian" in tc.get("/accepted?server=meridian").text
    # the viewer cannot see meridian: no acceptance there via a forged server id, and none of its list
    viewer = TestClient(tc.app)
    login(viewer, "ana")
    page = viewer.get("/accepted?server=meridian").text
    assert "not reachable on meridian" not in page


def test_viewer_sees_but_cannot_accept(web):  # noqa: F811
    tc, s = web
    admin_client(tc)
    tc.post("/accepted/add", data=form(tc, vuln_id=CVE, reason="vendor image", server_id=1))
    viewer = TestClient(tc.app)
    login(viewer, "ana")
    page = viewer.get("/vuln/" + CVE).text
    assert "vendor image" in page and "accepted until" in page
    assert '/accepted/add"' not in page and "Revoke" not in page
    page = viewer.get("/accepted").text
    assert "vendor image" in page and "a teammate" in page and "Revoke" not in page   # client rule: no names
    assert ">bob<" not in page
    token = csrf(page)
    assert viewer.post("/accepted/add", data={"csrf": token, "vuln_id": CVE, "reason": "x",
                                              "server_id": 1}).status_code == 403
    c = connect(s.db_path)
    aid = c.execute("SELECT id FROM accepted_risks").fetchone()[0]
    c.close()
    assert viewer.post(f"/accepted/{aid}/revoke", data={"csrf": token}).status_code == 403
    assert due_count(s, 1) == 0


def test_csrf_and_bad_input(web):  # noqa: F811
    tc, s = web
    both_servers_have_it(s)
    admin_client(tc)
    base = {"vuln_id": CVE, "reason": "ok", "server_id": 1}
    assert tc.post("/accepted/add", data={**base, "csrf": "nope"}).status_code == 400
    assert tc.post("/accepted/add", data=base).status_code == 400
    token = csrf(tc.get("/vuln/" + CVE).text)
    yesterday = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat()
    for bad in ({"reason": ""}, {"reason": "   "}, {"reason": "x" * 400}, {"expires": "31.12.2026"},
                {"expires": "2026-13-45"}, {"expires": yesterday}, {"target_id": "abc"}, {"target_id": "99999"},
                {"vuln_id": ""}, {"vuln_id": "CVE-0000-0000"}):
        r = tc.post("/accepted/add", data={**base, "csrf": token, **bad})
        assert r.status_code == 400, bad
    assert tc.post("/accepted/add", data={**base, "csrf": token, "server_id": 99}).status_code == 404
    assert tc.post("/accepted/add", data={**base, "csrf": token, "server_id": "x"}).status_code == 422
    assert tc.post("/accepted/12345/revoke", data={"csrf": token}).status_code == 404
    c = connect(s.db_path)
    assert c.execute("SELECT COUNT(*) FROM accepted_risks").fetchone()[0] == 0
    c.close()


def test_viewer_cannot_accept_on_hidden_server_even_as_admin_of_none(web):  # noqa: F811
    tc, s = web
    both_servers_have_it(s)
    c = connect(s.db_path)
    servers.set_enabled(c, 2, False)              # nobody sees a disabled server
    c.close()
    admin_client(tc)
    token = csrf(tc.get("/vuln/" + CVE).text)
    r = tc.post("/accepted/add", data={"csrf": token, "vuln_id": CVE, "reason": "x", "server_id": 2})
    assert r.status_code == 404


def test_expiry_counts_again(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    insights._cache.clear()
    before = insights.snapshot(c, 1).total.counts.copy()
    accepted.accept(c, 1, "CVE-A", None, "test", "", "bob")
    after = insights.snapshot(c, 1).total.counts
    assert sum(after.values()) == sum(before.values()) - 1
    c.execute("UPDATE accepted_risks SET expires = ?",
              ((dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat(),))
    c.commit()
    assert insights.snapshot(c, 1).total.counts == before          # expired: counts again, no job needed
    assert accepted.listing(c, 1) == [] and accepted.listing(c, 1, True)[0]["state"] == "expired"
    # the last day still counts as accepted
    c.execute("UPDATE accepted_risks SET expires = date('now')")
    c.commit()
    assert c.execute("SELECT COUNT(*) FROM v_findings_due WHERE vuln_id = 'CVE-A'").fetchone()[0] == 0
    c.close()


def test_parse_expires():
    base = dt.date(2026, 11, 24)
    assert accepted.parse_expires("", base) == "2027-02-22"
    assert accepted.parse_expires("2027-11-24", base) == "2027-11-24"
    assert accepted.parse_expires(" 2026-11-24 ", base) == "2026-11-24"
    for bad in ("2027-11-25", "2026-11-23", "tomorrow", "2026-02-30"):
        with pytest.raises(accepted.AcceptError):
            accepted.parse_expires(bad, base)


def test_mail_excludes_accepted(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-D', 1, 0.4)")
    c.commit()
    insights._cache.clear()
    since = "1970-01-01T00:00:00+00:00"
    subject, text, _ = mailer.build_digest(c, since, "https://s.test", server=servers.local(c))
    assert "CVE-D" in text and "CVE-A" in text
    accepted.accept(c, 1, "CVE-D", None, "dev only lockfile", "", "bob")
    subject, text, html = mailer.build_digest(c, since, "https://s.test", server=servers.local(c))
    assert "CVE-D" not in text and "CVE-D" not in html and "CVE-A" in text
    assert "(1 P1)" not in subject
    accepted.accept(c, 1, "CVE-A", None, "x", "", "bob")
    assert mailer.build_digest(c, since, "https://s.test", server=servers.local(c)) is None   # nothing urgent left
    c.close()


def test_fixplan_excludes_accepted(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    plan = fixplan.build(c, 1)
    assert (plan["total"], plan["accepted_findings"]) == (4, 0)
    tid = c.execute("SELECT id FROM targets WHERE name = 'nginx:1.2'").fetchone()[0]
    accepted.accept(c, 1, "CVE-B", tid, "vendor image", "", "bob")
    plan = fixplan.build(c, 1)
    assert (plan["total"], plan["cleared"], plan["accepted_findings"], plan["accepted_cves"]) == (3, 2, 1, 1)
    img = next(r for r in plan["remedies"] if r["kind"] == "image")
    assert img["cves"] == 1 and img["pkgs"][0]["to"] == "3.0.5"     # CVE-B (3.0.12) is accepted
    assert fixplan.build(c, 2)["accepted_findings"] == 0
    c.close()


def test_fixplan_page_shows_accepted(web):  # noqa: F811
    tc, s = web
    admin_client(tc)
    assert "accepted, not counted" not in tc.get("/fixplan").text
    tc.post("/accepted/add", data=form(tc, vuln_id=CVE, reason="vendor image", server_id=1))
    page = tc.get("/fixplan").text
    assert "1 accepted, not counted" in page


def test_schema_idempotent_on_existing_db(tmp_path):
    path = tmp_path / "t.db"
    c = connect(path)
    accepted_id = c.execute("INSERT INTO accepted_risks(server_id, vuln_id, reason, expires, created_by, created_at)"
                            " VALUES(1, 'CVE-X', 'r', '2099-01-01', 'bob', 'now')").lastrowid
    c.commit()
    c.close()
    c = connect(path)                     # second connect re-runs SCHEMA: the row survives
    assert c.execute("SELECT id FROM accepted_risks").fetchone()[0] == accepted_id
    plan = c.execute("EXPLAIN QUERY PLAN SELECT 1 FROM accepted_risks a WHERE a.server_id = 1"
                     " AND a.vuln_id = 'CVE-X'").fetchall()
    assert any("ix_accepted_risks" in r[3] for r in plan)
    c.close()


# ---------- review fixes ----------

def test_digest_lists_expired_acceptances(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    insights._cache.clear()
    srv = servers.local(c)
    day = dt.timedelta(days=1)
    today = dt.datetime.now(dt.timezone.utc).date()
    accepted.accept(c, 1, "CVE-A", None, "dev only <b>lockfile</b>", "", "bob")
    accepted.accept(c, 1, "CVE-B", None, "old decision", "", "bob")
    last = (dt.datetime.now(dt.timezone.utc) - 2 * day).isoformat(timespec="seconds")   # previous digest
    c.execute("UPDATE accepted_risks SET expires = ? WHERE vuln_id = 'CVE-A'", ((today - day).isoformat(),))
    c.execute("UPDATE accepted_risks SET expires = ? WHERE vuln_id = 'CVE-B'", ((today - 5 * day).isoformat(),))
    c.commit()
    # first_seen is older than `last`: nothing new, but CVE-A's acceptance lapsed -> a mail anyway
    c.execute("UPDATE findings SET first_seen = '2000-01-01'")
    c.commit()
    subject, text, html = mailer.build_digest(c, last, "https://s.test", server=srv)
    assert subject.endswith("1 accepted risk expired")
    assert "Accepted risks that expired" in text and "CVE-A" in text and "accepted by bob" in text
    assert "CVE-B" not in text                                     # lapsed before the previous digest
    assert "Accepted risks that expired" in html and "&lt;b&gt;lockfile" in html and "<b>lockfile" not in html
    # the next digest does not repeat it
    assert mailer.build_digest(c, dt.datetime.now(dt.timezone.utc).isoformat(), "https://s.test", server=srv) is None
    # re-accepted: no longer reported
    accepted.accept(c, 1, "CVE-A", None, "still vendor", "", "bob")
    assert mailer.build_digest(c, last, "https://s.test", server=srv) is None
    # a recipient limited to an unrelated scope does not get it
    assert accepted.expired_since(c, 1, last, set()) == []
    c.close()


def test_digest_expired_and_new_together(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-D', 1, 0.4)")
    c.commit()
    insights._cache.clear()
    accepted.accept(c, 1, "CVE-A", None, "x", "", "bob")
    yesterday = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat()
    c.execute("UPDATE accepted_risks SET expires = ?", (yesterday,))
    c.commit()
    subject, text, html = mailer.build_digest(c, "1970-01-01T00:00:00+00:00", "https://s.test",
                                              server=servers.local(c))
    assert "new urgent" in subject and "CVE-D" in text and "Accepted risks that expired" in text
    c.close()


def test_reason_is_escaped(web):  # noqa: F811
    tc, s = web
    admin_client(tc)
    evil = '<script>alert(1)</script>"x'
    tc.post("/accepted/add", data=form(tc, vuln_id=CVE, reason=evil, server_id=1))
    for path in ("/accepted", "/vuln/" + CVE, "/findings?p=4&acc=1", "/audit"):
        assert tc.get(path).status_code == 200, path
        page = tc.get(path).text
        assert "<script>alert(1)" not in page, path
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in tc.get("/accepted").text


def test_revoke_on_hidden_server(web):  # noqa: F811
    tc, s = web
    both_servers_have_it(s)
    c = connect(s.db_path)
    aid = accepted.accept(c, 2, CVE, None, "meridian", "", "bob")
    servers.set_enabled(c, 2, False)
    c.close()
    admin_client(tc)
    token = csrf(tc.get("/accepted").text)
    assert tc.post(f"/accepted/{aid}/revoke", data={"csrf": token}).status_code == 404
    c = connect(s.db_path)
    accepted.revoke(c, 1, aid, "bob")                  # wrong server: the SQL itself refuses
    assert c.execute("SELECT revoked_at FROM accepted_risks WHERE id = ?", (aid,)).fetchone()[0] is None
    c.close()

