"""Multi-server part 1, task 5: server switcher, visibility and every page per chosen server."""
import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import ai, auth, hostaudit, importer, insights, servers
from sentinel.db import connect
from tests.test_phase23 import audit, settings_for
from tests.test_sentinel import csrf, login, member, vuln, write_run


@pytest.fixture
def web(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'bob'", (auth.SUPERADMIN_EMAIL,))   # the owner
    auth.create_user(c, "ana", "a-long-enough-password", "viewer", server_ids=(1,))
    member(c, "ana", 1, "developer")   # roles: these runs have no projects, only a developer sees their targets
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(2, 'meridian', 'MERIDIAN corp',"
              " '80,443,38501', 1)")
    member(c, "bob", 2)
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    importer.import_run(c, write_run(tmp_path / "in", "local", {"nginx:1": [vuln("CVE-2026-1111", sev="CRITICAL")]}))
    d = write_run(tmp_path / "in" / "meridian", "remote", {"php:8": [vuln("CVE-2026-2222", sev="CRITICAL")]})
    (d / "meta.json").write_text(json.dumps({**json.loads((d / "meta.json").read_text()), "server": "meridian"}))
    importer.import_run(c, d)
    for srv, name in ((None, "staging-host"), (servers.get(c, 2), "meridian-host")):
        out = hostaudit.audit_dir(s, srv)
        out.mkdir(parents=True, exist_ok=True)
        (out / "audit.json").write_text(json.dumps(audit(hostname=name, listeners=[
            {"proto": "tcp", "addr": "0.0.0.0", "port": 38501, "public": True, "process": "sshd"}])))
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def test_visible(web):
    _, s = web
    c = connect(s.db_path)
    admin = c.execute("SELECT * FROM users WHERE username = 'bob'").fetchone()
    viewer = c.execute("SELECT * FROM users WHERE username = 'ana'").fetchone()
    assert [r["slug"] for r in servers.visible(c, admin)] == ["redwood-staging", "meridian"]
    assert [r["slug"] for r in servers.visible(c, viewer)] == ["redwood-staging"]
    servers.set_enabled(c, 2, False)
    assert [r["slug"] for r in servers.visible(c, admin)] == ["redwood-staging"]
    c.close()


def test_viewer_sees_only_local(web):
    tc, _ = web
    login(tc, "ana")
    page = tc.get("/findings?server=meridian").text
    assert "CVE-2026-1111" in page and "CVE-2026-2222" not in page
    assert "No access to that server." in page
    assert 'name="server"' not in page                 # one server: no switcher
    page = tc.get("/findings").text                    # nothing remembered
    assert "CVE-2026-1111" in page and "No access" not in page


def test_admin_switches_and_pages_follow(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/findings").text
    assert "CVE-2026-1111" in page and "CVE-2026-2222" not in page
    assert 'id="ctx-pop"' in page and "MERIDIAN corp" in page     # other servers, same section
    assert 'href="/s/meridian/findings"' in page
    page = tc.get("/findings?server=meridian").text
    assert "CVE-2026-2222" in page and "CVE-2026-1111" not in page
    assert '<span class="ctx-t"><b>MERIDIAN corp</b>' in page
    page = tc.get("/eol", follow_redirects=False)       # remembered in the session
    assert page.headers["location"] == "/s/meridian/eol"
    page = tc.get("/s/meridian/").text
    assert "CVE-2026-2222" in page and "CVE-2026-1111" not in page and "MERIDIAN corp · " in page
    host = tc.get("/host").text
    assert "meridian-host" in host and "expected 80, 443, 38501" in host and "unexpected" not in host
    assert "sent by its probe" in tc.get("/threats").text            # logs-part5: per server, remote too
    assert "meridian-host" in tc.get("/access").text
    assert tc.get("/vuln/CVE-2026-1111").status_code == 200        # known elsewhere: no 404
    assert tc.get("/vuln/CVE-NOPE-1").status_code == 404
    page = tc.get("/host?server=redwood-staging").text   # back to the local server
    assert "staging-host" in page and "unexpected" in page          # 38501 is not expected locally
    assert "sent by its probe" not in tc.get("/threats").text


def test_mail_link_switches(web):
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/vuln/CVE-2026-2222?server=meridian").text
    assert "php:8" in page
    assert "php:8" not in tc.get("/vuln/CVE-2026-2222?server=redwood-staging").text


def test_ai_host_key_visibility(web):
    tc, _ = web
    login(tc, "ana")
    assert tc.get("/ai/note?key=host:meridian:checks").status_code == 404
    assert tc.get("/ai/note?key=host:checks").status_code == 200
    page = tc.get("/host").text
    assert tc.post("/ai/request", data={"key": "host:meridian:checks", "csrf": csrf(page)}).status_code == 404
    tc.post("/logout", data={"csrf": csrf(page)})
    login(tc, "bob")
    assert tc.get("/ai/note?key=host:meridian:checks").status_code == 200
    assert tc.get("/ai/note?key=host:nope:checks").status_code == 404


def test_vuln_notes_are_server_neutral_and_gated(web):
    tc, s = web
    c = connect(s.db_path)
    prompt = ai.vuln_prompt(c, "CVE-2026-2222")
    assert "php:8" not in prompt and "meridian" not in prompt and '"affected_places": 1' in prompt
    assert "openssl" in prompt and "1.1" in prompt
    c.close()
    login(tc, "ana")
    assert tc.get("/ai/note?key=vuln:CVE-2026-2222").status_code == 404      # only on meridian
    assert tc.get("/ai/note?key=vuln:CVE-2026-1111").status_code == 200
    page = tc.get("/host").text
    assert tc.post("/ai/request", data={"key": "vuln:CVE-2026-2222", "csrf": csrf(page)}).status_code == 404
    assert "php:8" not in tc.get("/vuln/CVE-2026-2222?server=meridian").text
    tc.post("/logout", data={"csrf": csrf(page)})
    login(tc, "bob")
    assert tc.get("/ai/note?key=vuln:CVE-2026-2222").status_code == 200


def test_no_actions_on_a_remote_server_without_allowed_kinds(web):
    # Task 9: a remote server takes only the kinds its probe reports AND its settings enable (here: none)
    tc, s = web
    login(tc, "bob")
    page = tc.get("/actions?server=meridian").text
    assert "No actions are enabled on" in page and 'action="/actions/propose"' not in page
    assert 'action="/actions/propose"' not in tc.get("/areas").text
    data = {"csrf": csrf(page), "kind": "ban_ip", "ip": "203.0.113.7", "hours": "24"}
    r = tc.post("/actions/propose", data={**data, "server_id": "2"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/actions"  # refused: back to the list
    assert "ban_ip is not enabled on" in tc.get("/actions?server=meridian").text
    tc.post("/actions/propose", data=data)                                     # no field: the session's (meridian)
    c = connect(s.db_path)
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, server_id)"
              " VALUES('a-remote', 'ban_ip', '{}', 'x', 'bob', '2026-11-24T10:00:00+00:00', 2)")
    c.commit()
    c.close()
    # the local form posted from another tab still acts on redwood-staging
    r = tc.post("/actions/propose", data={**data, "server_id": "1"}, follow_redirects=False)
    assert r.status_code == 303
    detail = tc.get("/actions/a-remote").text            # shown in the action's own server
    assert '<span class="ctx-t"><b>MERIDIAN corp</b>' in detail and 'href="/s/redwood-staging/actions"' in detail
    tc.post("/logout", data={"csrf": csrf(page)})
    login(tc, "ana")
    assert tc.get("/actions/a-remote").status_code == 404


def test_key_forms_act_on_their_own_server(web):
    tc, s = web
    login(tc, "bob")
    local_page = tc.get("/access?server=redwood-staging").text
    assert 'action="/s/redwood-staging/access/keys/remove"' in local_page or "/s/redwood-staging/access/keys/note" in local_page
    # the form posts under /s/<slug>/ now; the legacy hidden field (tabs from before the deploy) still works
    tc.get("/access?server=meridian")                       # another tab switches the session
    tok = csrf(local_page)
    r = tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": "SHA256:aaa", "key_user": "dev",
                                             "server_id": "1"}, follow_redirects=False)
    assert r.status_code == 303
    c = connect(s.db_path)
    assert [x[0] for x in c.execute("SELECT server_id FROM key_requests")] == [1]
    c.close()
    assert tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": "SHA256:aaa", "key_user": "dev",
                                                "server_id": "99"}).status_code == 404
    tc.post("/access/keys/note", data={"csrf": tok, "fingerprint": "SHA256:aaa", "note": "n", "server_id": "2"})
    tc.get("/access?server=redwood-staging")
    tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": "SHA256:aaa", "key_user": "dev",
                                         "server_id": "2"})
    c = connect(s.db_path)      # Task 9: remove_key is not enabled on meridian here, so nothing is queued there
    assert [x[0] for x in c.execute("SELECT server_id FROM key_requests")] == [1]
    c.close()


def test_switcher_target_path(web):
    """The switcher is gone (ui-redesign): a server page lists the other servers at the same section,
    a fleet page links each server to its Overview from Fleet."""
    tc, _ = web
    login(tc, "bob")
    assert 'href="/s/meridian/findings"' in tc.get("/findings", follow_redirects=True).text
    page = tc.get("/admin/servers").text
    assert 'class="serverswitch"' not in page and 'class="srvlist"' not in page


def test_vuln_note_with_other_input_is_stale(web):
    """No re-stamp any more (roles review I1): a note not written from today's prompt is stale."""
    _, s = web
    c = connect(s.db_path)
    c.execute("INSERT INTO ai_notes(key, kind, status, text, input_hash, done_at) VALUES"
              " ('vuln:CVE-2026-1111', 'vuln', 'done', 'old text', 'deadbeefdeadbeef', '2026-11-01T00:00:00+00:00')")
    c.commit()
    assert ai.stale(c, s, ai.note(c, "vuln:CVE-2026-1111"))
    c.execute("UPDATE ai_notes SET input_hash = ? WHERE key = 'vuln:CVE-2026-1111'",
              (ai._hash(ai.vuln_prompt(c, "CVE-2026-1111")),))
    c.commit()
    assert not ai.stale(c, s, ai.note(c, "vuln:CVE-2026-1111"))
    c.close()


def test_servers_page_shows_the_capability_report(web):
    """Probe 1.1 bundles carry capabilities.json; the Servers page counts them and lists the blind spots.
    Old bundles (no capabilities.json) render as before."""
    from sentinel import probeapi
    tc, s = web
    login(tc, "bob")
    old = probeapi.data_dir(s) / "probe" / "meridian" / "20261124T100000Z"
    old.mkdir(parents=True)
    page = tc.get("/admin/servers/2").text
    assert "capabilities" not in page and probeapi.capabilities(s, "meridian") is None
    new = probeapi.data_dir(s) / "probe" / "meridian" / "20261124T110000Z"
    new.mkdir()
    (new / "capabilities.json").write_text(json.dumps({"schema": 1, "user": "alix", "as_root": False, "collectors": {
        "sshd_config": {"status": "denied", "reason": "/etc/ssh/sshd_config not readable"},
        "firewall": {"status": "missing-tool", "reason": "no ufw/iptables/nft"},
        "users": {"status": "ok", "reason": ""}, "certs": {"status": "empty", "reason": ""},
        "odd": {"status": "<script>", "reason": "x"}}}))
    caps = probeapi.capabilities(s, "meridian")
    assert caps["counts"] == {"ok": 1, "empty": 1, "denied": 1, "missing-tool": 1, "error": 1, "partial": 0}
    assert [g["name"] for g in caps["gaps"]] == ["firewall", "odd", "sshd_config"]
    page = tc.get("/admin/servers/2").text
    assert "1 denied" in page and "sshd_config: denied" in page and "plain user alix" in page
    assert "<script>" not in page
    assert "sshd_config: denied" in tc.get("/admin/servers/2").text


def test_capabilities_are_parsed_defensively(web):
    from sentinel import probeapi
    _, s = web
    d = probeapi.data_dir(s) / "probe" / "meridian" / "20261124T120000Z"
    d.mkdir(parents=True)
    f = d / "capabilities.json"
    for bad in ("[]", "not json", json.dumps({"collectors": []}), json.dumps({"collectors": {"a": 1}}) + " " * (70 << 10)):
        f.write_text(bad)
        assert probeapi.capabilities(s, "meridian") is None, bad[:20]
    many = {f"c{i:03}": {"status": "denied", "reason": 5} for i in range(250)}
    many.update({"x" * 80: {"status": "ok"}, "Bad Name": {"status": "ok"}, "fine": "oops"})
    f.write_text(json.dumps({"collectors": many, "user": ["x"], "as_root": "no"}))
    caps = probeapi.capabilities(s, "meridian")
    assert sum(caps["counts"].values()) <= 200 and caps["skipped"] >= 53
    assert caps["gaps"][0]["reason"] == "" and caps["user"] == "" and caps["as_root"] is None


def test_unknown_updates_and_reboot_are_not_shown_as_ok(web):
    tc, s = web
    login(tc, "bob")
    srv = servers.get(connect(s.db_path), 2)
    up = {"packages": [], "security": None, "lists_updated": None, "reboot_required": None, "reboot_pkgs": []}
    (hostaudit.audit_dir(s, srv) / "audit.json").write_text(json.dumps(audit(hostname="meridian-host", updates=up)))
    hostaudit._cache.clear()
    data = json.loads((hostaudit.audit_dir(s, srv) / "audit.json").read_text())
    rows = [c for c in hostaudit.checks(data, s, srv) if c["area"] == "updates"]
    assert [(c["level"], c["title"]) for c in rows] == [("warn", "Security updates not checked")]
    page = tc.get("/host?server=meridian").text
    assert '<div class="v">unknown</div>\n<div class="d">not checked on this host</div>' in page
    assert "reboot status unknown" in page


def test_dashboard_all_good_line_needs_a_known_reboot_state(web, tmp_path):
    tc, s = web
    login(tc, "bob")
    # the dashboard calls a run older than 36 h stale (which also hides the all-good line):
    # keep the fixture runs fresh relative to today so only the reboot state decides
    now = dt.datetime.now(dt.timezone.utc)
    c = connect(s.db_path)
    c.execute("UPDATE runs SET collected_at = ?", (now.strftime("%Y-%m-%dT%H:%M:%SZ"),))
    c.commit()
    c.close()
    insights._cache.clear()
    page = tc.get("/?server=meridian").text
    assert "older than 36 hours" not in page
    assert "Reboot status unknown" not in page and "All targets scanned" in page
    d = write_run(tmp_path / "in2" / "meridian", "remote2", {})
    meta = json.loads((d / "meta.json").read_text())
    meta.update(server="meridian", kernel_info={"release": "5.14.0-570.el9.x86_64", "reboot_required": None},
                collected_at=(now + dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    (d / "meta.json").write_text(json.dumps(meta))
    c = connect(s.db_path)
    importer.import_run(c, d)
    c.close()
    insights._cache.clear()
    page = tc.get("/?server=meridian").text
    assert "older than 36 hours" not in page        # fresh run: the reboot state alone hides the line
    assert "Reboot status unknown" in page and "All targets scanned" not in page
