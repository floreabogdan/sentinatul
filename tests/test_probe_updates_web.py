"""Probe updater, task 3: the Probe updates section of the server page ("Update now" with TOTP: the owner and
the server's manager; auto-update: owner only), and its history. The server page: the owner, and the
server's manager read-only except "Update now"."""
from __future__ import annotations

import pytest

from sentinel import auth, probeupdates, servers
from sentinel.db import connect
from tests.test_probe_releases_web import fresh_code, src  # noqa: F401  (fixture)
from tests.test_probe_updates import add_release, offered, report
from tests.test_sentinel import csrf, login, member


@pytest.fixture
def web(tmp_path, src):  # noqa: F811
    from sentinel.config import Settings
    s = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    add_release(c, 7)
    add_release(c, 8, changelog="<b>bold</b> fix")
    report(c, sid, seq=7)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at)"      # probe-fleet B16:
              " VALUES(1, 8, 'confirmed', '', '', '2026-11-24T10:00:00+00:00')")             # ran on the canary
    c.commit()
    c.close()
    from fastapi.testclient import TestClient
    from sentinel.web import create_app
    return TestClient(create_app(s)), s, sid


def rows(s, sql):
    c = connect(s.db_path)
    try:
        return [dict(r) for r in c.execute(sql)]
    finally:
        c.close()


def test_other_admin_refused(web):
    """roles-core: bob (old role 'admin' = manager of the servers that existed when he was created, not of
    meridian) neither reads meridian's server page nor updates its probe."""
    tc, s, sid = web
    login(tc, "bob")
    page = tc.get(f"/admin/servers/{sid}")
    assert page.status_code == 404 and "Probe updates" not in page.text and "Update now" not in page.text
    token = csrf(tc.get("/").text)
    assert tc.post(f"/admin/servers/{sid}/probe/update", data={"seq": "8", "code": "123456", "csrf": token}).status_code == 404
    object.__setattr__(s, "probe_auto_update", True)        # frozen dataclass; the app holds this object
    assert tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "0", "csrf": token}).status_code == 403
    assert rows(s, "SELECT * FROM probe_update_requests") == []


def test_auto_update_hidden_and_refused_while_off(web):
    """Alix (m01801): no auto-update for now; the toggle is neither shown nor accepted."""
    tc, s, sid = web
    secret = login(tc, "alix")
    page = tc.get(f"/admin/servers/{sid}").text
    assert "Update now" in page and "Auto-update" not in page and "auto-update on" not in page
    r = tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "1", "code": fresh_code(s, secret), "csrf": csrf(page)})
    assert r.status_code == 404
    assert rows(s, f"SELECT auto_update FROM servers WHERE id = {sid}") == [{"auto_update": 0}]


def test_update_now_needs_totp(web):
    tc, s, sid = web
    secret = login(tc, "alix")
    page = tc.get(f"/admin/servers/{sid}").text
    assert "Update now" in page and "&lt;b&gt;bold&lt;/b&gt; fix" in page and "<b>bold</b>" not in page
    assert "The probe accepts only releases signed by Alix's key; Sentinel cannot change the code." in page
    token = csrf(page)
    r = tc.post(f"/admin/servers/{sid}/probe/update", data={"seq": "8", "code": "000000", "csrf": token})
    assert r.status_code == 200 and "Wrong 2FA code. No update was requested." in r.text
    assert rows(s, "SELECT * FROM probe_update_requests") == []
    assert rows(s, "SELECT action FROM audit WHERE action = 'probe update refused'")
    r = tc.post(f"/admin/servers/{sid}/probe/update", data={"seq": "8", "code": fresh_code(s, secret), "csrf": token})
    assert "Update to 1.2.8 requested: the probe takes it on its next poll (≤ 1 min)." in r.text
    assert "waiting for the next poll" in r.text
    assert [(q["seq"], q["requested_by"]) for q in rows(s, "SELECT * FROM probe_update_requests")] == [(8, "alix")]


def test_update_now_refused_reason_shown(web):
    tc, s, sid = web
    secret = login(tc, "alix")
    token = csrf(tc.get(f"/admin/servers/{sid}").text)
    r = tc.post(f"/admin/servers/{sid}/probe/update", data={"seq": "7", "code": fresh_code(s, secret), "csrf": token})
    assert "1.2.7 is not newer than the installed seq 7" in r.text
    assert rows(s, "SELECT * FROM probe_update_requests") == []


def test_auto_on_needs_totp_off_does_not(web):
    tc, s, sid = web
    object.__setattr__(s, "probe_auto_update", True)
    object.__setattr__(s, "probe_canary", "meridian")
    secret = login(tc, "alix")
    token = csrf(tc.get(f"/admin/servers/{sid}").text)
    r = tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "1", "code": "", "csrf": token})
    assert "Wrong 2FA code. Auto-update stays off." in r.text
    assert rows(s, f"SELECT auto_update FROM servers WHERE id = {sid}") == [{"auto_update": 0}]
    r = tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "1", "code": fresh_code(s, secret), "csrf": token})
    assert "Auto-update on for meridian." in r.text
    assert "Turn auto-update" not in r.text         # servers-admin T7: the route stays, no page links to it
    assert "canary server: takes a release at once" in r.text          # meridian as canary here
    object.__setattr__(s, "probe_canary", "birch")      # frozen dataclass; the app holds this object
    assert "24 h after it was confirmed on birch" in tc.get(f"/admin/servers/{sid}").text
    object.__setattr__(s, "probe_canary", "meridian")
    assert rows(s, f"SELECT auto_update FROM servers WHERE id = {sid}") == [{"auto_update": 1}]
    r = tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "0", "csrf": token})
    assert "Auto-update off for meridian." in r.text
    assert rows(s, f"SELECT auto_update FROM servers WHERE id = {sid}") == [{"auto_update": 0}]
    assert tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "0", "csrf": "bad"}).status_code in (400, 403)


@pytest.mark.parametrize("status, text", [
    ({"version": "1.1.0"}, "reinstall with probe ≥ 1.2 to enable updates"),
    ({"version": "1.2.0", "release_seq": 7, "updates": "off"}, "this server&#39;s config forbids updates"),
])
def test_blocked_probe_has_no_buttons(web, status, text):
    tc, s, sid = web
    c = connect(s.db_path)
    servers.record_status(c, servers.get(c, sid), status=status)
    c.close()
    login(tc, "alix")
    page = tc.get(f"/admin/servers/{sid}").text
    assert text in page and ">Update now</button>" not in page and "Turn auto-update on" not in page


def test_history_listed_and_escaped(web):
    tc, s, sid = web
    c = connect(s.db_path)
    offered(c, sid, 8)
    report(c, sid, seq=7, update={"seq": 8, "state": "refused", "reason": "selftest failed: <script>x</script>"})
    c.close()
    login(tc, "alix")
    page = tc.get(f"/admin/servers/{sid}").text
    assert "selftest failed: &lt;script&gt;x&lt;/script&gt;" in page and "<script>x" not in page
    assert tc.get("/admin/servers/1").status_code == 200       # the local server: no probe yet


# ---------- "Update now" for the server's manager (Alix 2026-11-25) ----------

@pytest.fixture
def roles(web):
    """meridian (A) and birch (B), both with a 1.2 probe on seq 7; mm manager of meridian and viewer of birch,
    dd developer and vv viewer of meridian."""
    tc, s, sid = web
    c = connect(s.db_path)
    bid, _ = servers.add(c, "birch", "Birch", "192.0.2.11", 38501)
    report(c, bid, seq=7)
    for name in ("mm", "dd", "vv"):
        auth.create_user(c, name, "a-long-enough-password", "viewer", server_ids=())
    member(c, "mm", sid, "manager")
    member(c, "mm", bid, "viewer")
    member(c, "dd", sid, "developer")
    member(c, "vv", sid, "viewer", ["server"])
    c.close()
    return tc, s, sid, bid


def update(tc, sid, seq, code):
    return tc.post(f"/admin/servers/{sid}/probe/update", data={"seq": str(seq), "code": code, "csrf": csrf(tc.get("/").text)})


def test_can_manage_probe(roles):
    _, s, sid, bid = roles
    c = connect(s.db_path)
    u = {r["username"]: r for r in c.execute("SELECT * FROM users")}
    a, b = servers.get(c, sid), servers.get(c, bid)
    assert probeupdates.can_manage_probe(c, u["alix"], a) and probeupdates.can_manage_probe(c, u["alix"], b)
    assert probeupdates.can_manage_probe(c, u["mm"], a) and not probeupdates.can_manage_probe(c, u["mm"], b)
    assert not any(probeupdates.can_manage_probe(c, u[n], a) for n in ("dd", "vv", "bob"))
    servers.set_enabled(c, sid, False, by="test", ip=None)          # a manager role on a disabled server: nothing
    assert not probeupdates.can_manage_probe(c, u["mm"], servers.get(c, sid))
    c.close()


def test_manager_updates_his_server_with_totp(roles):
    tc, s, sid, bid = roles
    secret = login(tc, "mm")
    r = update(tc, sid, 8, "000000")
    assert r.status_code == 200 and "Wrong 2FA code. No update was requested." in r.text
    assert rows(s, "SELECT * FROM probe_update_requests") == []
    assert rows(s, "SELECT username, server_id FROM audit WHERE action = 'probe update refused'") == [
        {"username": "mm", "server_id": sid}]
    r = update(tc, sid, 8, fresh_code(s, secret, "mm"))
    assert r.status_code == 200 and "Update to 1.2.8 requested" in r.text
    assert [(q["server_id"], q["seq"], q["requested_by"]) for q in rows(s, "SELECT * FROM probe_update_requests")] \
        == [(sid, 8, "mm")]
    # not on B (viewer there): 404 (servers-admin review M-6), nothing requested; the auto toggle stays the owner's
    assert update(tc, bid, 8, fresh_code(s, secret, "mm")).status_code == 404
    object.__setattr__(s, "probe_auto_update", True)        # frozen dataclass; the app holds this object
    r = tc.post(f"/admin/servers/{sid}/probe/auto", data={"on": "1", "code": fresh_code(s, secret, "mm"),
                                                          "csrf": csrf(tc.get("/").text)})
    assert r.status_code == 403
    assert rows(s, f"SELECT auto_update FROM servers WHERE id = {sid}") == [{"auto_update": 0}]
    assert len(rows(s, "SELECT * FROM probe_update_requests")) == 1


@pytest.mark.parametrize("name, status", [("dd", 404), ("vv", 404), ("bob", 404)])   # servers-admin plan: 404
def test_developer_viewer_outsider_refused(roles, name, status):
    tc, s, sid, _ = roles
    secret = login(tc, name)
    assert update(tc, sid, 8, fresh_code(s, secret, name)).status_code == status
    assert rows(s, "SELECT * FROM probe_update_requests") == []


def test_owner_still_updates_and_sees_auto_toggle(roles):
    tc, s, sid, bid = roles
    secret = login(tc, "alix")
    assert "Update to 1.2.8 requested" in update(tc, bid, 8, fresh_code(s, secret)).text
    object.__setattr__(s, "probe_auto_update", True)
    page = tc.get(f"/admin/servers/{sid}").text
    assert ">Update now</button>" in page and "Turn auto-update on" not in page    # servers-admin T7: no auto toggle


def test_page_owner_flag_is_separate_from_manage(roles):
    """page(): a manager gets manage (the "Update now" form) but not owner (the auto-update forms of
    server.html are gated by upd.owner)."""
    _, s, sid, _ = roles
    c = connect(s.db_path)
    upd = probeupdates.page(c, servers.get(c, sid), True, auto=True)
    assert upd["manage"] and not upd["owner"]
    assert probeupdates.page(c, servers.get(c, sid), True, auto=True, owner=True)["owner"]
    c.close()


def test_manager_reads_his_server_page(roles):
    tc, s, sid, bid = roles
    object.__setattr__(s, "probe_auto_update", True)
    c = connect(s.db_path)
    c.execute(f"UPDATE servers SET auto_update = 1 WHERE id = {sid}")
    c.commit()
    c.close()
    login(tc, "mm")
    page = tc.get(f"/admin/servers/{sid}")
    assert page.status_code == 200 and "Update now" in page.text and "1.2.8 (seq 8)" in page.text
    assert f'action="/admin/servers/{sid}/key"' in page.text                # servers-admin: Generate new key
    for owner_only in ("/edit", "/rotate", "/disable", "/probe/auto", "/manager"):
        assert owner_only not in page.text
    assert tc.get(f"/admin/servers/{bid}").status_code == 404         # viewer on birch (servers-admin: 404)
    cards = tc.get("/admin/servers").text                              # servers-admin: his servers, read-only
    assert f'href="/admin/servers/{sid}"' in cards and f'href="/admin/servers/{bid}"' not in cards
    assert "Add a server" not in cards
    login(tc, "dd")
    assert tc.get(f"/admin/servers/{sid}").status_code == 404
    login(tc, "alix")
    page = tc.get(f"/admin/servers/{sid}").text
    assert all(x in page for x in ("/edit", "/key", "/disable", "/probe/policy")) and "/probe/auto" not in page


def test_timeline_probe_link_for_manager(roles):
    tc, s, sid, _ = roles
    c = connect(s.db_path)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at) VALUES(?, 8, 'confirmed',"
              " '', '', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'))", (sid,))
    c.commit()
    c.close()
    login(tc, "mm")
    assert f'href="/admin/servers/{sid}#probe"' in tc.get("/timeline?server=meridian&type=probe").text
    login(tc, "dd")
    page = tc.get("/timeline?server=meridian&type=probe").text
    assert "probe confirmed seq 8" in page and f"/admin/servers/{sid}" not in page


def test_manager_of_the_local_server_does_not_update_it(roles):
    """Sentinel's own host stays the owner's (servers-admin plan: manager only on his non-local server)."""
    tc, s, sid, _ = roles
    c = connect(s.db_path)
    member(c, "mm", 1, "manager")
    assert not probeupdates.can_manage_probe(c, c.execute("SELECT * FROM users WHERE username = 'mm'").fetchone(),
                                             servers.get(c, 1))
    c.close()
    secret = login(tc, "mm")
    page = tc.get("/admin/servers/1")                                  # servers-admin: read-only, no Update now
    assert page.status_code == 200 and "Update now" not in page.text
    assert tc.get("/admin/servers/999").status_code == 404            # unknown: same answer as not his
    assert update(tc, 1, 8, fresh_code(s, secret, "mm")).status_code == 404
    assert rows(s, "SELECT * FROM probe_update_requests") == []
