"""Cloudflare plan Task 5: /admin/cloudflare (owner: every connection; manager: his own; others 403)."""
import logging

import pyotp
import pytest

from sentinel import auth, cloudflare, exposure, hostaudit, menu
from tests.cf_fake import ACC, KEY, TOKEN, WRITE, standard
from tests.roles_fixture import as_user, roles_app

NAME = "Acme edge"                       # not "Redwood": the page logo says that
SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else [])
    fake = standard()
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)       # the routes pass it to cfapi
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    return a, s, c, fake


def form(tc, c, **kw):
    """csrf + a fresh code (ruling F2: one login per test; the login spent the current code, so forget it)."""
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return {"csrf": tc.get("/admin/cloudflare").text.split('name="csrf" value="')[1].split('"')[0],
            "code": pyotp.TOTP(tc.secret).now(), **kw}


def add(tc, c):
    return tc.post("/admin/cloudflare", data=form(tc, c, name=NAME, account_id=ACC, token=TOKEN),
                   follow_redirects=False)


def test_access(env):
    a, s, c, _ = env
    for name, status in (("own", 200), ("mm", 200), ("dd", 403), ("vv", 403), ("out", 403)):
        assert as_user(a, name).get("/admin/cloudflare").status_code == status, name


def test_add_then_detail_then_manager_does_not_see_it(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    r = add(tc, c)
    assert r.status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    assert r.headers["location"] == f"/admin/cloudflare/{cid}"
    page = tc.get(f"/admin/cloudflare/{cid}").text
    assert "example.com" in page and "alpha.example.com" in page and "cfat_…RRRR" in page
    assert "Free" in page and "Pro" in page
    assert f"/hooks/cloudflare/{c.execute('SELECT hook_id FROM cf_conns').fetchone()[0]}" in page
    assert NAME in tc.get("/admin/cloudflare").text
    mm = as_user(a, "mm")
    listing = mm.get("/admin/cloudflare").text
    assert NAME not in listing and f"/admin/cloudflare/{cid}" not in listing
    assert mm.get(f"/admin/cloudflare/{cid}").status_code == 404
    assert mm.post(f"/admin/cloudflare/{cid}/delete", data=form(mm, c)).status_code == 404
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 1


def test_manager_manages_his_own(env):
    a, s, c, _ = env
    mm = as_user(a, "mm")
    assert add(mm, c).status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    assert NAME in mm.get("/admin/cloudflare").text
    assert mm.get(f"/admin/cloudflare/{cid}").status_code == 200
    assert NAME in as_user(a, "own").get("/admin/cloudflare").text      # the owner sees every connection


def test_add_needs_fresh_code(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    r = tc.post("/admin/cloudflare", data={**form(tc, c, name="R", account_id=ACC, token=TOKEN), "code": "000000"})
    assert r.status_code == 200 and auth.STEP_UP_TEXT["wrong"] in r.text
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare token refused'").fetchone()[0] == 1


def test_refusal_is_shown(env):
    a, s, c, fake = env
    tc = as_user(a, "own")
    r = tc.post("/admin/cloudflare", data=form(tc, c, name="R", account_id=ACC, token="not a token"))
    assert r.status_code == 200 and "does not look like a Cloudflare API token" in r.text
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_token_that_cannot_see_the_account_is_refused(env):
    a, s, c, fake = env
    fake.on("GET", "/user/tokens/verify", {"success": True, "errors": [], "messages": [],
                                           "result": {"id": "u1", "status": "active"}})
    tc = as_user(a, "own")
    r = tc.post("/admin/cloudflare", data=form(tc, c, name="R", account_id=ACC, token="cfut_" + "U" * 40))
    assert r.status_code == 200 and "This token cannot see that Cloudflare account." in r.text
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_tokens_never_shown_logged_or_audited(env, caplog):
    a, s, c, fake = env
    caplog.set_level(logging.DEBUG)
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    tc.post(f"/admin/cloudflare/{cid}/write", data=form(tc, c, token=WRITE))
    assert c.execute("SELECT write_hint FROM cf_conns").fetchone()[0] == "cfat_…WWWW"
    r = tc.post(f"/admin/cloudflare/{cid}/hook", data=form(tc, c))
    secret = r.text.split('data-test="cf-hook-secret">')[1].split("<")[0]
    assert len(secret) >= 40                                         # shown once, on this answer
    again = tc.get(f"/admin/cloudflare/{cid}").text
    assert secret not in again
    pages = again + tc.get("/admin/cloudflare").text + tc.get("/audit").text
    dumps = " ".join(str(tuple(r)) for t in ("audit", "events") for r in c.execute(f"SELECT * FROM {t}"))
    for needle in (TOKEN, WRITE, secret):
        assert needle not in pages and needle not in dumps and needle not in caplog.text
    acts = {r[0] for r in c.execute("SELECT action FROM audit")}
    assert {"cloudflare connection added", "cloudflare write token set", "cloudflare webhook secret made"} <= acts


def test_write_token_cleared(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    tc.post(f"/admin/cloudflare/{cid}/write", data=form(tc, c, token=WRITE))
    r = tc.post(f"/admin/cloudflare/{cid}/write/clear", data=form(tc, c), follow_redirects=False)
    assert r.status_code == 303
    assert tuple(c.execute("SELECT write_enc, write_hint FROM cf_conns").fetchone()) == (None, None)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare write token removed'").fetchone()[0] == 1


def test_delete_and_refresh(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    assert tc.post(f"/admin/cloudflare/{cid}/refresh", data={"csrf": form(tc, c)["csrf"]},
                   follow_redirects=False).status_code == 303
    r = tc.post(f"/admin/cloudflare/{cid}/delete", data={**form(tc, c), "code": "000000"})
    assert auth.STEP_UP_TEXT["wrong"] in r.text
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 1
    assert tc.post(f"/admin/cloudflare/{cid}/delete", data=form(tc, c), follow_redirects=False).status_code == 303
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'cloudflare%'")]
    assert "cloudflare zones refreshed" in acts and "cloudflare connection deleted" in acts


def test_no_key_shows_empty_state(tmp_path, monkeypatch):
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key="")
    page = as_user(a, "own").get("/admin/cloudflare").text
    assert "SENTINEL_SECRETS_KEY" in page and 'name="token"' not in page


def test_menu_entry(env):
    a, s, c, _ = env
    assert 'href="/admin/cloudflare"' in as_user(a, "own").get("/admin/cloudflare").text
    assert 'href="/admin/cloudflare"' in as_user(a, "mm").get("/admin/cloudflare").text
    assert menu.active_key("admin", "/admin/cloudflare") == menu.active_key("admin", "/admin/cloudflare/3") == "cloudflare"


def test_expiring():
    import datetime as dt
    now = dt.datetime(2027, 6, 1, tzinfo=dt.timezone.utc)
    row = {"token_expires": "2027-06-19T00:00:00Z", "write_expires": "2027-12-01T00:00:00Z"}
    assert cloudflare.expiring(row, now) == ["read"]
    assert cloudflare.expiring({"token_expires": None, "write_expires": "2027-06-02T00:00:00"}, now) == ["write"]
    assert cloudflare.expiring({"token_expires": "junk", "write_expires": None}, now) == []


# ---- final batch A (2026-12-01): rulings F24/F27, the add form, refusals, the webhook URL, delete, read token

def test_manager_sees_only_the_sites_and_insights_of_his_servers(env, monkeypatch):
    a, s, c, _ = env
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else
                        {"gamma.example.com": "gamma"} if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else
                        ["gamma.example.com"] if srv["id"] == 2 else [])
    mm = as_user(a, "mm")                                       # manager of server 1 only
    assert add(mm, c).status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    assert c.execute("SELECT 1 FROM cf_sites WHERE site = 'gamma.example.com'").fetchone()
    for iid, subject in (("i1", "alpha.example.com"), ("i2", "gamma.example.com"), ("i3", "someone@example.com")):
        c.execute("INSERT INTO cf_insights(conn_id, issue_id, subject, issue_type, severity, text)"
                  " VALUES(?, ?, ?, ?, 'low', ?)", (cid, iid, subject, f"type_{iid}", f"text {iid}"))
    c.commit()
    page = mm.get(f"/admin/cloudflare/{cid}").text
    assert "alpha.example.com" in page and "type_i1" in page
    assert "gamma.example.com" not in page and "type_i2" not in page and "type_i3" not in page
    page = as_user(a, "own").get(f"/admin/cloudflare/{cid}").text    # the owner: all of them
    assert "gamma.example.com" in page and "type_i2" in page and "type_i3" in page


def test_insights_are_one_row_per_type_with_the_subjects_folded(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    assert add(tc, c).status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    for n in range(5):
        c.execute("INSERT INTO cf_insights(conn_id, issue_id, subject, issue_type, severity, text)"
                  " VALUES(?, ?, ?, 'hsts_not_enabled', 'medium', '')", (cid, f"h{n}", f"s{n}.example.com"))
    c.execute("INSERT INTO cf_insights(conn_id, issue_id, subject, issue_type, severity, text) VALUES(?, 'm', "
              "'x@example.com', 'mfa_not_enabled', 'medium', 'security_center.checks.mfa.resolution_button')", (cid,))
    c.commit()
    page = tc.get(f"/admin/cloudflare/{cid}").text
    assert "6 open · 2 types" in page and "HSTS off" in page and "Users without 2FA" in page
    assert page.count("hsts_not_enabled") == 1 and "+2 more" in page and "s4.example.com" in page
    assert "security_center.checks" not in page                  # an untranslated key is not shown


def test_add_form_keeps_name_and_account_after_a_refusal_never_the_token(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    bad = "cfat_" + "Z" * 10                                      # too short: refused before any call
    r = tc.post("/admin/cloudflare", data=form(tc, c, name=NAME, account_id=ACC, token=bad))
    assert r.status_code == 200 and f'value="{NAME}"' in r.text and f'value="{ACC}"' in r.text
    assert bad not in r.text
    r = tc.post("/admin/cloudflare", data={**form(tc, c, name=NAME, account_id=ACC, token=TOKEN), "code": "000000"})
    assert auth.STEP_UP_TEXT["wrong"] in r.text and f'value="{NAME}"' in r.text and TOKEN not in r.text


def test_every_post_needs_the_form_token(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    for path in ("", f"/{cid}/token", f"/{cid}/write", f"/{cid}/write/clear", f"/{cid}/hook", f"/{cid}/refresh",
                 f"/{cid}/delete"):
        data = {**form(tc, c, name="X", account_id=ACC, token=TOKEN), "csrf": "bad"}
        assert tc.post(f"/admin/cloudflare{path}", data=data).status_code == 400, path
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 1
    assert not c.execute("SELECT 1 FROM audit WHERE action LIKE 'cloudflare%' AND action != 'cloudflare connection"
                         " added'").fetchone()


def test_wrong_code_on_token_write_and_webhook_changes_nothing(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    before = tuple(c.execute("SELECT token_enc, write_enc, hook_hash FROM cf_conns").fetchone())
    for path in ("token", "write", "hook"):
        r = tc.post(f"/admin/cloudflare/{cid}/{path}", data={**form(tc, c, token=WRITE), "code": "000000"})
        assert r.status_code == 200 and auth.STEP_UP_TEXT["wrong"] in r.text, path
        assert 'data-test="cf-hook-secret"' not in r.text
    assert tuple(c.execute("SELECT token_enc, write_enc, hook_hash FROM cf_conns").fetchone()) == before
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare token refused'").fetchone()[0] == 3


def test_a_connection_the_manager_cannot_see_is_404_on_every_post(env):
    a, s, c, _ = env
    add(as_user(a, "own"), c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    mm = as_user(a, "mm")
    for path in ("token", "write", "write/clear", "hook", "refresh"):
        assert mm.post(f"/admin/cloudflare/{cid}/{path}", data=form(mm, c, token=WRITE)).status_code == 404, path
    assert c.execute("SELECT write_enc, hook_hash FROM cf_conns").fetchone()[:] == (None, None)


def test_webhook_url_without_base_url_says_how_to_get_the_full_one(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(cloudflare, "TRANSPORT", standard().transport)
    for base, note in (("", True), ("https://sentinel.example", False)):
        (tmp_path / (base and "b" or "e")).mkdir()
        a, s, c = roles_app(tmp_path / (base and "b" or "e"), cloudflare=True, secrets_key=KEY, base_url=base)
        tc = as_user(a, "own")
        add(tc, c)
        cid, hook = c.execute("SELECT id, hook_id FROM cf_conns").fetchone()
        page = tc.get(f"/admin/cloudflare/{cid}").text
        assert f"{base}/hooks/cloudflare/{hook}" in page
        assert ("Set SENTINEL_BASE_URL to show the full URL." in page) is note, base


def test_delete_refused_while_an_edge_block_is_open(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    for kind, status, refused in (("block", "proposed", True), ("block", "queued", True), ("unblock", "queued", True),
                                  ("block", "done", True), ("block", "lifted", False), ("unblock", "done", False),
                                  ("block", "failed", False), ("block", "rejected", False)):
        c.execute("DELETE FROM cf_blocks")
        c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at)"
                  " VALUES('b1', ?, ?, '45.155.205.233/32', 24, ?, 'own', '2026-12-01T00:00:00+00:00')",
                  (cid, kind, status))
        c.commit()
        if refused:
            r = tc.post(f"/admin/cloudflare/{cid}/delete", data=form(tc, c), follow_redirects=False)
            assert r.status_code == 200 and "Lift its edge blocks first." in r.text, (kind, status)
            assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 1
        else:
            cloudflare.check_deletable(c, cid)                       # no error
    assert not c.execute("SELECT 1 FROM audit WHERE action = 'cloudflare connection deleted'").fetchone()
    assert tc.post(f"/admin/cloudflare/{cid}/delete", data=form(tc, c), follow_redirects=False).status_code == 303


def test_replace_read_token_keeps_the_data(env):
    a, s, c, fake = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    c.execute("UPDATE cf_conns SET expiry_warned = '2026-11-30T00:00:00+00:00'")
    c.commit()
    sites, hook = c.execute("SELECT COUNT(*) FROM cf_sites").fetchone()[0], c.execute(
        "SELECT hook_id FROM cf_conns").fetchone()[0]
    new = "cfat_" + "N" * 40
    fake.on("GET", "/user/tokens/verify", {"success": True, "errors": [], "messages": [],
                                           "result": {"id": "u1", "status": "active"}})
    r = tc.post(f"/admin/cloudflare/{cid}/token", data=form(tc, c, token="cfut_" + "U" * 40))
    assert "This token cannot see that Cloudflare account." in r.text      # ruling F20, as on add
    r = tc.post(f"/admin/cloudflare/{cid}/token", data=form(tc, c, token=new), follow_redirects=False)
    assert r.status_code == 303
    row = c.execute("SELECT * FROM cf_conns").fetchone()
    assert row["token_hint"] == "cfat_…NNNN" and row["hook_id"] == hook and row["expiry_warned"] is None
    assert cloudflare.token(c, s, cid) == new
    assert c.execute("SELECT COUNT(*) FROM cf_sites").fetchone()[0] == sites
    audits = " ".join(str(tuple(r)) for r in c.execute("SELECT * FROM audit"))
    assert "cloudflare read token replaced" in audits and new not in audits
    assert 'action="/admin/cloudflare/%d/token"' % cid in tc.get(f"/admin/cloudflare/{cid}").text


def test_expired_tokens_say_expired_on_the_pages(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    c.execute("UPDATE cf_conns SET token_expires = '2020-01-01T00:00:00Z', write_hint = 'cfat_…WWWW',"
              " write_expires = '2020-01-02T00:00:00Z'")
    c.commit()
    page = tc.get(f"/admin/cloudflare/{cid}").text
    assert page.count('<span class="tag kev">expired</span>') == 2 and "expires soon" not in page
    assert "expired 2020-01-01" in page
    assert '<span class="tag kev">expired</span>' in tc.get("/admin/cloudflare").text
    import datetime as dt
    now = dt.datetime(2027, 6, 1, tzinfo=dt.timezone.utc)
    assert cloudflare.expired({"token_expires": "2027-05-31T00:00:00Z", "write_expires": "2027-06-19T00:00:00Z"},
                              now) == ["read"]


# ---- final review (2026-12-01): M1, M2

def test_manager_sees_only_the_webhooks_of_his_sites(env, monkeypatch):
    """M1: "Last webhooks" is filtered like the insights: a manager sees a hook about a site on a server he sees;
    one about another server's site, an unmapped one and the test message are the owner's only."""
    a, s, c, _ = env
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else
                        {"gamma.example.com": "gamma"} if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else
                        ["gamma.example.com"] if srv["id"] == 2 else [])
    mm = as_user(a, "mm")                                       # manager of server 1 only
    assert add(mm, c).status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    for n, (alert, zone, target) in enumerate((("ddos", "example.com", "alpha.example.com"),
                                               ("ddos", "example.com", "gamma.example.com"),
                                               ("ddos", "", "elsewhere.example.org"),
                                               ("test", "", ""))):
        c.execute("INSERT INTO cf_hooks(conn_id, received_at, alert_type, alert_event, correlation, name, text, zone,"
                  " target, mapped) VALUES(?, '2026-12-01T10:00:00', ?, '', ?, '', ?, ?, ?, 0)",
                  (cid, alert, f"c{n}", f"hooktext{n}", zone, target))
    c.commit()
    page = mm.get(f"/admin/cloudflare/{cid}").text
    assert "hooktext0" in page
    assert not any(f"hooktext{n}" in page for n in (1, 2, 3))
    page = as_user(a, "own").get(f"/admin/cloudflare/{cid}").text
    assert all(f"hooktext{n}" in page for n in range(4))


def test_read_zones_again_is_refused_while_a_round_runs_and_twice_a_minute(env):
    """M2: the route takes the daily round's lock (busy: the message, no round, no audit) and runs once a minute."""
    a, s, c, fake = env
    tc = as_user(a, "own")
    add(tc, c)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]

    def refresh():
        return tc.post(f"/admin/cloudflare/{cid}/refresh", data={"csrf": form(tc, c)["csrf"]}, follow_redirects=False)

    def rounds():
        return c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare zones refreshed'").fetchone()[0]
    fake.calls.clear()
    with cloudflare._lock:
        r = refresh()
    assert r.status_code == 200 and cloudflare.BUSY in r.text and rounds() == 0 and fake.calls == []
    assert refresh().status_code == 303 and rounds() == 1
    r = refresh()
    assert r.status_code == 200 and "less than a minute ago" in r.text and rounds() == 1
