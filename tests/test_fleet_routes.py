"""Probe fleet B12: Pause / Resume / Decommission / Archive without the probe on the server page.
Pause and resume: owner and the server's manager (TOTP); decommission and archive: owner only."""
import datetime as dt
import json

import pyotp

from sentinel import access, servers

from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf

NEW = {"version": "1.3.0", "state": "running", "commands": ["pause", "decommission", "set-token"]}
OLD = {"version": "1.2.0"}


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def code(c, tc):
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def status(c, info, sid=2):
    c.execute("UPDATE servers SET probe_info = ? WHERE id = ?", (json.dumps(info), sid))
    c.commit()


def row(c, sid=2):
    return c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def manager(c, name="mm", sid=2):
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0], sid,
                      "manager", "test")
    c.commit()


def audits(c, action):
    return [tuple(r) for r in c.execute("SELECT server_id, username FROM audit WHERE action = ?", (action,))]


def test_owner_pause_and_resume(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert 'id="lifecycle"' in page and "/admin/servers/2/pause" in page and "Active" in page
    r = post(own, "/admin/servers/2/pause", code=code(c, own))
    assert r.status_code == 303 and r.headers["location"] == "/s/meridian/settings/danger"
    assert row(c)["probe_command"] == "pause" and row(c)["command_by"] == "own"
    assert audits(c, "probe pause requested") == [(2, "own")]
    page = own.get("/admin/servers/2").text
    assert "Pause requested" in page and "Paused since" in page and "/admin/servers/2/resume" in page
    status(c, dict(NEW, state="paused"))
    assert "Paused" in own.get("/admin/servers/2").text
    r = post(own, "/admin/servers/2/resume", code=code(c, own))
    assert r.status_code == 303 and row(c)["probe_command"] is None
    assert audits(c, "probe resume requested") == [(2, "own")]
    assert "Resume requested" in own.get("/admin/servers/2").text


def test_pause_needs_a_good_code(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/2/pause", code="000000")
    assert r.status_code == 303 and row(c)["probe_command"] is None
    assert audits(c, "probe pause refused") == [(2, "own")]
    assert "Wrong 2FA code." in own.get("/admin/servers/2").text


def test_pause_shares_the_step_up_lockout(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    own = as_user(app, "own")
    for _ in range(5):
        post(own, "/admin/servers/2/pause", code="000000")
    r = post(own, "/admin/servers/2/pause", code=code(c, own))             # right code, but locked
    assert r.status_code == 303 and row(c)["probe_command"] is None
    assert post(own, "/admin/servers/2/key", code=code(c, own)).status_code == 303   # the key form too


def test_fleet_refusals_count_in_the_shared_lockout(tmp_path):
    """rel-1.3.0 merge: the fleet forms use auth.step_up, so their refusals lock every 2FA action (action
    approval, own reset, probe key...) and a lock from those blocks the fleet forms too."""
    from sentinel import auth
    from sentinel.routes import fleet
    assert {fleet.PAUSE_REFUSED, fleet.DECOMMISSION_REFUSED, fleet.ARCHIVE_REFUSED} <= set(auth.STEP_UP_REFUSED)
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    own = as_user(app, "own")
    for _ in range(auth.STEP_UP_LIMIT):
        post(own, "/admin/servers/2/decommission", confirm="meridian", code="000000")
    r = post(own, "/admin/servers/2/pause", code=code(c, own))             # right code, but locked
    assert r.status_code == 303 and row(c)["probe_command"] is None
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = ?", (auth.STEP_UP_LOCKED,)).fetchone()[0] == 1


def test_manager_pauses_but_never_decommissions(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    mm = as_user(app, "mm")
    assert post(mm, "/admin/servers/2/pause", code=code(c, mm)).status_code == 404    # not his yet
    manager(c)
    page = mm.get("/admin/servers/2").text
    assert "/admin/servers/2/pause" in page and "/admin/servers/2/decommission" not in page
    assert "/admin/servers/2/archive" not in page
    assert post(mm, "/admin/servers/2/pause", code=code(c, mm)).status_code == 303
    assert row(c)["probe_command"] == "pause" and row(c)["command_by"] == "mm"
    assert post(mm, "/admin/servers/2/resume", code=code(c, mm)).status_code == 303
    assert row(c)["probe_command"] is None
    r = post(mm, "/admin/servers/2/decommission", confirm="meridian", code=code(c, mm))
    assert r.status_code == 403 and row(c)["probe_command"] is None
    c.execute("UPDATE servers SET last_poll_at = '2020-01-01T00:00:00+00:00', last_upload_at = NULL WHERE id = 2")
    c.commit()
    assert post(mm, "/admin/servers/2/archive", code=code(c, mm)).status_code == 403
    assert row(c)["archived_at"] is None


def test_others_get_404(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    for name in ("dd", "vv", "dn", "out", "vs"):
        tc = as_user(app, name)
        for path in ("pause", "resume", "decommission", "archive"):
            r = post(tc, f"/admin/servers/2/{path}", code=code(c, tc), confirm="meridian")
            assert r.status_code == 404, (name, path)
    assert row(c)["probe_command"] is None and row(c)["archived_at"] is None


def test_developer_member_cannot_pause(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = 'dd'").fetchone()[0], 2, "developer", "t")
    c.commit()
    dd = as_user(app, "dd")
    assert "/admin/servers/2/pause" not in dd.get("/admin/servers/2").text
    assert post(dd, "/admin/servers/2/pause", code=code(c, dd)).status_code == 404


def test_local_server_has_no_lifecycle(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW, sid=1)
    own = as_user(app, "own")
    assert 'id="lifecycle"' not in own.get("/admin/servers/1").text
    assert post(own, "/admin/servers/1/pause", code=code(c, own)).status_code == 400
    assert post(own, "/admin/servers/1/decommission", confirm="redwood-staging", code=code(c, own)).status_code == 400


def test_old_probe_buttons_disabled(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, OLD)
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert "The probe is too old: press Update now first." in page and "disabled" in page
    post(own, "/admin/servers/2/pause", code=code(c, own))
    post(own, "/admin/servers/2/decommission", confirm="meridian", code=code(c, own))
    assert row(c)["probe_command"] is None
    assert "The probe is too old" in own.get("/admin/servers/2").text


def test_decommission_needs_the_slug(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    c.execute("UPDATE servers SET last_poll_at = ? WHERE id = 2", (servers._now(),))    # alive
    c.commit()
    own = as_user(app, "own")
    assert "Type the server name (meridian)" in own.get("/admin/servers/2").text
    r = post(own, "/admin/servers/2/decommission", confirm="mse", code=code(c, own))
    assert r.status_code == 303 and row(c)["probe_command"] is None
    assert audits(c, "probe decommission requested") == []
    r = post(own, "/admin/servers/2/decommission", confirm="meridian", code="000000")
    assert row(c)["probe_command"] is None and audits(c, "probe decommission refused") == [(2, "own")]
    r = post(own, "/admin/servers/2/decommission", confirm=" meridian ", code=code(c, own))
    assert r.status_code == 303 and row(c)["probe_command"] == "decommission"
    assert audits(c, "probe decommission requested") == [(2, "own")]
    page = own.get("/admin/servers/2").text
    assert "Decommission requested" in page and "/admin/servers/2/decommission" not in page
    assert "/admin/servers/2/pause" not in page and "/admin/servers/2/archive" not in page    # not yet: 2 h
    post(own, "/admin/servers/2/pause", code=code(c, own))
    assert row(c)["probe_command"] == "decommission"                                     # no way back


def test_archive_without_probe_after_two_hours(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    own = as_user(app, "own")
    c.execute("UPDATE servers SET last_poll_at = ? WHERE id = 2", (servers._now(),))
    c.commit()
    assert post(own, "/admin/servers/2/archive", code=code(c, own)).status_code == 303
    assert row(c)["archived_at"] is None                                                  # alive, not asked
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3)).isoformat(timespec="seconds")
    c.execute("UPDATE servers SET probe_command = 'decommission', command_by = 'own', command_at = ? WHERE id = 2",
              (old,))
    c.commit()
    assert "/admin/servers/2/archive" in own.get("/admin/servers/2").text
    r = post(own, "/admin/servers/2/archive", code=code(c, own))
    assert r.status_code == 303 and r.headers["location"] == "/admin/servers#archive"
    r = row(c)
    assert r["archived_by"] == "own" and r["enabled"] == 0 and r["token_hash"] is None and r["probe_command"] is None
    assert audits(c, "server archived") == [(2, "own")]


def test_archive_probe_without_commands_needs_the_tick(tmp_path):
    """review M-3: a 1.2 probe that polls can't be decommissioned; the owner archives it at once, warned that
    it stays installed with its ban rules, with the tick and TOTP; a manager never."""
    app, s, c = roles_app(tmp_path)
    status(c, OLD)
    c.execute("UPDATE servers SET last_poll_at = ?, last_upload_at = ? WHERE id = 2", (servers._now(), servers._now()))
    c.commit()
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert "/admin/servers/2/archive" in page and "archiving does NOT stop it" in page and 'name="probe_left"' in page
    r = post(own, "/admin/servers/2/archive", code=code(c, own))                       # no tick
    assert r.status_code == 303 and row(c)["archived_at"] is None
    r = post(own, "/admin/servers/2/archive", code="000000", probe_left="1")             # bad code
    assert row(c)["archived_at"] is None and audits(c, "server archive refused") == [(2, "own")]
    manager(c)
    mm = as_user(app, "mm")
    assert post(mm, "/admin/servers/2/archive", code=code(c, mm), probe_left="1").status_code == 403
    r = post(own, "/admin/servers/2/archive", code=code(c, own), probe_left="1")
    assert r.status_code == 303 and r.headers["location"] == "/admin/servers#archive"
    assert row(c)["archived_by"] == "own" and row(c)["token_hash"] is None


def test_archived_server_refuses_lifecycle_posts(tmp_path):
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    servers.archive(c, 2, "own", {"ban_removed": False, "detail": "nginx -t failed"})
    own = as_user(app, "own")
    for path in ("pause", "resume", "decommission", "archive"):
        assert post(own, f"/admin/servers/2/{path}", code=code(c, own), confirm="meridian").status_code == 409, path
    page = own.get("/admin/servers/2").text
    assert "Archived" in page and "The ban rules were NOT removed" in page and "nginx -t failed" in page
    assert "/admin/servers/2/pause" not in page


def test_pause_mails_the_owner(tmp_path, monkeypatch):
    sent = []
    from sentinel import mailer
    monkeypatch.setattr(mailer, "lifecycle_mail", lambda conn, st, srv, event, by, report=None:
                        sent.append((srv["slug"], event, by)) or "ok")
    app, s, c = roles_app(tmp_path)
    status(c, NEW)
    manager(c)
    mm = as_user(app, "mm")
    post(mm, "/admin/servers/2/pause", code=code(c, mm))
    post(mm, "/admin/servers/2/resume", code=code(c, mm))
    own = as_user(app, "own")
    post(own, "/admin/servers/2/decommission", confirm="meridian", code=code(c, own))
    assert sent == [("meridian", "paused", "mm"), ("meridian", "resumed", "mm"), ("meridian", "decommission_requested", "own")]
