"""Every POST of sentinel/routes/servers.py × every kind of user (servers-admin plan, Task 8).

The owner may do everything; a server's manager only "Generate new key" and the probe "Update now", and only on
his non-local server; everyone else gets 403 or 404 and changes nothing; anonymous requests go to /login."""
import pyotp
import pytest
from fastapi.testclient import TestClient

from sentinel import access

from tests.roles_fixture import as_user, roles_app
from tests.test_probe_updates import add_release, report
from tests.test_sentinel import csrf

# (name, path, form) in an order the owner can run one after the other
POSTS = [
    ("add", "/admin/servers/add", {"slug": "matrix", "address": "10.9.9.9", "ssh_port": "22"}),
    ("edit", "/admin/servers/2/edit", {"note": "matrix"}),
    ("manager", "/admin/servers/2/manager", {"user_id": "DN"}),
    ("key", "/admin/servers/2/key", {"code": "TOTP"}),
    ("probe/update", "/admin/servers/2/probe/update", {"seq": "88", "code": "TOTP"}),
    ("probe/auto", "/admin/servers/2/probe/auto", {"on": "0"}),
    ("probe/policy", "/admin/servers/2/probe/policy", {"policy": "off"}),
    ("disable", "/admin/servers/2/disable", {}),
    ("enable", "/admin/servers/2/enable", {}),
    ("indicators", "/admin/servers/2/indicators", {"enabled": "1"}),       # probe 1.4 switches: owner only
    ("yank", "/admin/probe-releases/88/yank", {"confirm": "1.2.88", "code": "TOTP"}),
    ("restore", "/admin/probe-releases/86/restore", {"code": "TOTP"}),
]
MANAGER_MAY = {"key", "probe/update"}


def setup(tmp_path):
    app, s, c = roles_app(tmp_path)
    object.__setattr__(s, "probe_auto_update", True)     # so /probe/auto answers instead of a blanket 404
    add_release(c, 86, yanked_at="2026-11-24T11:00:00+00:00", yanked_by="own")    # for "restore"
    add_release(c, 87)
    add_release(c, 88)
    report(c, 2, seq=87)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at)"      # B16: confirmed on
              " VALUES(1, 88, 'confirmed', '', '', '2026-11-24T10:00:00+00:00')")             # the canary
    c.commit()
    mm = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    access.set_member(c, mm, 2, "manager", "test")       # mm: manager of redwood-staging (local) and of meridian
    return app, s, c


def send(c, tc, path, form):
    data = dict(form)
    for k, v in data.items():
        if v == "TOTP":
            c.execute("UPDATE users SET totp_last = 0")
            c.commit()
            data[k] = pyotp.TOTP(tc.secret).now()
        elif v == "DN":
            data[k] = str(c.execute("SELECT id FROM users WHERE username = 'dn'").fetchone()[0])
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def snapshot(c):
    return ([tuple(r) for r in c.execute("SELECT * FROM servers ORDER BY id")],
            [tuple(r) for r in c.execute("SELECT user_id, server_id, role FROM server_members ORDER BY 1, 2")],
            [tuple(r) for r in c.execute("SELECT seq, yanked_at FROM probe_releases ORDER BY seq")],
            c.execute("SELECT COUNT(*) FROM probe_update_requests").fetchone()[0],
            c.execute("SELECT COUNT(*) FROM invites").fetchone()[0])


def test_owner_may_do_everything(tmp_path):
    app, s, c = setup(tmp_path)
    own = as_user(app, "own")
    for name, path, form in POSTS:
        r = send(c, own, path, form)
        assert r.status_code in (200, 303), (name, r.status_code)
    assert c.execute("SELECT 1 FROM servers WHERE slug = 'matrix'").fetchone()
    assert c.execute("SELECT note, update_policy FROM servers WHERE id = 2").fetchone()[:] == ("matrix", "off")
    assert c.execute("SELECT yanked_at FROM probe_releases WHERE seq = 88").fetchone()[0]
    assert c.execute("SELECT ind_enabled FROM servers WHERE id = 2").fetchone()[0] == 1
    assert c.execute("SELECT yanked_at FROM probe_releases WHERE seq = 86").fetchone()[0] is None


def test_manager_only_key_and_update_on_his_remote_server(tmp_path):
    app, s, c = setup(tmp_path)
    mm = as_user(app, "mm")
    releases = snapshot(c)[2]
    for name, path, form in POSTS:
        r = send(c, mm, path, form)
        if name in MANAGER_MAY:
            assert r.status_code in (200, 303), (name, r.status_code)
        else:
            assert r.status_code in (403, 404), (name, r.status_code)
    assert c.execute("SELECT COUNT(*) FROM probe_update_requests WHERE requested_by = 'mm'").fetchone()[0] == 1
    assert snapshot(c)[2] == releases                       # yank (seq 88) and restore (seq 86): 403, nothing changed
    assert c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 2
    assert c.execute("SELECT note, update_policy, enabled FROM servers WHERE id = 2").fetchone()[:] in ((None, "manual", 1), ("", "manual", 1))
    # his local server (redwood-staging): neither (the owner's, Alix 2026-11-25)
    before = snapshot(c)
    assert send(c, mm, "/admin/servers/1/key", {"code": "TOTP"}).status_code == 400
    assert send(c, mm, "/admin/servers/1/probe/update", {"seq": "88", "code": "TOTP"}).status_code in (403, 404)
    assert snapshot(c) == before


@pytest.mark.parametrize("name", ["dd", "dn", "vv", "out"])
def test_everyone_else_refused(tmp_path, name):
    app, s, c = setup(tmp_path)
    tc = as_user(app, name)
    before = snapshot(c)
    on_local = [(what, path.replace("/2/", "/1/"), form) for what, path, form in POSTS if "/2/" in path]
    for what, path, form in POSTS + on_local:
        r = send(c, tc, path, form)
        assert r.status_code in (403, 404), (name, what, path, r.status_code)
    assert snapshot(c) == before


def test_anonymous_goes_to_login(tmp_path):
    app, s, c = setup(tmp_path)
    tc = TestClient(app)
    before = snapshot(c)
    for name, path, form in POSTS:
        r = tc.post(path, data={k: "1" for k in form}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), (name, r.status_code)
    assert snapshot(c) == before
