"""The probe key (servers-admin plan, Task 5): install screen, 2FA-protected "Generate new key"."""
import re
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient

from sentinel import access, servers

from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def code(c, tc):
    c.execute("UPDATE users SET totp_last = 0")       # as_user just logged in with the current code
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def upload_status(app, slug, token):
    """401 = the probe API refused the key; anything else = the key was accepted (the body is junk)."""
    return TestClient(app).post("/api/probe/v1/upload", content=b"x",
                                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/gzip"}).status_code


def token_hash(c, sid):
    return c.execute("SELECT token_hash FROM servers WHERE id = ?", (sid,)).fetchone()[0]


def test_new_key_once_and_old_token_dead(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    old = servers.rotate(c, 2, "test", "127.0.0.1")
    r = post(own, "/admin/servers/2/key", code=code(c, own))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    token = re.search(r'&#34;token&#34;: &#34;([^&]+)&#34;|"token": "([^"]+)"', r.text)
    token = token.group(1) or token.group(2)
    assert token != old and "shown once" in r.text and "--replace-config" in r.text
    assert "The old key stopped working now" in r.text and "--collect-now" not in r.text
    assert token not in own.get("/admin/servers/2").text
    assert upload_status(app, "meridian", old) == 401 and upload_status(app, "meridian", token) != 401
    row = c.execute("SELECT server_id, username FROM audit WHERE action = 'probe key generated'").fetchone()
    assert tuple(row) == (2, "own")
    assert own.get("/admin/servers/2/key").status_code in (404, 405)        # never reachable by GET
    paths = {x.path for x in app.routes}
    assert "/admin/servers/{sid}/rotate" not in paths


def test_new_key_permissions(tmp_path, monkeypatch):
    from sentinel import auth as _auth
    monkeypatch.setattr(_auth, "STEP_UP_FRESH", 0)   # every step asks for a code here
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    assert post(mm, "/admin/servers/1/key", code=code(c, mm)).status_code == 400       # his, but local
    before = token_hash(c, 2)
    assert post(mm, "/admin/servers/2/key", code=code(c, mm)).status_code == 404       # not his
    for name in ("dd", "vv", "dn", "out"):
        tc = as_user(app, name)
        for sid in (1, 2):
            assert post(tc, f"/admin/servers/{sid}/key", code=code(c, tc)).status_code == 404, (name, sid)
    assert token_hash(c, 2) == before
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0], 2, "manager", "test")
    r = post(mm, "/admin/servers/2/key", code="000000")
    assert r.status_code == 303 and token_hash(c, 2) == before
    refused = c.execute("SELECT server_id, username FROM audit WHERE action = 'probe key refused'").fetchone()
    assert tuple(refused) == (2, "mm")
    assert "Wrong 2FA code." in mm.get("/admin/servers/2").text
    r = post(mm, "/admin/servers/2/key", code=code(c, mm))
    assert r.status_code == 200 and token_hash(c, 2) != before
    ok = token_hash(c, 2)
    r = post(mm, "/admin/servers/2/key", code=pyotp.TOTP(mm.secret).now())               # same code again
    assert r.status_code == 303 and token_hash(c, 2) == ok
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 2")                            # a disabled server
    c.commit()
    assert post(mm, "/admin/servers/2/key", code=code(c, mm)).status_code == 404


def test_add_shows_install_screen(tmp_path):
    app, s, c = roles_app(tmp_path, base_url="https://sentinel.example")       # the bundle flow needs https
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", name="Redwood Birch", address="66.77.77.14",
             ssh_port="35722", variant="full", ban="none")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    # the signed releases in probe/releases/ are imported at startup: the install bundle of the newest (probe-fleet B11)
    newest = max(int(p.name) for p in (Path(__file__).resolve().parents[1] / "probe" / "releases").iterdir()
                 if p.name.isdigit())
    assert "Install the probe" in r.text
    from sentinel import probereleases, probeupdates
    assert f"/probe/install-{newest}.tar" in r.text, (probeupdates.latest_seq(c), probereleases.last_import(c))
    assert "--collect-now" in r.text and "Signing key fingerprint" in r.text
    assert "Set the SSH user under the server's settings to fill this in." in r.text and "&lt;user&gt;@66.77.77.14" in r.text
    sid = servers.by_slug(c, "birch2")["id"]
    assert "sp_" in r.text and "sp_" not in own.get(f"/admin/servers/{sid}").text
    assert c.execute("SELECT alias FROM servers WHERE id = ?", (sid,)).fetchone()[0] == "birch2"


# ---------- Task 7: update policy off / manual, "Update now" for managers ----------
def test_update_policy(tmp_path):
    app, s, c = roles_app(tmp_path)
    _release_for_meridian(c)
    own = as_user(app, "own")
    assert post(own, "/admin/servers/2/probe/policy", policy="off").status_code == 303
    assert c.execute("SELECT update_policy FROM servers WHERE id = 2").fetchone()[0] == "off"
    row = c.execute("SELECT detail, server_id FROM audit WHERE action = 'probe update policy'").fetchone()
    assert tuple(row) == ("meridian: manual → off", 2)
    page = own.get("/admin/servers/2").text
    assert "never offer an update" in page and "probe updates are off for this server" in page
    assert post(own, "/admin/servers/2/probe/policy", policy="auto").status_code == 400
    assert post(own, "/admin/servers/2/probe/policy", policy="always").status_code == 400
    assert post(own, "/admin/servers/1/probe/policy", policy="off").status_code == 400          # local
    assert post(as_user(app, "mm"), "/admin/servers/2/probe/policy", policy="manual").status_code in (403, 404)
    assert c.execute("SELECT update_policy FROM servers WHERE id = 2").fetchone()[0] == "off"
    assert "/probe/auto" not in page
    c.execute("UPDATE servers SET update_policy = 'auto', auto_update = 1 WHERE id = 2")     # today's meridian
    c.commit()
    page = own.get("/admin/servers/2").text
    assert "turned off for now — works like manual" in page and "/probe/auto" not in page


def _release_for_meridian(c):
    from tests.test_probe_updates import add_release, report
    add_release(c, 7)
    add_release(c, 8)
    report(c, 2, seq=7)


def test_manager_update_now(tmp_path):
    app, s, c = roles_app(tmp_path)
    _release_for_meridian(c)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at)"      # B16: seq 8 ran on
              " VALUES(1, 8, 'confirmed', '', '', '2026-11-24T10:00:00+00:00')")             # redwood-staging
    c.commit()
    mm = as_user(app, "mm")
    assert mm.get("/admin/servers/2").status_code == 404
    assert post(mm, "/admin/servers/2/probe/update", seq="8", code=code(c, mm)).status_code == 404
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0], 2, "manager", "test")
    page = mm.get("/admin/servers/2").text
    assert ">Update now</button>" in page and "/probe/policy" not in page
    r = post(mm, "/admin/servers/2/probe/update", seq="8", code="000000")
    assert r.status_code == 303
    assert c.execute("SELECT 1 FROM audit WHERE action = 'probe update refused' AND server_id = 2").fetchone()
    assert c.execute("SELECT COUNT(*) FROM probe_update_requests").fetchone()[0] == 0
    assert post(mm, "/admin/servers/2/probe/update", seq="8", code=code(c, mm)).status_code == 303
    req = c.execute("SELECT server_id, seq, requested_by FROM probe_update_requests WHERE closed_at IS NULL").fetchone()
    assert tuple(req) == (2, 8, "mm")
    # redwood-staging (local): only the owner (Alix 2026-11-25), even for its manager
    assert ">Update now</button>" not in mm.get("/admin/servers/1").text
    assert post(mm, "/admin/servers/1/probe/update", seq="8", code=code(c, mm)).status_code in (403, 404)
    dd = as_user(app, "dd")
    assert post(dd, "/admin/servers/2/probe/update", seq="8", code=code(c, dd)).status_code == 404
    # policy off: Update now is refused even with a good code
    c.execute("UPDATE servers SET update_policy = 'off' WHERE id = 2")
    c.execute("UPDATE probe_update_requests SET closed_at = 'x'")
    c.commit()
    assert ">Update now</button>" not in mm.get("/admin/servers/2").text
    post(mm, "/admin/servers/2/probe/update", seq="8", code=code(c, mm))
    assert c.execute("SELECT COUNT(*) FROM probe_update_requests WHERE closed_at IS NULL").fetchone()[0] == 0
