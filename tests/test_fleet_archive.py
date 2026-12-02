"""Probe fleet B13: an archived server is read-only (every POST on it 409), out of the cards and of every
server switcher, listed in the owner's archive; a paused server's card says so."""
import json

import pyotp
import pytest

from sentinel import servers

from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf


def post(c, tc, path, **data):
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    data.setdefault("code", pyotp.TOTP(tc.secret).now())
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def archived_app(tmp_path, report=None):
    app, s, c = roles_app(tmp_path)
    object.__setattr__(s, "probe_auto_update", True)     # so /probe/auto answers instead of a blanket 404
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, server_id)"
              " VALUES('a1', 'restart_container', '{\"container\": \"x\"}', 'restart x', 'own', '2026-11-25', 2)")
    c.commit()
    servers.archive(c, 2, "own", report)
    return app, s, c


def snapshot(c):
    return ([tuple(r) for r in c.execute("SELECT * FROM servers ORDER BY id")],
            [tuple(r) for r in c.execute("SELECT * FROM actions")],
            c.execute("SELECT COUNT(*) FROM accepted_risks").fetchone()[0],
            c.execute("SELECT COUNT(*) FROM server_members WHERE server_id = 2").fetchone()[0])


def test_every_server_post_is_409_when_archived(tmp_path):
    app, s, c = archived_app(tmp_path)
    own = as_user(app, "own")
    paths = sorted({r.path for r in app.routes if "POST" in getattr(r, "methods", ()) and
                    r.path.startswith("/admin/servers/{sid}/")})
    assert {"/admin/servers/{sid}/edit", "/admin/servers/{sid}/key", "/admin/servers/{sid}/pause",
            "/admin/servers/{sid}/probe/update", "/admin/servers/{sid}/archive"} <= set(paths)
    before = snapshot(c)
    for path in paths:
        r = post(c, own, path.replace("{sid}", "2"), confirm="meridian", seq="1", user_id="1", policy="off", on="0",
                 note="x", name="x")
        assert r.status_code == 409, (path, r.status_code)
        assert "The server is archived" in r.text
    assert snapshot(c) == before


def test_findings_keys_actions_refused_when_archived(tmp_path):
    app, s, c = archived_app(tmp_path)
    own = as_user(app, "own")
    before = snapshot(c)
    assert post(c, own, "/actions/a1/approve").status_code == 409
    assert post(c, own, "/actions/a1/reject").status_code == 409
    assert post(c, own, "/accepted/add", vuln_id="CVE-2099-0005", reason="r", expires="", server_id="2").status_code == 409
    assert post(c, own, "/access/keys/remove", fingerprint="SHA256:x", key_user="root", server_id="2").status_code == 409
    assert post(c, own, "/actions/propose", kind="restart_container", container="x", server_id="2").status_code == 409
    assert snapshot(c) == before


def test_archived_out_of_cards_in_owner_archive(tmp_path):
    app, s, c = archived_app(tmp_path, {"ban_removed": False, "detail": "nginx -t failed", "timers": "pending"})
    own = as_user(app, "own")
    page = own.get("/admin/servers").text
    assert 'id="archive"' in page and "NOT removed" in page and "nginx -t failed" in page
    assert 'href="/admin/servers/2">MERIDIAN corp</a></h2>' not in page                 # no card
    detail = own.get("/admin/servers/2")
    assert detail.status_code == 200 and "Archived" in detail.text
    assert "/admin/servers/2/edit" not in detail.text and "/admin/servers/2/key" not in detail.text
    assert "/admin/servers/2/enable" not in detail.text and "/admin/servers/2/probe/update" not in detail.text
    assert own.get("/?server=meridian").status_code in (200, 303, 404)                    # never a crash


def test_archive_list_owner_only(tmp_path):
    app, s, c = archived_app(tmp_path)
    from sentinel import access
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0], 2, "manager", "t")
    c.commit()
    mm = as_user(app, "mm")
    page = mm.get("/admin/servers").text
    assert 'id="archive"' not in page and "MERIDIAN corp" not in page
    assert mm.get("/admin/servers/2").status_code == 404


def test_paused_card(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET probe_info = ? WHERE id = 2", (json.dumps({"state": "paused", "commands": ["pause"]}),))
    c.commit()
    servers.request_command(c, 2, "pause", "own", "127.0.0.1")
    own = as_user(app, "own")
    page = own.get("/admin/servers").text
    assert "Paused" in page and ", by own" in page


def test_archive_cancels_open_access_requests_and_refuses_new(tmp_path):
    """review M-10: archiving closes the pending requests for that server; nobody can ask for it or approve
    a request for it any more."""
    from sentinel import accessreq
    from tests.roles_fixture import user
    app, s, c = roles_app(tmp_path)
    rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
    servers.archive(c, 2, "own", None)
    assert accessreq.get(c, rid)["status"] == "cancelled" and accessreq.get(c, rid)["decided_by"] == "own"
    assert "1 access request(s) cancelled" in c.execute(
        "SELECT detail FROM audit WHERE action = 'server archived'").fetchone()[0]
    assert all(r["id"] != 2 for r in accessreq.requestable(c, user(c, "dd")))
    dd = as_user(app, "dd")
    r = dd.post("/requests", data={"server_id": "2", "role": "viewer", "note": "", "csrf": csrf(dd.get("/me").text)},
                follow_redirects=False)
    assert r.status_code == 409
    assert c.execute("SELECT COUNT(*) FROM access_requests WHERE status = 'pending'").fetchone()[0] == 0


def test_request_on_archived_server_cannot_be_approved(tmp_path):
    from sentinel import accessreq
    from tests.roles_fixture import user
    app, s, c = roles_app(tmp_path)
    rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
    c.execute("UPDATE servers SET archived_at = '2026-11-25T10:00:00+00:00', enabled = 0 WHERE id = 2")  # raced
    c.commit()
    own = as_user(app, "own")
    r = own.post(f"/requests/{rid}/approve", data={"role": "developer", "items": "*",
                                                   "csrf": csrf(own.get("/me").text)}, follow_redirects=False)
    assert r.status_code == 409 and accessreq.get(c, rid)["status"] == "pending"
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "own"), True, "developer", ["*"])
    accessreq.decide(c, rid, user(c, "own"), False)              # reject still works
    assert accessreq.get(c, rid)["status"] == "rejected"
