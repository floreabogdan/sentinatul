"""/requests (members-ui): a developer or manager asks for another server; its managers (or the owner)
approve or reject; the requester can cancel. Mails go to the deciders and back to the requester."""
from fastapi.testclient import TestClient

from sentinel import access, auth, mailer
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf


def post(tc, path, **data):
    page = tc.get("/requests")
    data["csrf"] = csrf(page.text if page.status_code == 200 else tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def audit_rows(c, action):
    return [tuple(r) for r in c.execute("SELECT detail, server_id FROM audit WHERE action = ? ORDER BY id", (action,))]


def test_viewer_and_noserver_cannot_request(tmp_path):
    app, s, c = roles_app(tmp_path)
    vv = as_user(app, "vv")
    assert vv.get("/requests").status_code == 404
    assert post(vv, "/requests", server_id=2, role="viewer").status_code == 404
    assert c.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0
    out = as_user(app, "out")                     # a viewer elsewhere: no page either
    assert out.get("/requests").status_code == 404


def test_request_flow(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    page = dd.get("/requests").text
    assert "MERIDIAN corp" in page and "Waiting for your decision" not in page
    assert post(dd, "/requests", server_id=2, role="developer", note="deploys").status_code == 303
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    assert audit_rows(c, "access requested") == [("dd on meridian: developer", 2)]
    assert "deploys" in dd.get("/requests").text                       # under "Your requests"
    mm = as_user(app, "mm")
    assert "Waiting for your decision" not in mm.get("/requests").text and "dd asks" not in mm.get("/requests").text
    assert post(mm, f"/requests/{rid}/approve", role="developer").status_code == 404   # not his server
    assert post(mm, f"/requests/{rid}/reject").status_code == 404
    own = as_user(app, "own")
    page = own.get("/requests").text
    assert "deploys" in page and "dd@redwood.example" in page and "Waiting for your decision" in page
    r = post(own, f"/requests/{rid}/approve", role="developer", items=["gamma"])
    assert r.status_code == 303
    assert access.memberships(c, user(c, "dd")["id"])[2] == "developer"
    assert access.projects(c, user(c, "dd")["id"], 2) == {"gamma"}
    assert audit_rows(c, "access request approved") == [("dd on meridian: developer", 2)]
    # a second decision changes nothing
    assert post(own, f"/requests/{rid}/reject").status_code == 303
    assert c.execute("SELECT status FROM access_requests").fetchone()[0] == "approved"
    assert audit_rows(c, "access request rejected") == []


def test_approve_sets_role_projects_mail(tmp_path):
    app, s, c = roles_app(tmp_path)
    out = user(c, "out")
    access.set_member(c, out["id"], 2, "developer", "own")
    assert post(as_user(app, "out"), "/requests", server_id=1, role="developer").status_code == 303
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    mm = as_user(app, "mm")
    assert "out@redwood.example" in mm.get("/requests").text
    r = post(mm, f"/requests/{rid}/approve", role="viewer", items=["alpha", "server"])
    assert r.status_code == 303
    assert access.memberships(c, out["id"])[1] == "viewer"
    assert access.projects(c, out["id"], 1) == access.scopes(c, out["id"], 1) == {"alpha", "server"}
    assert audit_rows(c, "access request approved") == [("out on redwood-staging: viewer", 1)]


def test_bad_approve_is_refused(tmp_path):
    app, s, c = roles_app(tmp_path)
    post(as_user(app, "dd"), "/requests", server_id=2, role="viewer")
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    own = as_user(app, "own")
    assert post(own, f"/requests/{rid}/approve", role="superuser").status_code == 303
    assert post(own, f"/requests/{rid}/approve", role="viewer", items=["alpha"]).status_code == 303
    assert c.execute("SELECT status FROM access_requests").fetchone()[0] == "pending"
    assert 2 not in access.memberships(c, user(c, "dd")["id"])
    assert post(own, "/requests/999/approve", role="viewer").status_code == 404
    assert post(own, f"/requests/{rid}/reject").status_code == 303
    assert audit_rows(c, "access request rejected") == [("dd on meridian: viewer", 2)]


def test_cancel_only_own(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    post(dd, "/requests", server_id=2, role="viewer")
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    assert post(as_user(app, "dn"), f"/requests/{rid}/cancel").status_code == 404
    assert post(as_user(app, "own"), f"/requests/{rid}/cancel").status_code == 404
    assert post(dd, f"/requests/{rid}/cancel").status_code == 303
    assert c.execute("SELECT status FROM access_requests").fetchone()[0] == "cancelled"
    assert audit_rows(c, "access request cancelled") == [("dd on meridian: viewer", 2)]


def test_request_needs_csrf(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "dd").post("/requests", data={"server_id": 2, "role": "viewer", "csrf": "x"},
                                follow_redirects=False)
    assert r.status_code in (400, 403)
    assert c.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0


def test_request_bad_input_flashes(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    assert post(dd, "/requests", server_id=1, role="viewer").status_code == 303     # already a member
    assert post(dd, "/requests", server_id=2, role="manager").status_code == 303
    assert c.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0
    assert "Ask for developer or viewer access" in dd.get("/requests").text


def test_noserver_page_text(tmp_path):
    app, s, c = roles_app(tmp_path)
    access.remove_member(c, user(c, "v0")["id"], 1)
    r = as_user(app, "v0").get("/findings")
    assert r.status_code == 403
    assert "No servers yet" in r.text and "Ask the person who invited you to add you to a server." in r.text
    assert "<select" not in r.text


def record_mail(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subj, text, html=None, to=None: sent.append((subj, list(to))))
    return sent


def test_request_mail_recipients(tmp_path, monkeypatch):
    sent = record_mail(monkeypatch)
    app, s, c = roles_app(tmp_path, smtp_host="smtp.test", smtp_from="s@test")
    post(as_user(app, "dd"), "/requests", server_id=2, role="viewer", note="<b>logs</b>")
    assert sent == [("[MERIDIAN corp] dd asks for viewer access", [auth.SUPERADMIN_EMAIL])]
    access.set_member(c, user(c, "out")["id"], 2, "developer", "own")
    post(as_user(app, "out"), "/requests", server_id=1, role="developer")
    assert sent[-1] == ("[redwood-staging] out asks for developer access", ["mm@redwood.example"])


def test_no_mail_without_smtp(tmp_path, monkeypatch):
    sent = record_mail(monkeypatch)
    app, s, c = roles_app(tmp_path)
    assert post(as_user(app, "dd"), "/requests", server_id=2, role="viewer").status_code == 303
    assert sent == []


def test_decision_mail_and_mail_failure_does_not_block(tmp_path, monkeypatch):
    sent = record_mail(monkeypatch)
    app, s, c = roles_app(tmp_path, smtp_host="smtp.test", smtp_from="s@test")
    dd = as_user(app, "dd")
    post(dd, "/requests", server_id=2, role="viewer")
    own = as_user(app, "own")
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    assert post(own, f"/requests/{rid}/approve", role="viewer", items=["gamma"]).status_code == 303
    assert sent[-1] == ("[MERIDIAN corp] Your access request was approved", ["dd@redwood.example"])
    post(as_user(app, "dn"), "/requests", server_id=2, role="viewer")
    rid = c.execute("SELECT id FROM access_requests WHERE status = 'pending'").fetchone()[0]
    post(own, f"/requests/{rid}/reject")
    assert sent[-1] == ("[MERIDIAN corp] Your access request was not approved", ["dn@redwood.example"])

    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(mailer, "send", boom)
    c.execute("DELETE FROM server_members WHERE server_id = 2 AND user_id = ?", (user(c, "dd")["id"],))
    c.commit()
    assert post(dd, "/requests", server_id=2, role="developer").status_code == 303
    rid = c.execute("SELECT id FROM access_requests WHERE status = 'pending'").fetchone()[0]
    assert post(own, f"/requests/{rid}/approve", role="developer").status_code == 303
    assert c.execute("SELECT status FROM access_requests WHERE id = ?", (rid,)).fetchone()[0] == "approved"
    fails = audit_rows(c, "request mail failed")
    assert len(fails) == 2 and all(d == "smtp down" and sid == 2 for d, sid in fails)


def test_request_mail_body(tmp_path, monkeypatch):
    got = []
    monkeypatch.setattr(mailer, "send", lambda st, subj, text, html=None, to=None: got.append((text, html)))
    s = roles_app(tmp_path, smtp_host="smtp.test", smtp_from="s@test", base_url="https://sentinel.test")[1]
    mailer.send_access_request(s, ["a@b"], "dd", {"name": "MERIDIAN corp"}, "viewer", "<b>" + "x" * 600,
                               "https://sentinel.test/requests")
    text, html = got[0]
    assert "MERIDIAN corp" in text and "https://sentinel.test/requests" in text and "x" * 501 not in text
    assert "<b>x" not in html and "&lt;b&gt;" in html


def test_demoted_requester_is_refused_but_can_cancel(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    post(dd, "/requests", server_id=2, role="viewer")
    rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
    access.remove_member(c, user(c, "dd")["id"], 1)
    own = as_user(app, "own")
    r = post(own, f"/requests/{rid}/approve", role="manager", items=["*"])
    assert r.status_code == 303
    assert "no longer developer or manager" in own.get("/requests").text
    assert c.execute("SELECT status FROM access_requests").fetchone()[0] == "pending"
    assert access.memberships(c, user(c, "dd")["id"]) == {}
    page = dd.get("/requests")                       # no server left, but his own request is open
    assert page.status_code == 200 and f"/requests/{rid}/cancel" in page.text
    assert post(dd, f"/requests/{rid}/cancel").status_code == 303
    assert dd.get("/requests").status_code == 404    # nothing left for him there


def test_ask_throttle_flash(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    for _ in range(3):
        post(dd, "/requests", server_id=2, role="viewer")
        rid = c.execute("SELECT id FROM access_requests WHERE status = 'pending'").fetchone()[0]
        post(dd, f"/requests/{rid}/cancel")
    assert post(dd, "/requests", server_id=2, role="viewer").status_code == 303
    assert "3 times in the last 24 hours" in dd.get("/requests").text
    assert c.execute("SELECT COUNT(*) FROM access_requests WHERE status = 'pending'").fetchone()[0] == 0
