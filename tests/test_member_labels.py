"""X1 (ui-redesign): the member pages, the request pages and the two request mails name a server the way the
rest of Sentinel does (servers.label: "display name · alias"), not by its bare name."""
from sentinel import access, mailer
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf

LABEL = "MERIDIAN corp · meridian-old"


def aliased(tmp_path, **kw):
    app, s, c = roles_app(tmp_path, **kw)
    c.execute("UPDATE servers SET alias = 'meridian-old' WHERE id = 2")
    c.commit()
    return app, s, c


def post(tc, path, **data):
    page = tc.get("/requests")
    data["csrf"] = csrf(page.text if page.status_code == 200 else tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def test_requests_page_and_flash_use_the_label(tmp_path):
    app, _, c = aliased(tmp_path)
    dd = as_user(app, "dd")
    assert f">{LABEL}</option>" in dd.get("/requests").text
    post(dd, "/requests", server_id=2, role="viewer", note="n")
    page = dd.get("/requests").text
    assert f"Request sent: viewer on {LABEL}." in page                 # the flash
    assert f"<td>{LABEL}</td>" in page                                   # Your requests
    own = as_user(app, "own")
    page = own.get("/requests").text
    assert f"dd asks for viewer on {LABEL}" in page and f"Role on {LABEL}" in page


def test_users_and_user_pages_use_the_label(tmp_path):
    app, _, c = aliased(tmp_path)
    access.set_member(c, user(c, "dd")["id"], 2, "viewer", "own")
    own = as_user(app, "own")
    users = own.get("/admin/users").text
    assert f"{LABEL} · viewer" in users or f"{LABEL}: viewer" in users or f">{LABEL}" in users
    assert f'aria-label="role on {LABEL}"' in own.get("/admin/users/invite").text     # the invite wizard
    page = own.get(f"/admin/users/{user(c, 'dd')['id']}?on=2").text
    assert f'aria-label="role on {LABEL}"' in page and f"Mail from {LABEL}" in page


def test_me_page_uses_the_label(tmp_path):
    app, _, _ = aliased(tmp_path)
    page = as_user(app, "out").get("/me").text
    assert f"Your mail from {LABEL}" in page and f"Save my mail on {LABEL}" in page


def test_request_mails_use_the_label(tmp_path, monkeypatch):
    got = []
    monkeypatch.setattr(mailer, "send", lambda st, subj, text, html=None, to=None: got.append((subj, text)))
    s = roles_app(tmp_path, smtp_host="smtp.test", smtp_from="s@test", base_url="https://sentinel.test")[1]
    srv = {"id": 2, "slug": "meridian", "name": "MERIDIAN corp", "alias": "meridian-old"}
    mailer.send_access_request(s, ["a@b"], "dd", srv, "viewer", "", "https://sentinel.test/requests")
    mailer.send_request_decision(s, "dd@b", srv, True, "viewer")
    mailer.send_request_decision(s, "dd@b", srv, False, None)
    assert f"dd asks for viewer access to {LABEL}." in got[0][1]
    assert f"You now have viewer access to {LABEL}." in got[1][1]
    assert f"Your request for access to {LABEL} was not approved." in got[2][1]
    assert got[0][0].startswith("[MERIDIAN corp]")                          # the subject keeps the short name
