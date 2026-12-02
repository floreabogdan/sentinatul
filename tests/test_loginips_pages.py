"""login-ips: the sign-ins tables on /me and the user page, Remove (owner), the Redwood staff tick (owner)."""
from sentinel.db import now
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf

DD_IP = "203.0.113.7"


def seed(c, name="dd", ip=DD_IP):
    c.execute("INSERT INTO login_ips(user_id, net, ip, country, first_seen, last_seen, how) VALUES(?, ?, ?, 'DE', ?, ?, 'new')",
              (user(c, name)["id"], ip, ip, now(), now()))
    c.commit()
    return c.execute("SELECT id FROM login_ips WHERE ip = ?", (ip,)).fetchone()[0]


def test_me_lists_own_login_ips(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    seed(c, "vv", "198.51.100.4")
    page = as_user(app, "dd").get("/me").text
    assert DD_IP in page and "Germany (DE)" in page and "198.51.100.4" not in page
    assert "/login-ips/" not in page                              # no Remove on your own page


def test_user_page_lists_for_owner_and_manager(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed(c)
    dd = user(c, "dd")["id"]
    own = as_user(app, "own").get(f"/admin/users/{dd}").text
    assert 'id="login-ips"' in own and DD_IP in own and f"/admin/users/{dd}/login-ips/" in own
    mm = as_user(app, "mm").get(f"/admin/users/{dd}").text
    assert DD_IP in mm and "/login-ips/" not in mm


def test_remove_login_ip_owner_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    lid = seed(c)
    dd = user(c, "dd")["id"]
    mm = as_user(app, "mm")
    page = mm.get("/me").text
    r = mm.post(f"/admin/users/{dd}/login-ips/{lid}/remove", data={"csrf": csrf(page)}, follow_redirects=False)
    assert r.status_code in (403, 404)
    own = as_user(app, "own")
    page = own.get(f"/admin/users/{dd}").text
    assert own.post(f"/admin/users/{dd}/login-ips/{lid}/remove", data={"csrf": "bad"}, follow_redirects=False).status_code in (400, 403)
    r = own.post(f"/admin/users/{dd}/login-ips/{lid}/remove", data={"csrf": csrf(page)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/admin/users/{dd}#signins"
    assert c.execute("SELECT COUNT(*) FROM login_ips").fetchone()[0] == 0
    assert c.execute("SELECT detail FROM audit WHERE action = 'login ip removed'").fetchone()[0] == f"{DD_IP} of dd"


def test_staff_tick_owner_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = user(c, "dd")["id"]
    mm = as_user(app, "mm")
    page = mm.get(f"/admin/users/{dd}").text
    assert 'data-test="staff-form"' not in page
    mm.post(f"/admin/users/{dd}/staff", data={"csrf": csrf(page)}, follow_redirects=False)
    assert user(c, "dd")["staff"] == 1
    own = as_user(app, "own")
    page = own.get(f"/admin/users/{dd}").text
    assert 'data-test="staff-form"' in page
    r = own.post(f"/admin/users/{dd}/staff", data={"csrf": csrf(page)}, follow_redirects=False)
    assert r.status_code == 303 and user(c, "dd")["staff"] == 0
    assert 'tag client">client' in own.get(f"/admin/users/{dd}").text
    own.post(f"/admin/users/{dd}/staff", data={"csrf": csrf(page), "staff": "1"})
    assert user(c, "dd")["staff"] == 1
    assert [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'user staff%' ORDER BY id")] == \
        ["user staff off", "user staff on"]


def test_bell_shows_my_new_ip(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "dd")
    seed(c)
    page = tc.get("/me").text
    assert f"You logged in from a new IP {DD_IP}" in page and 'href="/me#login-ips"' in page


def test_client_cannot_ask_for_other_servers(tmp_path):
    from sentinel import accessreq
    from tests.roles_fixture import make_client
    app, s, c = roles_app(tmp_path)
    assert accessreq.can_request(c, user(c, "dd"))
    make_client(c, "dd")
    assert not accessreq.can_request(c, user(c, "dd")) and accessreq.requestable(c, user(c, "dd")) == []
