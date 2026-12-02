"""Roles (part 6): mail recipients follow memberships and a viewer's projects; the audit log is
scoped; a manager administers people on his servers only; account-wide changes are the owner's."""
import re

from fastapi.testclient import TestClient

from sentinel import access, mailer
from sentinel.db import audit
from tests.roles_fixture import PW, as_user, make_roles_db, roles_app, user
from tests.test_sentinel import csrf


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def test_recipients_intersect_viewer_projects(tmp_path):
    s, c = make_roles_db(tmp_path, mail_to=("ops@example.com",))
    mail = {"own": {"*"}, "mm": {"beta"}, "dd": {"beta"}, "vv": {"*"}, "vs": {"*"}, "vh": {"beta", "server"},
            "v0": {"*"}, "out": {"*"}}           # out is not a member of redwood-staging
    for name, want in mail.items():
        access.set_scopes(c, user(c, name)["id"], 1, want)
    c.commit()
    got = dict(mailer.recipients(c, s))
    assert got == {"ops@example.com": {"*"},
                   "alix.kent@redwood.test": {"*"},
                   "mm@redwood.example": {"beta"},
                   "dd@redwood.example": {"beta"},               # a developer gets what is ticked
                   "vv@redwood.example": {"alpha"},              # '*' cut to his project
                   "vs@redwood.example": {"alpha", "beta"},      # all projects, but not the host
                   "vh@redwood.example": {"server"}}             # beta is not his: dropped
    # meridian: only its member (and SENTINEL_MAIL_TO)
    access.set_scopes(c, user(c, "out")["id"], 2, {"*"})
    access.set_scopes(c, user(c, "mm")["id"], 2, {"*"})
    c.commit()
    meridian = c.execute("SELECT * FROM servers WHERE id = 2").fetchone()
    assert dict(mailer.recipients(c, s, meridian)) == {"ops@example.com": {"*"}, "out@redwood.example": {"gamma"}}


def test_audit_scoped(tmp_path):
    app, s, c = roles_app(tmp_path)
    audit(c, "zz", None, "note", "row-on-staging", server_id=1)
    audit(c, "zz", None, "note", "row-on-meridian", server_id=2)
    audit(c, "zz", None, "note", "row-no-server")
    audit(c, "vv", None, "note", "row-by-vv")
    vv = as_user(app, "vv").get("/audit")
    assert vv.status_code == 200 and "row-by-vv" in vv.text
    assert "row-on-staging" not in vv.text and "row-on-meridian" not in vv.text and "row-no-server" not in vv.text
    mm = as_user(app, "mm").get("/audit").text
    assert "row-on-staging" in mm and "row-on-meridian" not in mm and "row-no-server" not in mm
    own = as_user(app, "own").get("/audit").text
    assert all(x in own for x in ("row-on-staging", "row-on-meridian", "row-no-server", "row-by-vv"))
    # the filters cannot widen it
    assert "row-on-meridian" not in as_user(app, "dd").get("/audit?on=2&user=zz").text


def test_manager_admin_scope(tmp_path):
    app, s, c = roles_app(tmp_path)
    ids = {n: user(c, n)["id"] for n in ("mm", "dd", "vv", "out", "own")}
    mm = as_user(app, "mm")
    page = mm.get("/admin/users").text
    assert ">dd<" in page and ">vv<" in page and ">out<" not in page
    assert mm.get(f"/admin/users/{ids['out']}").status_code == 404
    assert as_user(app, "dd").get("/admin/users").status_code == 403
    before = access.memberships(c, ids["out"])
    for path, data in ((f"/admin/users/{ids['out']}/member", {"server_id": 2, "role": "none"}),
                       (f"/admin/users/{ids['dd']}/member", {"server_id": 2, "role": "manager"}),
                       (f"/admin/users/{ids['dd']}/projects", {"server_id": 2, "items": "gamma"}),
                       (f"/admin/users/{ids['out']}/notify", {"server_id": 2, "scope": "*"})):
        assert post(mm, path, **data).status_code == 404, path
    assert access.memberships(c, ids["out"]) == before and access.memberships(c, ids["dd"]) == {1: "developer"}
    assert post(mm, f"/admin/users/{ids['dd']}/email", email="x@y.ro").status_code == 403
    # on his own server: roles (manager included), projects, with an audit row on that server
    assert post(mm, f"/admin/users/{ids['vv']}/projects", server_id=1, items="zzz").status_code == 400
    assert access.projects(c, ids["vv"], 1) == {"alpha"}
    assert post(mm, f"/admin/users/{ids['vv']}/projects", server_id=1, items="beta").status_code == 303
    assert access.projects(c, ids["vv"], 1) == {"beta"}
    assert post(mm, f"/admin/users/{ids['dd']}/member", server_id=1, role="manager").status_code == 303
    assert access.memberships(c, ids["dd"]) == {1: "manager"}
    row = c.execute("SELECT detail, server_id FROM audit WHERE action = 'member set' ORDER BY id DESC").fetchone()
    assert row["server_id"] == 1 and "developer → manager" in row["detail"]
    assert post(mm, f"/admin/users/{ids['vv']}/member", server_id=1, role="king").status_code == 400
    # he may step down; then the Users pages are closed to him
    r = post(mm, f"/admin/users/{ids['mm']}/member", server_id=1, role="none")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert access.memberships(c, ids["mm"]) == {}


def test_superuser_only_routes(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = user(c, "dd")["id"]
    mm = as_user(app, "mm")
    for path in ("/admin/status", "/admin/probe-releases"):              # servers pages: test_servers_admin_pages
        assert mm.get(path).status_code == 403, path
    n_users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    for path in (f"/admin/users/{dd}/delete", f"/admin/users/{dd}/reset-2fa", f"/admin/users/{dd}/reset",
                 "/admin/servers/2/disable"):
        assert post(mm, path).status_code == 403, path
    assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == n_users
    assert c.execute("SELECT COUNT(*) FROM invites").fetchone()[0] == 0
    assert c.execute("SELECT enabled FROM servers WHERE id = 2").fetchone()[0] == 1
    nav = mm.get("/admin/users").text                          # v2: Administration has its own menu
    assert 'href="/admin/users"' in nav and 'href="/admin/servers"' in nav and "/admin/probe-releases" not in nav
    own = as_user(app, "own")
    assert own.get("/admin/servers").status_code == 200 and own.get("/admin/status").status_code == 200


def test_superuser_cannot_be_demoted(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = user(c, "own")["id"]
    for tc, code in ((as_user(app, "mm"), 404), (as_user(app, "own"), 400)):   # mm cannot even open him
        assert post(tc, f"/admin/users/{own}/member", server_id=1, role="viewer").status_code == code
        assert post(tc, f"/admin/users/{own}/projects", server_id=1, items="alpha").status_code == code
    assert c.execute("SELECT COUNT(*) FROM server_members WHERE user_id = ?", (own,)).fetchone()[0] == 0
    assert access.member_role(c, user(c, "own"), 2) == access.SUPERUSER


def test_invite_new_and_old_shapes(tmp_path):
    pi = access.parse_invite
    assert pi('{"2": {"role": "developer", "projects": ["alpha"]}}') == \
        {2: {"role": "developer", "projects": ["alpha"]}}
    assert pi('{"1": {"role": "root", "projects": ["*", "server", "x"]}}') == \
        {1: {"role": "viewer", "projects": ["*", "server"]}}           # unknown role: never more
    assert pi('{"1": ["shop"]}', "viewer") == {1: {"role": "viewer", "projects": ["shop"]}}
    assert pi('{"1": ["*"]}', "admin", [1, 2]) == {1: {"role": "manager", "projects": ["*"]},
                                                     2: {"role": "manager", "projects": []}}
    assert pi(None, "viewer", [1, 2]) == {1: {"role": "viewer", "projects": []}}
    assert pi(None, "admin", [1, 2]) == {1: {"role": "manager", "projects": []},
                                         2: {"role": "manager", "projects": []}}
    assert pi("not json", "viewer") == {1: {"role": "viewer", "projects": []}}
    # end to end: a manager invites to his server; a role he tries on another server is ignored
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    data = {"username": "newbie", "email": "newbie@redwood.example", "roles": ["1:developer", "2:manager"],
            "proj": ["1:alpha", "1:nope", "2:gamma"], "csrf": csrf(mm.get("/me").text)}
    page = mm.post("/admin/users/invite", data=data).text
    link = re.search(r'id="invite-link" value="([^"]+)"', page).group(1)
    path = link.split("://", 1)[-1].split("/", 1)[1]
    fresh = TestClient(app)
    form = fresh.get(f"/{path}")
    assert "developer on redwood-staging" in form.text and "meridian" not in form.text
    r = fresh.post(f"/{path}", data={"password": PW, "password2": PW, "csrf": csrf(form.text)},
                   follow_redirects=False)
    assert r.status_code == 303
    nb = user(c, "newbie")
    assert access.memberships(c, nb["id"]) == {1: "developer"}
    assert access.projects(c, nb["id"], 1) == {"alpha"} and access.scopes(c, nb["id"], 1) == {"alpha"}
    assert nb["role"] == "viewer"           # the pre-roles column: no manager grant
