"""members-ui: the Users page (explainer first, servers as tags, requests waiting) and /me (own mail)."""
import re

from sentinel import access

from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf


def post(tc, path, page="/me", **data):
    token = csrf(tc.get(page).text)
    return tc.post(path, data={"csrf": token, **data}, follow_redirects=False)


def test_users_page_explainer_first_and_chips(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    html = own.get("/admin/users").text            # UI v2: the accounts list first; roles and invite have own pages
    assert html.index("Accounts") < html.index("Pending invitations")
    assert 'href="/admin/roles"' in html and 'href="/admin/users/invite"' in html
    assert 'class="tag" href="/admin/users/' in html and "MERIDIAN corp: viewer" in html
    assert "redwood-staging: manager" in html and "every server: owner" in html
    head = html[html.index("<h2>Accounts"):]
    head = head[head.index("<thead>"):head.index("</thead>")]
    assert re.findall(r"<th(?: [^>]*)?>([^<]*)</th>", head) == ["Person", "2FA", "Servers", "Last login", ""]
    roles = own.get("/admin/roles").text
    assert "What each role can do" in roles and "Ask for access to another server" in roles
    assert "Probe key and server settings" in roles and "Invite people" in roles


def test_manager_sees_only_his_server_chips(tmp_path):
    app, s, c = roles_app(tmp_path)
    access.set_member(c, user(c, "dd")["id"], 2, "viewer", "own")     # dd is also on meridian
    html = as_user(app, "mm").get("/admin/users").text
    assert "MERIDIAN corp" not in html and "meridian" not in html.lower()
    assert "redwood-staging: developer" in html


def test_requests_waiting_link(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    assert "access request" not in own.get("/admin/users").text
    assert post(as_user(app, "dd"), "/requests", page="/requests", server_id=2, role="viewer").status_code == 303
    html = own.get("/admin/users").text
    assert "1 access request waiting" in html and 'href="/requests"' in html
    assert "access request" not in as_user(app, "mm").get("/admin/users").text     # not his server


def scopes(c, name, sid):
    return access.scopes(c, user(c, name)["id"], sid)


def audit_rows(c, action):
    return [tuple(r) for r in c.execute("SELECT detail, server_id FROM audit WHERE action = ? ORDER BY id", (action,))]


def test_me_mail_cut_to_visible(tmp_path):
    app, s, c = roles_app(tmp_path)
    vv = as_user(app, "vv")                       # viewer on redwood-staging, project alpha only
    r = post(vv, "/me/mail", server_id=1, scope=["alpha", "beta", "server", "*"])
    assert r.status_code == 303 and r.headers["location"] == "/me?on=1#mail"
    assert scopes(c, "vv", 1) == {"alpha"}
    assert audit_rows(c, "mail list changed") == [("vv on redwood-staging (self): alpha", 1)]
    assert post(vv, "/me/mail", server_id=2, scope=["gamma"]).status_code == 404
    assert post(vv, "/me/mail", server_id=99, scope=["gamma"]).status_code == 404
    assert scopes(c, "vv", 2) == set()
    page = vv.get("/me").text                     # only what he may pick
    assert 'value="alpha"' in page and 'value="beta"' not in page and 'value="server"' not in page
    assert 'name="scope" value="*"' not in page


def test_me_mail_viewer_host(tmp_path):
    app, s, c = roles_app(tmp_path)
    vh = as_user(app, "vh")                       # viewer with only the host
    assert post(vh, "/me/mail", server_id=1, scope=["*", "alpha"]).status_code == 303
    assert scopes(c, "vh", 1) == {"server"}
    v0 = as_user(app, "v0")                       # viewer with nothing assigned
    assert post(v0, "/me/mail", server_id=1, scope=["*", "server", "alpha"]).status_code == 303
    assert scopes(c, "v0", 1) == set()
    assert "nothing to pick" in v0.get("/me").text


def test_me_mail_developer(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    assert post(dd, "/me/mail", server_id=1, scope=["beta", "server", "nope"]).status_code == 303
    assert scopes(c, "dd", 1) == {"beta", "server"}
    assert post(dd, "/me/mail", server_id=1, scope=["*", "beta"]).status_code == 303
    assert scopes(c, "dd", 1) == {"*"}
    assert post(dd, "/me/mail", server_id=1).status_code == 303
    assert scopes(c, "dd", 1) == set()
    assert audit_rows(c, "mail list changed")[-1] == ("dd on redwood-staging (self): none", 1)
    page = dd.get("/me").text
    assert 'name="scope" value="*"' in page and 'value="beta"' in page and 'value="server"' in page


def test_me_mail_csrf_and_owner(tmp_path):
    app, s, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    dd.get("/me")
    assert dd.post("/me/mail", data={"server_id": 1, "scope": ["*"]}, follow_redirects=False).status_code in (400, 403)
    assert scopes(c, "dd", 1) == set()
    own = as_user(app, "own")
    assert own.get("/me", follow_redirects=False).status_code == 303
    token = csrf(own.get("/admin/users").text)
    assert own.post("/me/mail", data={"csrf": token, "server_id": 1}, follow_redirects=False).status_code == 404


def test_me_picks_server(tmp_path):
    app, s, c = roles_app(tmp_path)
    access.set_member(c, user(c, "dd")["id"], 2, "viewer", "own")
    access.set_projects(c, user(c, "dd")["id"], 2, ["gamma"], "own")
    dd = as_user(app, "dd")
    page = dd.get("/me?on=2").text
    assert "Your mail from MERIDIAN corp" in page and 'value="gamma"' in page and 'href="/me?on=1#mail"' in page
    assert "Your mail from redwood-staging" in dd.get("/me?on=77").text      # unknown: the first one
    assert post(dd, "/me/mail", server_id=2, scope=["gamma", "*"]).status_code == 303
    assert scopes(c, "dd", 2) == {"gamma"}                                   # a viewer there


def test_me_request_link_only_for_requesters(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert 'href="/requests"' in as_user(app, "dd").get("/me").text
    assert 'href="/requests"' in as_user(app, "mm").get("/me").text
    assert 'href="/requests"' not in as_user(app, "vv").get("/me").text
