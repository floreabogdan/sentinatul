"""members-ui: every POST of routes/members.py × every role, plus the GET leaks (deny by default).

Each case runs on a fresh app; actors go in dict order, so the one(s) allowed to change something come
last and the refused ones see the untouched state. `out` is the meridian-only viewer: a manager of
redwood-staging (mm) must get 404 for anything about him."""
import pytest
from fastapi.testclient import TestClient

from sentinel import access, accessreq, invites

from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import csrf

DENY = {"dd": 403, "dn": 403, "vv": 403, "v0": 403, "out": 403}


def setup_request(c, s=None, who="dd", sid=2):
    """A pending request of `who` (dd: on meridian)."""
    if who == "out":
        access.set_member(c, user(c, "out")["id"], 2, "developer", "own")
    return accessreq.create(c, user(c, who), sid, "viewer", "please")


def setup_invite(c, s):
    """An open invitation to meridian only, made by the owner."""
    invites.create(c, s, "own", "127.0.0.1", "newbie", "", {2: {"role": "viewer", "projects": ["gamma"]}})
    return c.execute("SELECT id FROM invites").fetchone()[0]


# (path, form, expected {actor: status}, setup(c) -> value for {x} in the path, check(c) after all actors)
CASES = [
    ("/admin/users/{out}/member", {"server_id": 2, "role": "developer"},
     {None: 303, **DENY, "mm": 404, "own": 303}, None,
     lambda c: access.memberships(c, user(c, "out")["id"]) == {2: "developer"}),
    ("/admin/users/{out}/projects", {"server_id": 2, "items": ["gamma"]},
     {None: 303, **DENY, "mm": 404, "own": 303}, None, None),
    ("/admin/users/{out}/notify", {"server_id": 2, "scope": ["*"]},
     {None: 303, **DENY, "mm": 404, "own": 303}, None,
     lambda c: access.scopes(c, user(c, "out")["id"], 2) == {"*"}),
    ("/admin/users/{dd}/member", {"server_id": 1, "role": "viewer"},
     {None: 303, **DENY, "mm": 303}, None,
     lambda c: access.memberships(c, user(c, "dd")["id"]) == {1: "viewer"}),
    ("/admin/users/{dd}/member", {"server_id": 2, "role": "viewer"},      # mm: not his server
     {**DENY, "mm": 404}, None,
     lambda c: access.memberships(c, user(c, "dd")["id"]) == {1: "developer"}),
    ("/admin/users/{dd}/projects", {"server_id": 1, "items": ["beta"]},
     {None: 303, **DENY, "mm": 303}, None,
     lambda c: access.projects(c, user(c, "dd")["id"], 1) == {"beta"}),
    ("/admin/users/{dd}/notify", {"server_id": 1, "scope": ["server"]},
     {None: 303, **DENY, "mm": 303}, None,
     lambda c: access.scopes(c, user(c, "dd")["id"], 1) == {"server"}),
    ("/admin/users/{out}/email", {"email": "o2@redwood.example"},
     {None: 303, **DENY, "mm": 403, "own": 303}, None,
     lambda c: user(c, "out")["email"] == "o2@redwood.example"),
    ("/admin/users/{dd}/email", {"email": "d2@redwood.example"},       # a manager never changes e-mails
     {**DENY, "mm": 403}, None, lambda c: user(c, "dd")["email"] == "dd@redwood.example"),
    ("/admin/users/{out}/reset", {}, {None: 303, **DENY, "mm": 403, "own": 303}, None, None),
    ("/admin/users/{dd}/reset-2fa", {}, {None: 303, **DENY, "mm": 403, "own": 303}, None, None),
    ("/admin/users/{out}/delete", {}, {None: 303, **DENY, "mm": 403, "own": 303}, None,
     lambda c: c.execute("SELECT 1 FROM users WHERE username = 'out'").fetchone() is None),
    ("/admin/users/invite", {"username": "newbie", "email": "n@redwood.example", "roles": ["2:viewer"]},
     {None: 303, **DENY, "mm": 303}, None,       # mm: meridian is not his, so the form is refused (flash)
     lambda c: c.execute("SELECT count(*) FROM invites").fetchone()[0] == 0),
    ("/admin/users/invite", {"username": "newbie", "email": "n@redwood.example", "roles": ["1:manager"]},
     {None: 303, **DENY, "mm": 303}, None,       # a manager may invite another manager to his server
     lambda c: c.execute("SELECT count(*) FROM invites WHERE created_by = 'mm'").fetchone()[0] == 1),
    ("/admin/invites/{x}/revoke", {}, {None: 303, **DENY, "mm": 404, "own": 303}, setup_invite,
     lambda c: c.execute("SELECT count(*) FROM invites").fetchone()[0] == 0),
    ("/requests", {"server_id": 2, "role": "viewer"},
     {None: 303, "own": 404, "vv": 404, "v0": 404, "out": 404, "mm": 303, "dd": 303, "dn": 303}, None,
     lambda c: c.execute("SELECT count(*) FROM access_requests WHERE server_id = 2").fetchone()[0] == 3),
    ("/requests/{x}/cancel", {},
     {None: 303, "own": 404, "mm": 404, "dn": 404, "vv": 404, "v0": 404, "out": 404, "dd": 303},
     setup_request, lambda c: c.execute("SELECT status FROM access_requests").fetchone()[0] == "cancelled"),
    ("/requests/{x}/approve", {"role": "viewer", "items": ["gamma"]},
     {None: 303, "mm": 404, "dd": 404, "dn": 404, "vv": 404, "v0": 404, "out": 404, "own": 303},
     setup_request, lambda c: access.memberships(c, user(c, "dd")["id"]).get(2) == "viewer"),
    ("/requests/{x}/reject", {},
     {None: 303, "mm": 404, "dd": 404, "dn": 404, "vv": 404, "v0": 404, "out": 404, "own": 303},
     setup_request, lambda c: c.execute("SELECT status FROM access_requests").fetchone()[0] == "rejected"),
    ("/requests/{x}/approve", {"role": "viewer", "items": ["alpha"]},        # out asks for redwood-staging
     {"dd": 404, "dn": 404, "vv": 404, "v0": 404, "out": 404, "mm": 303},
     lambda c, s: setup_request(c, s, "out", 1),
     lambda c: access.projects(c, user(c, "out")["id"], 1) == {"alpha"}),
    ("/me/mail", {"server_id": 1, "scope": ["*"]},
     {None: 303, "own": 404, "out": 404, "mm": 303, "dd": 303, "dn": 303, "vv": 303, "v0": 303}, None,
     lambda c: access.scopes(c, user(c, "out")["id"], 1) == set()),
    ("/me/mail", {"server_id": 2, "scope": ["*"]},
     {None: 303, "own": 404, "mm": 404, "dd": 404, "dn": 404, "vv": 404, "v0": 404, "out": 303}, None,
     lambda c: all(access.scopes(c, user(c, n)["id"], 2) == set() for n in ("mm", "dd", "vv"))),
]


def fill(path: str, c, x) -> str:
    return path.format(out=user(c, "out")["id"], dd=user(c, "dd")["id"], x=x)


def post(tc, path, **data):
    page = tc.get("/me", follow_redirects=True).text      # the owner is redirected to his user page
    return tc.post(path, data={"csrf": csrf(page), **data}, follow_redirects=False)


@pytest.mark.parametrize("path,form,expect,setup,check", CASES,
                         ids=[f"{i}-{p}" for i, (p, *_rest) in enumerate(CASES)])
def test_post_matrix(tmp_path, path, form, expect, setup, check):
    app, s, c = roles_app(tmp_path)
    x = setup(c, s) if setup else None
    target = fill(path, c, x)
    for who, status in expect.items():
        if who is None:
            r = TestClient(app).post(target, data={"csrf": "x", **form}, follow_redirects=False)
            assert (r.status_code, r.headers.get("location")) == (303, "/login"), (who, path)
            continue
        assert post(as_user(app, who), target, **form).status_code == status, (who, path)
    if check:
        assert check(c), path


def test_get_leaks(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = {who: as_user(app, who) for who in ("dd", "dn", "vv", "v0", "out")}
    for who in tc:
        assert tc[who].get("/admin/users").status_code == 403, who
    mm = as_user(app, "mm")
    assert mm.get(f"/admin/users/{user(c, 'out')['id']}").status_code == 404
    assert mm.get(f"/admin/users/{user(c, 'dd')['id']}?on=2").status_code in (200, 404)
    assert "MERIDIAN corp" not in mm.get(f"/admin/users/{user(c, 'dd')['id']}?on=2").text
    setup_request(c)
    page = mm.get("/requests").text
    assert "Waiting for your decision" not in page and "dd asks" not in page and "please" not in page
    assert "MERIDIAN corp" not in page.split("Ask for access")[0]
    assert "dd asks for viewer on MERIDIAN corp" in as_user(app, "own").get("/requests").text
    for who in ("vv", "v0", "out"):              # viewers: no request page at all
        assert tc[who].get("/requests").status_code == 404, who


@pytest.mark.parametrize("action,who,form", [("cancel", "dd", {}),
                                             ("approve", "own", {"role": "viewer", "items": ["gamma"]}),
                                             ("reject", "own", {})])
def test_request_decisions_need_csrf(tmp_path, action, who, form):
    """The one actor allowed to act, with a wrong token: 400 and nothing changes."""
    app, s, c = roles_app(tmp_path)
    rid = setup_request(c)
    tc = as_user(app, who)
    tc.get("/requests")
    r = tc.post(f"/requests/{rid}/{action}", data={"csrf": "wrong", **form}, follow_redirects=False)
    assert r.status_code == 400
    assert c.execute("SELECT status FROM access_requests").fetchone()[0] == "pending"
    assert 2 not in access.memberships(c, user(c, "dd")["id"])
