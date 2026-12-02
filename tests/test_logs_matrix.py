"""logs-part5 Task 15: every new or changed POST x every kind of user. Never a change without the permission on
every server involved; anonymous goes to /login."""
import pytest
from fastapi.testclient import TestClient

from sentinel import access, actions, auth, servers
from tests.test_ban_groups import IP, _alert, code
from tests.test_phase45 import csrf_of
from tests.test_remote_actions import env  # noqa: F401  (fixture)
from tests.test_sentinel import login, member

# who: (role on meridian, role on birch); alix (superuser) is the owner
WHO = {"mm": ("manager", "manager"), "m1": ("manager", None), "dd": ("developer", "developer"),
       "dn": ("developer", None), "vv": ("viewer", "viewer"), "out": (None, None)}


def people(env):
    c = env["c"]
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))   # the owner
    for name, (on_meridian, on_birch) in WHO.items():
        auth.create_user(c, name, "a-long-enough-password", "viewer")
        c.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (env["secret"], name))
        c.commit()
        if on_meridian:
            member(c, name, env["meridian"], on_meridian)
        if on_birch:
            member(c, name, env["birch"], on_birch)
    c.commit()


def may(env, who, perm):
    c = env["c"]
    u = c.execute("SELECT * FROM users WHERE username = ?", (who,)).fetchone()
    return all(access.can(c, u, servers.get(c, sid), perm) for sid in (env["meridian"], env["birch"]))


@pytest.mark.parametrize("who", ["alix", *WHO, None])
def test_logs_post_matrix(env, who):
    c = env["c"]
    people(env)
    _alert(c, "a", env["meridian"], 5)
    _alert(c, "b", env["birch"], 2)
    c.commit()
    tc = TestClient(env["tc"].app)
    if who:
        login(tc, who, secret=env["secret"])
    me = tc.get("/me", follow_redirects=True).text
    tok = csrf_of(me) if who else "x"
    before = c.execute("SELECT COUNT(*) FROM actions").fetchone()[0]

    # 1. one ban for two servers
    form = {"kind": "ban_ip", "ip": IP, "hours": "24", "servers": [str(env["meridian"]), str(env["birch"])],
            "csrf": tok}
    r = tc.post("/s/meridian/actions/propose", data=form, follow_redirects=False)
    made = c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] - before
    if who is None:
        assert r.status_code == 303 and r.headers["location"].startswith("/login")
    if who and may(env, who, "host_act"):
        assert r.status_code == 303 and made == 2, who
    else:
        assert r.status_code != 200 and made == 0, (who, r.status_code)

    # 2. approve a group (proposed by alix): one TOTP, every server, or nothing
    alix = c.execute("SELECT * FROM users WHERE username = 'alix'").fetchone()
    c.execute("DELETE FROM actions")
    c.commit()
    gid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, alix, "",
                                [servers.get(c, env["meridian"]), servers.get(c, env["birch"])])
    row = next(x for x in actions.group_rows(c, gid) if x["server_id"] == env["meridian"])
    r = tc.post(f"/s/meridian/actions/{row['id']}/approve", data={"csrf": tok, "code": code(env, 30)},
                follow_redirects=False)
    states = {x["status"] for x in actions.group_rows(c, gid)}
    if who and may(env, who, "host_act"):
        assert states == {"queued"} and r.status_code == 303, who
    else:
        assert states == {"proposed"} and r.status_code != 200, (who, r.status_code)

    # 3. the daily log budget: the owner (superuser) only
    r = tc.post(f"/admin/servers/{env['meridian']}/logs", data={"csrf": tok, "daily_mb": "300"},
                follow_redirects=False)
    mb = servers.get(c, env["meridian"])["log_daily_mb"]
    if who == "alix":
        assert r.status_code == 303 and mb == 300
    else:
        assert mb == 100 and r.status_code in (303, 403, 404) and (who or r.headers["location"].startswith("/login"))
