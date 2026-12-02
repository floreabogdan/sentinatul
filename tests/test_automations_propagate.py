"""automations B1: "Block on my other servers too" — one 2FA code, only servers the approver may block on."""
import pytest

from sentinel import actions, auth
from tests.test_ban_groups import IP, code, srv
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)
from tests.test_sentinel import member


def _approved_ban(env, sid):
    c = env["c"]
    aid = actions.propose(c, env["s"], "ban_ip", {"ip": IP, "hours": 0}, "alix", "", srv(env, sid))
    actions.approve(c, env["s"], aid, user(c), code(env))
    return aid


def test_candidates_and_one_code(env):
    c = env["c"]
    aid = _approved_ban(env, env["meridian"])
    cands = actions.propagate_candidates(c, env["s"], user(c), actions.get(c, aid))
    ids = [s["id"] for s, _, _ in cands]
    assert env["birch"] in ids and env["meridian"] not in ids
    assert actions.propagate_hours(actions.get(c, aid)) == 720          # permanent source: 30 days by default
    gid = actions.propagate(c, env["s"], aid, user(c), [env["birch"]], 168, code(env, 30))
    a = actions.get(c, gid)
    assert a["status"] == "queued" and a["server_id"] == env["birch"] and a["params"]["hours"] == 168
    # blocked there now: not offered again
    ids = [s["id"] for s, _, _ in actions.propagate_candidates(c, env["s"], user(c), actions.get(c, aid))]
    assert env["birch"] not in ids


def test_wrong_code_writes_nothing(env):
    c = env["c"]
    aid = _approved_ban(env, env["meridian"])
    n = c.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    with pytest.raises(actions.ActionError):
        actions.propagate(c, env["s"], aid, user(c), [env["birch"]], 24, "000000")
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == n


def test_manager_of_one_server_gets_no_other(env):
    c = env["c"]
    aid = _approved_ban(env, env["meridian"])
    auth.create_user(c, "mm", "a-long-enough-password", "viewer")
    member(c, "mm", env["meridian"], "manager")
    c.commit()
    mm = c.execute("SELECT * FROM users WHERE username = 'mm'").fetchone()
    assert actions.propagate_candidates(c, env["s"], mm, actions.get(c, aid)) == []
    with pytest.raises(actions.ActionError, match="not available"):
        actions.propagate(c, env["s"], aid, mm, [env["birch"]], 24, code(env))


def test_only_approved_bans(env):
    c = env["c"]
    aid = actions.propose(c, env["s"], "ban_ip", {"ip": IP, "hours": 24}, "alix", "", srv(env, env["meridian"]))
    with pytest.raises(actions.ActionError, match="approved"):
        actions.propagate(c, env["s"], aid, user(c), [env["birch"]], 24, code(env))


def test_page_and_route(env):
    from tests.test_phase45 import csrf_of
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    aid = actions.propose(c, env["s"], "ban_ip", {"ip": IP, "hours": 24}, "alix", "", srv(env, env["meridian"]))
    c.execute("UPDATE actions SET status = 'done', done_at = decided_at, decided_at = proposed_at WHERE id = ?",
              (aid,))
    c.commit()
    login(tc, "alix", secret=env["secret"])
    page = tc.get(f"/s/meridian/actions/{aid}").text
    assert "Block on my other servers too" in page and "Birch" in page
    r = tc.post(f"/s/meridian/actions/{aid}/propagate", data={"csrf": csrf_of(page), "servers": env["birch"],
                                                         "hours": 24, "code": code(env, 30)}, follow_redirects=False)
    assert r.status_code == 303
    row = c.execute("SELECT * FROM actions WHERE server_id = ? AND kind = 'ban_ip'", (env["birch"],)).fetchone()
    assert row["status"] == "queued"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action proposed' AND detail LIKE ?",
                     (f"%copy of {aid}%",)).fetchone()[0] == 1


def test_bell_one_item_per_group(env):
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "", [srv(env, env["meridian"]),
                                                                             srv(env, env["birch"])])
    login(tc, "alix", secret=env["secret"])
    page = tc.get("/s/meridian/actions").text
    assert page.count("2 servers · needs your approval") == 1


# ---------- batch 19 #3: the same button on the IP dossier ----------
def _done_ban(env, sid, hours=24):
    c = env["c"]
    aid = actions.propose(c, env["s"], "ban_ip", {"ip": IP, "hours": hours}, "alix", "", srv(env, sid))
    c.execute("UPDATE actions SET status = 'done', decided_at = proposed_at, done_at = proposed_at WHERE id = ?",
              (aid,))
    c.commit()
    return aid


def test_ip_page_button_and_route(env):
    import re

    from tests.test_ban_groups import _alert
    from tests.test_phase45 import csrf_of
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    aid = _done_ban(env, env["meridian"])
    _alert(c, "own-birch", env["birch"], 3)                # its own alerts there: ticked
    c.commit()
    login(tc, "alix", secret=env["secret"])
    page = tc.get(f"/s/meridian/ip/{IP}").text
    assert "Block on my other servers too" in page and f"/actions/{aid}/propagate" in page
    assert re.search(rf'value="{env["birch"]}" checked> Birch', page)
    assert not re.search(r'value="1" checked>', page)        # this host: offered, not ticked (no alerts there)
    r = tc.post(f"/s/meridian/actions/{aid}/propagate", data={"csrf": csrf_of(page), "servers": env["birch"],
                "hours": 24, "code": code(env, 30), "back_to": "ip"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/s/meridian/ip/{IP}"
    row = c.execute("SELECT * FROM actions WHERE server_id = ? AND kind = 'ban_ip'", (env["birch"],)).fetchone()
    assert row["status"] == "queued" and row["group_id"] is None
    assert f'value="{env["birch"]}"' not in tc.get(f"/s/meridian/ip/{IP}").text      # blocked there now


def test_ip_page_no_button_without_an_approved_block(env):
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    login(tc, "alix", secret=env["secret"])
    assert "Block on my other servers too" not in tc.get(f"/s/meridian/ip/{IP}").text       # nothing proposed
    actions.propose(c, env["s"], "ban_ip", {"ip": IP, "hours": 24}, "alix", "", srv(env, env["meridian"]))
    assert "Block on my other servers too" not in tc.get(f"/s/meridian/ip/{IP}").text       # only proposed
    _done_ban(env, env["meridian"])
    un = actions.propose(c, env["s"], "unban_ip", {"ip": IP}, "alix", "", srv(env, env["meridian"]))
    c.execute("UPDATE actions SET status = 'done', proposed_at = '2999-01-01T00:00:00+00:00' WHERE id = ?", (un,))
    c.commit()
    assert "Block on my other servers too" not in tc.get(f"/s/meridian/ip/{IP}").text       # unblocked here since


def test_ip_page_client_sees_only_his_servers(env):
    """An external client (staff = 0) manages meridian and birch; another client's server (zeta) also saw the IP.
    The button offers birch only, and zeta's name appears nowhere on the page."""
    from sentinel import servers
    from tests.roles_fixture import make_client
    from tests.test_ban_groups import _alert
    from tests.test_remote_actions import ALL, STATUS
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    zeta, _ = servers.add(c, "zeta", "Zeta Other Client", "192.0.2.30", 22, actions=ALL)
    servers.record_status(c, servers.get(c, zeta), status=STATUS)
    _alert(c, "own-zeta", zeta, 4)
    _alert(c, "own-birch", env["birch"], 2)
    auth.create_user(c, "cli", "a-long-enough-password", "viewer")
    member(c, "cli", env["meridian"], "manager")
    member(c, "cli", env["birch"], "manager")
    c.commit()
    make_client(c, "cli")
    aid = _done_ban(env, env["meridian"])
    login(tc, "cli")
    page = tc.get(f"/s/meridian/ip/{IP}").text
    assert "Block on my other servers too" in page and f"/actions/{aid}/propagate" in page
    assert "Birch" in page
    assert "Zeta" not in page and "zeta" not in page and f'value="{zeta}"' not in page
    assert 'value="1"' not in page                         # nor the Redwood host


def test_ip_page_hidden_when_no_other_server(env):
    from tests.test_sentinel import login
    c, tc = env["c"], env["tc"]
    auth.create_user(c, "mm", "a-long-enough-password", "viewer")
    member(c, "mm", env["meridian"], "manager")
    c.commit()
    _done_ban(env, env["meridian"])
    login(tc, "mm")
    page = tc.get(f"/s/meridian/ip/{IP}").text
    assert "IP dossier" in page and "Block on my other servers too" not in page
