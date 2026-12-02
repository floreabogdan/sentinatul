"""logs-part5 Task 10: one ban proposal and one approval for several servers."""
import datetime as dt
import time

import pyotp
import pytest

from sentinel import actions, auth, threats
from sentinel.db import connect
from tests.test_phase45 import csrf_of
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)
from tests.test_sentinel import login, member

IP = "45.148.10.50"


def code(env, offset=0):
    return pyotp.TOTP(env["secret"]).at(time.time() + offset)


def srv(env, sid):
    from sentinel import servers
    return servers.get(env["c"], sid)


def test_group_propose_creates_row_per_server(env):
    c = env["c"]
    gid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "both hit",
                                [srv(env, env["meridian"]), srv(env, env["birch"])])
    rows = actions.group_rows(c, gid)
    assert sorted(r["server_id"] for r in rows) == sorted([env["meridian"], env["birch"]])
    assert {r["status"] for r in rows} == {"proposed"} and {r["group_id"] for r in rows} == {gid}


def test_single_server_is_plain_proposal(env):
    c = env["c"]
    aid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "", [srv(env, env["meridian"])])
    assert actions.get(c, aid)["group_id"] is None


def test_group_approve_one_totp(env):
    c = env["c"]
    gid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "",
                                [srv(env, env["meridian"]), srv(env, env["birch"])])
    first = actions.group_rows(c, gid)[0]["id"]
    out = actions.approve(c, env["s"], first, user(c), code(env))
    assert "2 server(s)" in out
    assert {r["status"] for r in actions.group_rows(c, gid)} == {"queued"}
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action approved'").fetchone()[0] == 2
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action approval refused'").fetchone()[0] == 0


def test_group_each_probe_gets_its_own_item(env):
    c = env["c"]
    gid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "",
                                [srv(env, env["meridian"]), srv(env, env["birch"])])
    actions.approve(c, env["s"], actions.group_rows(c, gid)[0]["id"], user(c), code(env))
    for sid in (env["meridian"], env["birch"]):
        items = actions.pending_for(c, env["s"], srv(env, sid))
        assert [i["params"]["ip"] for i in items if i.get("kind") == "ban_ip"] == [IP]


def test_group_approve_needs_all_servers(env):
    c = env["c"]
    gid = actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "",
                                [srv(env, env["meridian"]), srv(env, env["birch"])])
    auth.create_user(c, "mm", "a-long-enough-password", "viewer")
    c.execute("UPDATE users SET totp_secret = ? WHERE username = 'mm'", (env["secret"],))
    member(c, "mm", env["meridian"], "manager")
    c.commit()
    mm = c.execute("SELECT * FROM users WHERE username = 'mm'").fetchone()
    meridian_row = next(r for r in actions.group_rows(c, gid) if r["server_id"] == env["meridian"])
    with pytest.raises(PermissionError, match="Birch"):
        actions.approve(c, env["s"], meridian_row["id"], mm, code(env))
    assert {r["status"] for r in actions.group_rows(c, gid)} == {"proposed"}
    # over HTTP: 403, nothing approved
    tc = env["tc"]
    login(tc, "mm", secret=env["secret"])
    page = tc.get(f"/s/meridian/actions/{meridian_row['id']}").text
    r = tc.post(f"/s/meridian/actions/{meridian_row['id']}/approve",
                data={"csrf": csrf_of(page), "code": code(env, 30)}, follow_redirects=False)
    assert r.status_code == 403
    assert {r["status"] for r in actions.group_rows(c, gid)} == {"proposed"}
    assert "Birch" not in page or "server(s) you do not see" in page


def test_group_protected_ip_refused(env):
    c = env["c"]
    c.execute("UPDATE servers SET address = ? WHERE id = ?", (IP, env["birch"]))
    c.commit()
    with pytest.raises(actions.ActionError, match="Birch"):
        actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "",
                              [srv(env, env["meridian"]), srv(env, env["birch"])])
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def _alert(c, uuid, sid, n_events, mixed=""):
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, server_id,"
              " n_events, mixed) VALUES(?, ?, 'crowdsecurity/http-sqli', 'SQLi', 'high', ?, 5, ?, ?, ?)",
              (uuid, dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), IP, sid, n_events, mixed))


def test_mixed_only_server_not_preselected(env):
    c = env["c"]
    _alert(c, "a", env["meridian"], 5, "birch")
    _alert(c, "b", env["birch"], 0, "meridian")
    c.commit()
    cands = {s["slug"]: own for s, n, own in actions.ban_candidates(c, user(c), IP)}
    assert cands == {"meridian": True, "birch": False}


def test_group_shown_once_in_actions_list(env):
    c = env["c"]
    actions.propose_group(c, env["s"], {"ip": IP, "hours": 24}, user(c), "",
                          [srv(env, env["meridian"]), srv(env, env["birch"])])
    assert len([r for r in actions.listing(c, server_id=env["meridian"]) if r["kind"] == "ban_ip"]) == 1


def test_propose_group_csrf_and_audit(env):
    c = env["c"]
    _alert(c, "a", env["meridian"], 5)
    _alert(c, "b", env["birch"], 2)
    c.commit()
    tc = env["tc"]
    login(tc, secret=env["secret"])
    page = tc.get(f"/s/meridian/threats?ip={IP}").text
    assert 'name="servers"' in page and "Birch" in page
    form = {"kind": "ban_ip", "ip": IP, "hours": "24", "servers": [str(env["meridian"]), str(env["birch"])]}
    assert tc.post("/s/meridian/actions/propose", data={**form, "csrf": "nope"}, follow_redirects=False).status_code in (400, 403)
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    r = tc.post("/s/meridian/actions/propose", data={**form, "csrf": csrf_of(page)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/s/meridian/actions/")
    assert c.execute("SELECT COUNT(DISTINCT group_id) FROM actions").fetchone()[0] == 1
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action proposed'").fetchone()[0] == 2
    detail = tc.get(r.headers["location"]).text
    assert "One proposal for 2 servers" in detail
    # an unseen server id: 404, nothing written
    r = tc.post("/s/meridian/actions/propose", data={**form, "servers": ["999"], "csrf": csrf_of(page)},
                follow_redirects=False)
    assert r.status_code == 404
