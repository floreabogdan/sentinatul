"""Multi-server part 1, task 9: actions on remote servers. Approved (TOTP) actions wait in the database,
the probe of that server fetches them when it polls and reports the result back."""
import datetime as dt
import json
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from sentinel import actions, ai, auth, hostaudit, importer, servers, watch
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_phase45 import csrf_of, llm
from tests.test_sentinel import login, write_infra_run

POLL = "/api/probe/v1/actions"
ALL = ["remove_key", "ban_ip", "unban_ip", "restart_container", "update_container"]
STATUS = {"version": "1.0", "actions": ALL, "ban": {"method": "nginx-proxy", "active": True},
          "update_container": "enabled"}


def remote_run(inbox, slug, container):
    d = write_infra_run(inbox / slug)
    meta = json.loads((d / "meta.json").read_text())
    meta["server"] = slug
    meta["containers"][0]["name"] = container
    (d / "meta.json").write_text(json.dumps(meta))
    return d


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    meridian, meridian_token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501, ban="nginx-proxy", actions=ALL)
    birch, birch_token = servers.add(c, "birch", "Birch", "192.0.2.20", 22, actions=ALL)
    importer.import_run(c, remote_run(tmp_path / "inbox", "meridian", "meridian-app"))
    servers.record_status(c, servers.get(c, meridian), status=STATUS)
    servers.record_status(c, servers.get(c, birch), status=STATUS)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    secret = auth.new_totp_secret()
    c.execute("UPDATE users SET totp_secret = ?", (secret,))
    c.commit()
    hostaudit._cache.clear()
    from sentinel.web import create_app
    yield {"s": s, "c": c, "tc": TestClient(create_app(s)), "secret": secret, "meridian": meridian, "birch": birch,
           "meridian_token": meridian_token, "birch_token": birch_token}
    c.close()


def user(c):
    return c.execute("SELECT * FROM users WHERE username = 'alix'").fetchone()


def approve(env, aid, offset=0):
    actions.approve(env["c"], env["s"], aid, user(env["c"]), pyotp.TOTP(env["secret"]).at(time.time() + offset))


def poll(env, token, status=STATUS):
    headers = {"Authorization": f"Bearer {token}"}
    if status is not None:
        headers["X-Probe-Status"] = json.dumps(status, separators=(",", ":"))
    return env["tc"].get(POLL, headers=headers)


def answer(env, token, item_id, ok=True, output="restarted"):
    return env["tc"].post(f"{POLL}/{item_id}/result", json={"ok": ok, "output": output},
                          headers={"Authorization": f"Bearer {token}"})


def test_remote_action_flow(env):
    c, s = env["c"], env["s"]
    meridian = servers.get(c, env["meridian"])
    with pytest.raises(actions.ActionError):           # local containers are not meridian's
        actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix", server=meridian)
    aid = actions.propose(c, s, "restart_container", {"container": "meridian-app"}, "alix", server=meridian)
    assert actions.get(c, aid)["server_id"] == env["meridian"]
    assert poll(env, env["meridian_token"]).json() == {"items": []}          # nothing before approval
    approve(env, aid)
    assert not list((s.host_dir / "requests").glob("*.json"))          # nothing on disk for a remote server
    assert actions.get(c, aid)["status"] == "queued"
    r = poll(env, env["meridian_token"])
    assert r.status_code == 200
    items = r.json()["items"]
    assert [(i["id"], i["kind"], i["params"], i["approved_by"]) for i in items] == \
        [(aid, "restart_container", {"container": "meridian-app"}, "alix")]
    assert items[0]["approved_at"] and items[0]["expires_at"] > items[0]["approved_at"]
    assert poll(env, env["meridian_token"]).json() == {"items": []}          # delivered once only
    row = servers.get(c, env["meridian"])
    assert row["last_poll_at"] and servers.probe_info(row)["ban"] == {"method": "nginx-proxy", "active": True}
    r = answer(env, env["meridian_token"], aid, output="x" * 5000)
    assert r.status_code == 200
    a = actions.get(c, aid)
    assert a["status"] == "done" and len(a["result"]) == 1500 and a["done_at"]
    ev = c.execute("SELECT kind, server_id, ref FROM events WHERE source = 'action'").fetchone()
    assert tuple(ev) == ("action_done", env["meridian"], f"/actions/{aid}")
    assert c.execute("SELECT 1 FROM audit WHERE action = 'action result' AND detail LIKE ?",
                     (f"{aid}%",)).fetchone()
    assert answer(env, env["meridian_token"], aid).status_code == 404       # replay: already finished


def test_web_propose_on_remote_server(env):
    tc = env["tc"]
    login(tc, secret=env["secret"])
    page = tc.get("/actions?server=meridian").text
    r = tc.post("/actions/propose", data={"csrf": csrf_of(page), "kind": "restart_container",
                                          "container": "meridian-app", "server_id": str(env["meridian"])})
    assert r.status_code == 200 and "Approve and run" in r.text
    aid = str(r.url).rsplit("/", 1)[1]
    assert actions.get(env["c"], aid)["server_id"] == env["meridian"]


def test_other_server_cannot_poll_or_answer(env):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "restart_container", {"container": "meridian-app"}, "alix",
                          server=servers.get(c, env["meridian"]))
    approve(env, aid)
    assert poll(env, env["birch_token"]).json() == {"items": []}
    assert actions.get(c, aid)["delivered_at"] is None
    assert poll(env, "sp_wrong").status_code == 401
    assert poll(env, env["meridian_token"]).json()["items"][0]["id"] == aid
    assert answer(env, env["birch_token"], aid).status_code == 404
    assert answer(env, env["meridian_token"], "nope").status_code == 404
    assert actions.get(c, aid)["status"] == "queued"
    # a local action is never delivered to a probe, its id cannot be answered either
    local = actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix")
    approve(env, local, 30)
    assert poll(env, env["meridian_token"]).json() == {"items": []}
    assert answer(env, env["meridian_token"], local).status_code == 404
    # malformed results are refused
    r = env["tc"].post(f"{POLL}/{aid}/result", json={"ok": "yes", "output": 1},
                       headers={"Authorization": f"Bearer {env['meridian_token']}"})
    assert r.status_code == 400
    r = env["tc"].post(f"{POLL}/{aid}/result", content=b"{" + b" " * 9000 + b"}",
                       headers={"Authorization": f"Bearer {env['meridian_token']}", "Content-Type": "application/json"})
    assert r.status_code == 413
    r = env["tc"].post(f"{POLL}/{aid}/result", content=b"[" * 5000,     # too deep for json: 400, not a 500
                       headers={"Authorization": f"Bearer {env['meridian_token']}", "Content-Type": "application/json"})
    assert r.status_code == 400
    assert actions.get(c, aid)["status"] == "queued"


def test_kind_not_allowed(env):
    c, s = env["c"], env["s"]
    poll(env, env["meridian_token"], {**STATUS, "actions": ["remove_key", "ban_ip", "unban_ip", "restart_container"],
                                  "update_container": "not enabled in the config"})
    meridian = servers.get(c, env["meridian"])
    assert "update_container" not in actions.allowed(meridian)
    with pytest.raises(actions.ActionError, match="not enabled on MERIDIAN"):
        actions.propose(c, s, "update_container", {"container": "meridian-app"}, "alix", server=meridian)
    # enabled by the probe but not by the admin
    servers.update(c, env["meridian"], "alix", actions=["remove_key"])
    meridian = servers.get(c, env["meridian"])
    assert actions.allowed(meridian) == ("remove_key",)
    with pytest.raises(actions.ActionError, match="not enabled"):
        actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7"}, "alix", server=meridian)
    assert set(actions.allowed(None)) == {*actions.LEGACY, "remove_key"}
    # an oversized or broken status header is ignored, the poll still works
    before = servers.probe_info(servers.get(c, env["meridian"]))
    assert poll(env, env["meridian_token"], {"version": "x" * 5000}).status_code == 200
    assert servers.probe_info(servers.get(c, env["meridian"])) == before        # the oversized header was ignored
    r = env["tc"].get(POLL, headers={"Authorization": f"Bearer {env['meridian_token']}", "X-Probe-Status": "{nope"})
    assert r.status_code == 200


def test_protected_addresses(env):
    c, s = env["c"], env["s"]
    meridian = servers.get(c, env["meridian"])
    for ip in ("66.77.77.30", "11.22.33.44"):
        with pytest.raises(actions.ActionError, match="cannot be blocked"):
            actions.propose(c, s, "ban_ip", {"ip": ip}, "alix", server=meridian)
        with pytest.raises(actions.ActionError, match="cannot be blocked"):
            actions.propose(c, s, "ban_ip", {"ip": ip}, "alix")
    c.execute("UPDATE servers SET address = '45.148.10.99' WHERE id = ?", (env["meridian"],))
    c.commit()
    with pytest.raises(actions.ActionError, match="cannot be blocked"):
        actions.propose(c, s, "ban_ip", {"ip": "45.148.10.99"}, "alix", server=servers.get(c, env["meridian"]))
    # another watched server's address, and carrier-grade NAT (not private, not global)
    with pytest.raises(actions.ActionError, match="address of"):
        actions.propose(c, s, "ban_ip", {"ip": "45.148.10.99"}, "alix")
    with pytest.raises(actions.ActionError, match="private or special"):
        actions.propose(c, s, "ban_ip", {"ip": "100.64.1.2"}, "alix", server=meridian)


def test_delivered_timeout(env):
    c, s = env["c"], env["s"]
    meridian = servers.get(c, env["meridian"])
    aid = actions.propose(c, s, "restart_container", {"container": "meridian-app"}, "alix", server=meridian)
    approve(env, aid)
    poll(env, env["meridian_token"])
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=31)).isoformat(timespec="seconds")
    c.execute("UPDATE actions SET delivered_at = ? WHERE id = ?", (old, aid))
    # approved but the probe never polled within action_hours
    never = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7"}, "alix", server=meridian)
    approve(env, never, 30)
    stale = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=s.action_hours, minutes=1)).isoformat(timespec="seconds")
    c.execute("UPDATE actions SET decided_at = ? WHERE id = ?", (stale, never))
    # a key removal handed out and never answered
    rid = hostaudit.request_removal(c, s, {"user": "deploy", "fingerprint": "SHA256:abc"}, "alix", meridian)
    c.execute("UPDATE key_requests SET delivered_at = ? WHERE id = ?", (old, rid))
    c.commit()
    assert poll(env, env["birch_token"]).json() == {"items": []}
    out = watch.run_once(s, mail=False)
    assert out.get("actions_failed") == 3
    k = c.execute("SELECT status, detail FROM key_requests WHERE id = ?", (rid,)).fetchone()
    assert k["status"] == "failed" and k["detail"] == "no result from the probe within 30 min"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action result' AND detail LIKE ?",
                     (f"{rid} FAILED%",)).fetchone()[0] == 1
    a = actions.get(c, aid)
    assert a["status"] == "failed" and a["result"] == "no result from the probe within 30 min"
    b = actions.get(c, never)
    assert b["status"] == "failed" and "did not poll" in b["result"]
    assert poll(env, env["meridian_token"]).json() == {"items": []}          # too old: never delivered now
    assert answer(env, env["meridian_token"], aid).status_code == 404        # a late answer does not count
    assert c.execute("SELECT COUNT(*) FROM events WHERE source = 'action' AND kind = 'action_failed'"
                     " AND server_id = ?", (env["meridian"],)).fetchone()[0] == 3


def test_remote_key_removal_delivered(env):
    c, s = env["c"], env["s"]
    meridian = servers.get(c, env["meridian"])
    rid = hostaudit.request_removal(c, s, {"user": "deploy", "fingerprint": "SHA256:abc", "comment": "old"}, "alix", meridian)
    items = poll(env, env["meridian_token"]).json()["items"]
    assert [(i["id"], i["kind"], i["params"]) for i in items] == \
        [(rid, "remove_key", {"user": "deploy", "fingerprint": "SHA256:abc"})]
    assert items[0]["approved_by"] == "alix" and items[0]["expires_at"]
    assert poll(env, env["meridian_token"]).json() == {"items": []}
    assert answer(env, env["meridian_token"], rid, ok=False, output="no such key").status_code == 200
    r = c.execute("SELECT status, detail, done_at FROM key_requests WHERE id = ?", (rid,)).fetchone()
    assert r["status"] == "failed" and r["detail"] == "no such key" and r["done_at"]
    # remove_key disabled on birch after the request: not delivered, failed with that reason (event + audit)
    rid2 = hostaudit.request_removal(c, s, {"user": "x", "fingerprint": "SHA256:x"}, "alix", servers.get(c, env["birch"]))
    c.execute("UPDATE servers SET actions = '[]' WHERE id = ?", (env["birch"],))
    c.commit()
    assert poll(env, env["birch_token"]).json() == {"items": []}
    r = c.execute("SELECT status, detail FROM key_requests WHERE id = ?", (rid2,)).fetchone()
    assert r["status"] == "failed" and "remove_key is no longer enabled on Birch" in r["detail"]
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'action_failed' AND server_id = ?",
                     (env["birch"],)).fetchone()[0] == 1
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'action result' AND detail LIKE ?",
                     (f"{rid2}%",)).fetchone()[0] == 1


def test_kind_disabled_after_approval_fails_with_reason(env):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "restart_container", {"container": "meridian-app"}, "alix",
                          server=servers.get(c, env["meridian"]))
    approve(env, aid)
    servers.update(c, env["meridian"], "alix", actions=["ban_ip"])
    assert poll(env, env["meridian_token"]).json() == {"items": []}
    a = actions.get(c, aid)
    assert a["status"] == "failed" and a["result"] == "restart_container is no longer enabled on MERIDIAN; nothing was run"
    assert answer(env, env["meridian_token"], aid).status_code == 404


def test_threats_open_ban_is_per_server(env):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7"}, "alix", server=servers.get(c, env["meridian"]))
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, targets, paths,"
              " server_id) VALUES('u1', ?, 'x', 'x', 'high', '45.148.10.7', 1, '[]', '[]', 1)",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    c.commit()
    tc = env["tc"]
    login(tc, secret=env["secret"])
    assert "Block 45.148.10.7" in tc.get("/threats?ip=45.148.10.7&server=redwood-staging").text
    # redwood-staging's Threats page does not take meridian's proposal for its own (remote Threats come in part 5)
    assert f"/s/redwood-staging/actions/{aid}" not in tc.get("/threats?ip=45.148.10.7&server=redwood-staging").text   # the bell may link meridian's
    local = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7"}, "alix")
    assert f"/actions/{local}" in tc.get("/threats?ip=45.148.10.7&server=redwood-staging").text


def test_local_flow_unchanged(env):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "restart_container", {"container": "shop-php"}, "alix")
    assert actions.get(c, aid)["server_id"] == 1
    approve(env, aid)
    assert json.loads((s.host_dir / "requests" / f"{aid}.json").read_text())["params"] == {"container": "shop-php"}
    # a result file for a remote action id is ignored by the local sync
    meridian = servers.get(c, env["meridian"])
    rid = actions.propose(c, s, "restart_container", {"container": "meridian-app"}, "alix", server=meridian)
    approve(env, rid, 30)
    (s.host_dir / "results").mkdir()
    (s.host_dir / "results" / f"{rid}.json").write_text(json.dumps({"ok": True, "detail": "forged"}))
    hostaudit.sync_requests(c, s)
    assert actions.get(c, rid)["status"] == "queued"


def test_ai_block_targets_the_alerts_server(env):
    c, s = env["c"], env["s"]
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, targets, paths,"
              " server_id) VALUES('u1', '2026-11-24T10:00:00+00:00', 'x', 'x', 'high', '45.148.10.7', 1, '[]', '[]', ?)",
              (env["meridian"],))
    c.commit()
    s2 = s.__class__(**{**s.__dict__, "ai_url": "http://llm:8080"})
    ai.request(c, s2, "threat:45.148.10.7", "alix")
    ai.process_one(c, s2, llm("Attacker.\nCHOICE: ban_7d"))
    rows = c.execute("SELECT kind, server_id FROM actions").fetchall()
    assert [tuple(r) for r in rows] == [("ban_ip", env["meridian"])]


def test_actions_other_servers_and_threats_banner_per_server(env):
    """Actions of a probe server does not list itself under "Other servers"; the red "CrowdSec is not
    connected" banner is the local host's only (a probe server sends its own alerts)."""
    tc = env["tc"]
    login(tc, secret=env["secret"])
    page = tc.get("/s/meridian/actions").text
    assert "<h1>Actions</h1>" in page
    other = page.split("<h2>Other servers</h2>")[1]
    assert 'data-href="/s/birch/actions"' in other and 'data-href="/s/meridian/actions"' not in other
    remote = tc.get("/s/meridian/threats")
    assert remote.status_code == 200 and "CrowdSec is not connected" not in remote.text
    assert 'action="/s/meridian/threats/poll"' not in remote.text
    assert "CrowdSec is not connected" in tc.get("/s/redwood-staging/threats").text
