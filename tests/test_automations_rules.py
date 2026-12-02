"""automations: the fixed ban rule (B4) and the rule mechanism. Rules only PROPOSE."""
import datetime as dt
import uuid

from sentinel import actions, rules
from tests.test_ban_groups import IP
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)


def alert(c, sid, sev="medium", ip=IP, mixed="", n=10, total=10, ago=1):
    at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=ago)).isoformat(timespec="seconds")
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, server_id,"
              " n_events, mixed) VALUES(?, ?, 'crowdsecurity/http-probing', 'HTTP probing', ?, ?, ?, ?, ?, ?)",
              (uuid.uuid4().hex, at, sev, ip, total, sid, n, mixed))
    c.commit()


def test_three_medium_proposes_seven_days(env):
    c, s, sid = env["c"], env["s"], env["meridian"]
    alert(c, sid), alert(c, sid)
    assert rules.run(c, s) == []                        # 2 < 3
    alert(c, sid)
    [aid] = rules.run(c, s)
    a = actions.get(c, aid)
    assert a["status"] == "proposed" and a["proposed_by"] == "rule:ban_alerts" and a["params"]["hours"] == 168
    assert actions.evidence(a)["medium"] == 3 and a["server_id"] == sid
    assert rules.run(c, s) == []                        # already proposed: not again


def test_high_once_and_not_old_or_mixed(env):
    c, s = env["c"], env["s"]
    alert(c, env["meridian"], "high", ago=30)               # older than 24 h
    alert(c, env["birch"], "high", mixed="meridian", n=1, total=100)    # a minor share of a mixed alert
    assert rules.run(c, s) == []
    alert(c, env["birch"], "high")
    [aid] = rules.run(c, s)
    assert actions.get(c, aid)["server_id"] == env["birch"]


def test_reject_mutes_and_switch_off(env):
    c, s, sid = env["c"], env["s"], env["meridian"]
    for _ in range(3):
        alert(c, sid)
    [aid] = rules.run(c, s)
    actions.reject(c, aid, user(c))
    assert rules.muted(c, sid, "ban_alerts", IP)
    assert rules.run(c, s) == []
    c.execute("DELETE FROM rule_mutes")
    rules.put(c, sid, "ban_alerts", False, {}, "alix")
    assert rules.run(c, s) == []


def test_server_row_only_stricter(env):
    c, sid = env["c"], env["meridian"]
    rules.put(c, sid, "ban_alerts", True, {"medium": 1, "high": 5}, "mgr")
    eff = rules.effective(c, sid, "ban_alerts")
    assert eff["params"] == {"medium": 3, "high": 5}
    rules.put(c, rules.FLEET, "ban_alerts", False, {}, "alix")
    assert not rules.effective(c, sid, "ban_alerts")["enabled"]


def test_flood_cap(env):
    c, s, sid = env["c"], env["s"], env["meridian"]
    for i in range(rules.FLOOD + 2):
        alert(c, sid, "high", ip=f"45.148.11.{i + 1}")
    assert len(rules.run(c, s)) == rules.FLOOD


def test_rules_card_post(env):
    from tests.test_phase45 import csrf_of
    from tests.test_sentinel import login
    tc, c = env["tc"], env["c"]
    login(tc, "alix", secret=env["secret"])
    page = tc.get("/s/meridian/actions").text
    assert "Rule: Block an attacking IP" in page
    r = tc.post("/s/meridian/actions/rules", data={"csrf": csrf_of(page), "rule": "ban_alerts", "medium": 5,
                                               "high": 2}, follow_redirects=False)
    assert r.status_code == 303
    eff = rules.effective(c, env["meridian"], "ban_alerts")
    assert not eff["enabled"] and eff["params"] == {"medium": 5, "high": 2}
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'rule settings'").fetchone()[0] == 1
