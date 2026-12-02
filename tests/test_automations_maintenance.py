"""automations: maintenance window — reason, ≤24 h, owner/manager, audited, lowers mails only."""
import pytest

from sentinel import auth, mailer, maintenance
from sentinel.hostaudit import add_event
from tests.test_ban_groups import srv
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)
from tests.test_sentinel import member


def test_rules_of_a_window(env):
    c, s = env["c"], srv(env, env["meridian"])
    with pytest.raises(maintenance.MaintenanceError):
        maintenance.start(c, user(c), s, "  ", 2)
    with pytest.raises(maintenance.MaintenanceError):
        maintenance.start(c, user(c), s, "PHP upgrade", 25)
    w = maintenance.start(c, user(c), s, "PHP upgrade", 2)
    assert w["reason"] == "PHP upgrade" and maintenance.active(c, env["birch"]) is None
    assert maintenance.end(c, user(c), s) and maintenance.active(c, env["meridian"]) is None
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'maintenance%' ORDER BY id")]
    assert acts == ["maintenance started", "maintenance ended"]


def test_developer_may_not(env):
    c = env["c"]
    auth.create_user(c, "dev", "a-long-enough-password", "viewer")
    member(c, "dev", env["meridian"], "developer")
    c.commit()
    dev = c.execute("SELECT * FROM users WHERE username = 'dev'").fetchone()
    with pytest.raises(PermissionError):
        maintenance.start(c, dev, srv(env, env["meridian"]), "deploy", 1)


def test_holds_high_mails_but_not_critical(env, monkeypatch):
    c = env["c"]
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "recipients", lambda conn, settings, server=None: [("ops@example.org", {"*"})])
    maintenance.start(c, user(c), srv(env, env["meridian"]), "PHP upgrade", 2)
    add_event(c, "probe", "fim", "high", "Changed config", server_id=env["meridian"])
    c.commit()
    mailer.send_events(c, env["s"])
    assert not sent
    held = c.execute("SELECT notified_at FROM events WHERE title = 'Changed config'").fetchone()[0]
    assert held is not None                                       # held, not pending forever; still listed
    add_event(c, "probe", "webshell", "critical", "Web shell found", server_id=env["meridian"])
    c.commit()
    mailer.send_events(c, env["s"])
    assert any("Web shell" in x for x in sent)


def test_card_and_route(env):
    from tests.test_phase45 import csrf_of
    from tests.test_sentinel import login
    tc, c = env["tc"], env["c"]
    login(tc, "alix", secret=env["secret"])
    page = tc.get("/s/meridian/actions").text
    assert "Maintenance window" in page
    r = tc.post("/s/meridian/actions/maintenance/start", data={"csrf": csrf_of(page), "reason": "deploy", "hours": 4},
                follow_redirects=False)
    assert r.status_code == 303 and maintenance.active(c, env["meridian"])["reason"] == "deploy"


def test_approval_mails_go_during_a_window(env, monkeypatch):
    """Batch 19 #1: a window holds medium/high alert mails only; mails asking for a decision always go."""
    import datetime as dt

    from sentinel import actions, nudges
    from sentinel.config import SUPERADMIN_EMAIL
    from tests.test_ban_groups import IP
    c, s = env["c"], env["s"]
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: sent.append((to, subject)))
    c.execute("UPDATE users SET email = 'alix@example.org'")
    now = dt.datetime.now(dt.timezone.utc)
    maintenance.start(c, user(c), srv(env, env["meridian"]), "PHP upgrade", 24, at=now - dt.timedelta(hours=1))
    aid = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 168}, "rule:ban_alerts", "", srv(env, env["meridian"]))
    c.execute("UPDATE actions SET rule = 'ban_alerts', proposed_at = ? WHERE id = ?",
              ((now - dt.timedelta(hours=13)).isoformat(timespec="seconds"), aid))
    c.commit()
    assert maintenance.active(c, env["meridian"], now) is not None
    assert nudges.approvals(c, s, now) == 2
    assert any("waits for approval" in subj for _, subj in sent)                       # 4 h, to the approver
    assert any(to == [SUPERADMIN_EMAIL] and "Nobody approved" in subj for to, subj in sent)  # 12 h, to Alix
