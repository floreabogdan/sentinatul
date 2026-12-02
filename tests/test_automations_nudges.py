"""automations: 4 h / 12 h approval mails and the one 30-min reminder for unacknowledged critical events."""
import datetime as dt
import sys

import pytest

from sentinel import actions, hostaudit, mailer, nudges, triage
from sentinel.config import SUPERADMIN_EMAIL
from tests.test_ban_groups import IP, srv
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)

NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture(autouse=True)
def _fresh_now(monkeypatch):
    """NOW at each test's start, not at import: the code under test stamps rows with the clock, and a
    long suite (CI) can reach a test many minutes after this module was imported."""
    monkeypatch.setattr(sys.modules[__name__], "NOW", dt.datetime.now(dt.timezone.utc))


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: out.append((to, subject)))
    return out


def _aged(c, aid, hours):
    c.execute("UPDATE actions SET proposed_at = ? WHERE id = ?",
              ((NOW - dt.timedelta(hours=hours)).isoformat(timespec="seconds"), aid))
    c.commit()


def test_approval_after_four_hours_once(env, sent):
    c, s = env["c"], env["s"]
    c.execute("UPDATE users SET email = 'alix@example.org'")
    aid = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 24}, "bob", "", srv(env, env["meridian"]))
    _aged(c, aid, 3)
    assert nudges.approvals(c, s, NOW) == 0
    _aged(c, aid, 5)
    assert nudges.approvals(c, s, NOW) == 1 and sent[0][0] == ["alix@example.org"]
    assert [tuple(r) for r in c.execute("SELECT addr, ok FROM mail_log WHERE msg = 1")] == \
        [("alix@example.org", 1)]                                            # one ledger row for the mail
    assert nudges.approvals(c, s, NOW + dt.timedelta(hours=2)) == 0          # once per proposal


def test_approvals_kind_off(env, sent):
    from sentinel import mailkinds
    c, s = env["c"], env["s"]
    c.execute("UPDATE users SET email = 'alix@example.org'")
    mailkinds.put(c, user(c)["id"], env["meridian"], {**mailkinds.defaults(), "approvals": "off"})
    aid = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 24}, "bob", "", srv(env, env["meridian"]))
    _aged(c, aid, 5)
    assert nudges.approvals(c, s, NOW) == 0


def test_rule_proposal_after_twelve_hours_goes_to_alix(env, sent):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 168}, "rule:ban_alerts", "", srv(env, env["meridian"]))
    c.execute("UPDATE actions SET rule = 'ban_alerts' WHERE id = ?", (aid,))
    _aged(c, aid, 13)
    nudges.approvals(c, s, NOW)
    assert ([SUPERADMIN_EMAIL], ) == tuple(t for t, subj in sent if "Nobody approved" in subj)


def _owner_mails(sent):
    return [subj for t, subj in sent if t == [SUPERADMIN_EMAIL] and "Nobody approved" in subj]


@pytest.mark.parametrize("by", ["ai", "bob"])
def test_ai_and_human_proposals_also_go_to_alix_after_twelve_hours(env, sent, by):
    c, s = env["c"], env["s"]
    aid = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 24}, by, "", srv(env, env["meridian"]))
    _aged(c, aid, 11)
    nudges.approvals(c, s, NOW)
    assert not _owner_mails(sent)                                  # 4 h mail only, not yet 12 h
    _aged(c, aid, 13)
    nudges.approvals(c, s, NOW)
    assert len(_owner_mails(sent)) == 1
    nudges.approvals(c, s, NOW + dt.timedelta(hours=3))
    assert len(_owner_mails(sent)) == 1                            # once per proposal


def test_twelve_hour_mail_one_per_hour_and_grouped(env, sent):
    c, s = env["c"], env["s"]
    a1 = actions.propose(c, s, "ban_ip", {"ip": IP, "hours": 24}, "ai", "", srv(env, env["meridian"]))
    a2 = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.51", "hours": 24}, "bob", "", srv(env, env["meridian"]))
    _aged(c, a1, 13)
    _aged(c, a2, 13)
    nudges.approvals(c, s, NOW)
    assert _owner_mails(sent) == ["[Sentinel] Nobody approved 2 proposals"]
    a3 = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.52", "hours": 24}, "carol", "", srv(env, env["meridian"]))
    _aged(c, a3, 13)
    nudges.approvals(c, s, NOW + dt.timedelta(minutes=10))
    assert len(_owner_mails(sent)) == 1                            # the cap: the third waits for the next hour
    nudges.approvals(c, s, NOW + dt.timedelta(minutes=70))
    assert len(_owner_mails(sent)) == 2 and nudges.logged(c, "approvals-owner", a3)


def _event(c, sid, minutes, sev="critical"):
    ts = (NOW - dt.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    cur = c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, notified_at, server_id)"
                    " VALUES(?, 'probe', 'fim', ?, 'Changed file', '', ?, ?)", (ts, sev, ts, sid))
    c.commit()
    return cur.lastrowid


def test_one_reminder_unless_triaged(env, sent, monkeypatch):
    c, s = env["c"], env["s"]
    monkeypatch.setattr(mailer, "recipients", lambda conn, settings, server=None: [("ops@example.org", {"*"})])
    _event(c, env["meridian"], 10)                            # too young
    eid = _event(c, env["meridian"], 45)
    seen = _event(c, env["meridian"], 50)
    triage.set_state(c, user(c), srv(env, env["meridian"]), "event", seen, "investigating", None)
    assert nudges.reminders(c, s, NOW) == 1
    assert "Changed file" in sent[0][1] and nudges.logged(c, "reminder", str(eid))
    assert nudges.reminders(c, s, NOW) == 0               # one reminder only


def test_reminder_only_for_critical_and_links_to_triage(env, sent, monkeypatch):
    c, s = env["c"], env["s"]
    bodies = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: bodies.append((subject, text)))
    monkeypatch.setattr(mailer, "recipients", lambda conn, settings, server=None: [("ops@example.org", {"*"})])
    old = (NOW - dt.timedelta(minutes=45)).isoformat(timespec="seconds")
    for sev, title in (("high", "Root logged in"), ("critical", "Malicious package x")):
        hostaudit.add_event(c, "host", "k", sev, title, "", "/host", ts=old, server_id=env["meridian"])
    c.execute("UPDATE events SET notified_at = ?", (old,))
    c.commit()
    crit = c.execute("SELECT id FROM events WHERE severity = 'critical'").fetchone()[0]
    assert nudges.reminders(c, s, NOW) >= 1
    assert all("Malicious package x" in subj and "Root logged in" not in text for subj, text in bodies)
    assert all(f"/triage/event/{crit}" in text for _, text in bodies)
