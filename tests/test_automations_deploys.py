"""automations: "during deploy" label from the probe's deploy markers; a label only, nothing hidden."""
import datetime as dt

from sentinel import deploys, mailer, timeline
from sentinel.hostaudit import add_event
from tests.test_ban_groups import srv
from tests.test_remote_actions import env, user  # noqa: F401  (fixture)

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(**d):
    return (NOW + dt.timedelta(**d)).isoformat(timespec="seconds")


def test_record_and_near(env):
    c, sid = env["c"], env["meridian"]
    n = deploys.record(c, sid, [{"project": "shop", "version": "1.4.2", "at": iso(minutes=-10).replace("+00:00", "Z")},
                                {"project": "x", "at": "not a date"}, "junk"])
    assert n == 1 and deploys.record(c, sid, [{"project": "shop", "version": "1.4.2", "at": iso(minutes=-10)}]) == 0
    assert deploys.near(c, sid, iso(minutes=15))["version"] == "1.4.2"
    assert deploys.near(c, sid, iso(minutes=25)) is None                     # 35 min after it
    assert deploys.near(c, env["birch"], iso()) is None                     # another server
    assert deploys.label(deploys.near(c, sid, iso())) == "during deploy of shop 1.4.2"


def test_timeline_and_mail_label_critical_not_hidden(env, monkeypatch):
    c, sid = env["c"], env["meridian"]
    deploys.record(c, sid, [{"project": "shop", "version": "1.4.2", "at": iso(minutes=-5)}])
    add_event(c, "probe", "webshell", "critical", "Web shell found", ts=iso(), server_id=sid)
    c.commit()
    from sentinel.access import FULL
    rows = [r for r in timeline.build(c, srv(env, sid), FULL, True, 2)["rows"] if r.get("eid")]
    [r] = [r for r in rows if r["title"] == "Web shell found"]
    assert r["deploy"] == "during deploy of shop 1.4.2"
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: sent.append(text))
    monkeypatch.setattr(mailer, "recipients", lambda conn, settings, server=None: [("ops@example.org", {"*"})])
    mailer.send_events(c, env["s"])
    assert sent and "Web shell found (during deploy of shop 1.4.2)" in sent[0]


def test_audit_ingest_records_deploys(env):
    from sentinel import hostaudit
    c, sid = env["c"], env["birch"]
    hostaudit.ingest(c, {"collected_at": iso(), "deploys": [{"project": "p", "version": "2", "at": iso()}]},
                     env["s"], srv(env, sid))
    assert deploys.near(c, sid, iso(minutes=1))["project"] == "p"
