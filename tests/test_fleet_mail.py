"""probe-install-keys B14: mails for lifecycle events (always to the owner) and no alert mails for paused or
archived servers."""
import pytest

from sentinel import auth, hostaudit, mailer, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for


@pytest.fixture
def env(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None:
                        sent.append({"subject": subject, "text": text, "html": html, "to": list(to or [])}))
    yield s, c, sid, sent
    c.close()


def test_mail_on_pause_to_owner(env):
    s, c, sid, sent = env
    subject = mailer.lifecycle_mail(c, s, servers.get(c, sid), "paused", "alix")
    assert sent and sent[0]["to"] == [auth.SUPERADMIN_EMAIL]
    assert subject.startswith("[MERIDIAN]") and "paused" in subject.lower()
    assert "alix" in sent[0]["text"]


def test_mail_to_owner_when_manager_pauses(env):
    s, c, sid, sent = env
    mailer.lifecycle_mail(c, s, servers.get(c, sid), "paused", "maria")
    assert [m["to"] for m in sent] == [[auth.SUPERADMIN_EMAIL]]
    assert "maria" in sent[0]["text"] and "maria" in sent[0]["html"]


def test_mail_on_resume(env):
    s, c, sid, sent = env
    subject = mailer.lifecycle_mail(c, s, servers.get(c, sid), "resumed", "maria")
    assert "resumed" in subject.lower() and sent[0]["to"] == [auth.SUPERADMIN_EMAIL]


def test_mail_on_decommission_requested(env):
    s, c, sid, sent = env
    subject = mailer.lifecycle_mail(c, s, servers.get(c, sid), "decommission_requested", "alix")
    assert "decommission" in subject.lower()


def test_mail_archived_ban_not_removed_is_prominent(env):
    s, c, sid, sent = env
    report = {"ban_removed": False, "detail": "nginx reload failed <b>", "timers": "pending"}
    mailer.lifecycle_mail(c, s, servers.get(c, sid), "archived", "probe", report)
    m = sent[0]
    assert "the ban rules were NOT removed" in m["text"] and "nginx reload failed" in m["text"]
    assert "<strong>" in m["html"] and "the ban rules were NOT removed" in m["html"]
    assert "nginx reload failed &lt;b&gt;" in m["html"]       # the probe's text is escaped
    sent.clear()
    mailer.lifecycle_mail(c, s, servers.get(c, sid), "archived", "probe", {"ban_removed": True, "detail": "",
                                                                            "timers": "pending"})
    assert "NOT removed" not in sent[0]["text"]
    sent.clear()
    mailer.lifecycle_mail(c, s, servers.get(c, sid), "archived", "alix", None)      # without the probe
    assert "without a report from the probe" in sent[0]["text"]


def test_mail_failure_is_logged_not_raised(env, monkeypatch, caplog):
    s, c, sid, _ = env

    def boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(mailer, "send", boom)
    assert mailer.lifecycle_mail(c, s, servers.get(c, sid), "paused", "alix") == ""
    assert "smtp down" in caplog.text


def test_unknown_event_refused(env):
    s, c, sid, _ = env
    with pytest.raises(ValueError):
        mailer.lifecycle_mail(c, s, servers.get(c, sid), "rebooted", "alix")


def server_event(c, sid, title="New public listener tcp/8080"):
    hostaudit.add_event(c, "host", "port_opened", "high", title, "", "/host", server_id=sid)
    c.commit()


def test_no_alert_mails_for_archived_server(env):
    s, c, sid, sent = env
    server_event(c, sid)
    servers.archive(c, sid, "alix", None)
    out = mailer.send_events(c, s)
    assert not sent and "archived" in out
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 0


def test_no_alert_mails_while_paused(env):
    s, c, sid, sent = env
    servers.request_command(c, sid, "pause", "alix", None)
    servers.record_status(c, servers.get(c, sid), status={"state": "paused", "commands": ["pause"]})
    server_event(c, sid)
    assert not sent and "paused" in mailer.send_events(c, s)
    # the digest skips it too
    mailer.send_digest(c, s)
    assert all("[MERIDIAN]" not in m["subject"] for m in sent)
