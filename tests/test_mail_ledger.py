"""Every mail Sentinel sends on its own is one row of mail_log with msg = 1, so mails can be counted."""
import pytest

from sentinel import hostaudit, mailer
from sentinel.db import connect
from tests.test_phase23 import settings_for


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    yield s, c
    c.close()


def ledger(c):
    return [dict(r) for r in c.execute("SELECT kind, addr, subject, ok, msg FROM mail_log ORDER BY id")]


def test_event_mail_is_written_to_the_ledger(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: None)
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080", "", "/host")
    c.commit()
    mailer.send_events(c, s, "test")
    assert ledger(c) == [{"kind": "event", "addr": "x@y.z", "ok": 1, "msg": 1,
                          "subject": "[redwood-staging] New public listener tcp/8080"}]
    assert mailer.used(c) == {"day": 1, "month": 1, "kinds": {"event": 1}}


def test_failed_mail_is_written_but_not_counted(env, monkeypatch):
    s, c = env

    def boom(*a, **k):
        raise OSError("smtp down")
    monkeypatch.setattr(mailer, "send", boom)
    with pytest.raises(OSError):
        mailer.post(c, s, "digest", "x@y.z", "subject", "text")
    assert [(r["kind"], r["ok"], r["msg"]) for r in ledger(c)] == [("digest", 0, 1)]
    assert mailer.used(c) == {"day": 0, "month": 0, "kinds": {}}


def test_a_mail_that_left_stays_counted_when_the_next_one_fails(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z", "q@y.z"))
    c = connect(s.db_path)
    calls = []

    def send(st, subject, text, html=None, to=None):
        calls.append(to[0])
        if len(calls) == 2:
            raise OSError("smtp gone")
    monkeypatch.setattr(mailer, "send", send)
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080", "", "/host")
    c.commit()
    with pytest.raises(OSError):
        mailer.send_events(c, s, "test")
    c.rollback()                                   # what watch.py does after a failed step
    assert mailer.used(c)["day"] == 1
    assert [(r["addr"], r["ok"]) for r in ledger(c)] == [(calls[0], 1), (calls[1], 0)]
    c.close()


def test_marker_rows_of_the_nudges_are_not_messages(env):
    s, c = env
    from sentinel import nudges
    nudges.log_mail(c, "reminder", "x@y.z", 1, "17", "Still not looked at", True)
    assert mailer.used(c)["day"] == 0


def _event(c, severity, title):
    hostaudit.add_event(c, "host", "port_opened", severity, title, "", "/host")
    c.commit()


def test_limit_holds_event_mails_but_never_a_critical_one(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), mail_day_max=2)
    c = connect(s.db_path)
    sent, owner = [], []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "send_owner_alert", lambda st, subject, body, link: owner.append(subject))
    mailer.record(c, "event", "x@y.z", 1, "event 0")
    mailer.record(c, "reminder", "x@y.z", 1, "reminder 0")       # immediate mails count towards the day
    c.commit()
    assert mailer.capped(c, s) == "daily mail limit reached (2 of 2)"

    _event(c, "high", "New public listener tcp/8080")
    assert mailer.send_events(c, s, "test") == "held: daily mail limit reached (2 of 2)"
    assert sent == [] and len(owner) == 1 and "held" in owner[0]
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 1
    mailer.send_events(c, s, "test")
    assert len(owner) == 1                                   # the owner is told once a day

    _event(c, "critical", "Malicious package x 1.0 in shop")
    out = mailer.send_events(c, s, "test")
    assert len(sent) == 1 and "2 security events" in out      # the critical one leaves, the held one with it
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 0


def test_limits_can_be_switched_off(tmp_path):
    s = settings_for(tmp_path, mail_day_max=0, mail_month_max=0)
    c = connect(s.db_path)
    for i in range(50):
        mailer.record(c, "event", "x@y.z", 1, f"mail {i}")
    assert mailer.capped(c, s) == ""


def test_month_limit_holds_event_mails_too(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), mail_day_max=0,
                     mail_month_max=2)
    c = connect(s.db_path)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "send_owner_alert", lambda st, subject, body, link: None)
    for i in range(2):
        mailer.record(c, "digest", "x@y.z", 1, f"digest {i}")
    c.commit()
    _event(c, "high", "New public listener tcp/8080")
    assert mailer.send_events(c, s, "test") == "held: monthly mail limit reached (2 of 2)" and sent == []


def test_digest_waits_at_the_month_limit_only(tmp_path, monkeypatch):
    import dataclasses
    from sentinel import servers
    from sentinel.db import kv_get
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), ai_url="",
                     mail_day_max=2, mail_month_max=2)
    c = connect(s.db_path)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "build_digest", lambda *a, **k: ("[x] digest", "text", "<p>html</p>"))
    for i in range(2):
        mailer.record(c, "event", "x@y.z", 1, f"event {i}")
    c.commit()
    key = mailer._kv("digest_last", servers.local(c))
    assert mailer.send_digest(c, s) == ("held: digests and reports wait at 85% of the monthly mail limit"
                                        " (2 of 2)")
    assert sent == [] and kv_get(c, key) is None                    # no mark moved: it covers this time later
    assert mailer.send_digest(c, dataclasses.replace(s, mail_month_max=4)) == "x@y.z: [x] digest"  # day limit: no
    assert sent == ["[x] digest"] and kv_get(c, key)


def test_digests_do_not_count_towards_the_daily_limit(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))     # 30 a day, 900 a month
    c = connect(s.db_path)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    for i in range(s.mail_day_max):         # the daily digest run: one per recipient and server
        mailer.record(c, "digest", "x@y.z", 1, f"digest {i}")
    mailer.record(c, "report", "x@y.z", 1, "report")
    mailer.record(c, "owner", "x@y.z", None, "notice")
    c.commit()
    assert mailer.used(c)["day"] == 0 and mailer.capped(c, s) == ""
    _event(c, "high", "New public listener tcp/8080")
    assert "held" not in mailer.send_events(c, s, "test") and len(sent) == 1


def test_digests_keep_off_the_last_part_of_the_month(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), ai_url="",
                     mail_day_max=0, mail_month_max=100)
    c = connect(s.db_path)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "send_owner_alert", lambda st, subject, body, link: None)
    monkeypatch.setattr(mailer, "build_digest", lambda *a, **k: ("[x] digest", "text", "<p>html</p>"))
    for i in range(86):
        mailer.record(c, "digest", "x@y.z", 1, f"digest {i}")
    c.commit()
    assert mailer.send_digest(c, s).startswith("held: digests and reports wait at 85%")
    _event(c, "high", "New public listener tcp/8080")
    assert "held" not in mailer.send_events(c, s, "test") and sent == ["[redwood-staging] New public listener tcp/8080"]
    for i in range(13):
        mailer.record(c, "event", "x@y.z", 1, f"event {i}")
    c.commit()                                                       # 100 of 100
    _event(c, "high", "New public listener tcp/8081")
    assert mailer.send_events(c, s, "test") == "held: monthly mail limit reached (100 of 100)"
    _event(c, "critical", "Malicious package x 1.0 in shop")
    assert "held" not in mailer.send_events(c, s, "test") and len(sent) == 2


def test_cap_notice_is_retried_when_it_failed(tmp_path, monkeypatch):
    from sentinel.db import kv_get
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), mail_day_max=1)
    c = connect(s.db_path)
    tries = []

    def alert(st, subject, body, link):
        tries.append(subject)
        if len(tries) == 1:
            raise OSError("smtp down")
    monkeypatch.setattr(mailer, "send_owner_alert", alert)
    mailer.record(c, "event", "x@y.z", 1, "event 0")
    c.commit()
    _event(c, "high", "New public listener tcp/8080")
    mailer.send_events(c, s, "test")
    assert len(tries) == 1 and kv_get(c, mailer.CAP_NOTICE) is None    # failed: no day mark
    mailer.send_events(c, s, "test")
    assert len(tries) == 2 and kv_get(c, mailer.CAP_NOTICE)
    mailer.send_events(c, s, "test")
    assert len(tries) == 2


def test_event_mail_links_to_triage_and_names_things_right(env, monkeypatch):
    s, c = env
    got = {}
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None:
                        got.update(subject=subject, text=text, html=html))
    hostaudit.add_event(c, "exposure", "exposure_found", "critical", "shop.example.com: .git exposed", "",
                        "/host/exposure/3")
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080 (node)", "", "/host")
    c.commit()
    ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")]
    mailer.send_events(c, s, "test")
    assert got["subject"] == "[redwood-staging] 2 security events, 1 critical, 1 high"
    for eid in ids:
        assert f"/s/redwood-staging/triage/event/{eid}" in got["html"]
        assert f"/s/redwood-staging/triage/event/{eid}" in got["text"]
    assert "CrowdSec" not in got["html"] and "Outside check" in got["html"]
    assert f'href="{s.base_url}/s/redwood-staging/triage"' in got["html"]
    sid = c.execute("SELECT id FROM servers WHERE slug = 'redwood-staging'").fetchone()[0]
    assert f'href="{s.base_url}/me?on={sid}#mail"' in got["html"]
    assert "Open threats" not in got["html"]
