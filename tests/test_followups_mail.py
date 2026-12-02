"""servers-admin review round 2, N-2: a recipient the SMTP server refuses for good does not make the event
mail of a server retry forever (and re-send to everyone else)."""
import dataclasses
import datetime as dt
import smtplib

import pytest

from sentinel import mailer

from tests.roles_fixture import roles_app

GOOD, BAD = "good@example.com", "gone@example.com"


def add_event(c, title="ssh brute force"):
    c.execute("INSERT INTO events(ts, source, severity, kind, title, detail, server_id)"
              " VALUES(?, 'test', 'high', 'x', ?, '', 1)", (dt.datetime.now(dt.timezone.utc).isoformat(), title))
    c.execute("DELETE FROM kv WHERE k LIKE 'events_mailed%'")       # no throttle between the test's runs
    c.commit()


def pending(c):
    return c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0]


def refused_audits(c):
    return c.execute("SELECT COUNT(*) FROM audit WHERE action = 'event mail refused'").fetchone()[0]


def refused(addr, code, msg=b"5.1.1 mailbox unavailable"):
    return smtplib.SMTPRecipientsRefused({addr: (code, msg)})


@pytest.fixture
def world(tmp_path, monkeypatch):
    """`fail` maps an address to the exception its mail raises (default: BAD's mailbox is gone)."""
    app, s, c = roles_app(tmp_path)
    s = dataclasses.replace(s, mail_to=(GOOD, BAD))
    sent, fail = [], {BAD: refused(BAD, 550)}

    def fake_send(settings, subject, text, html=None, to=None):
        if to[0] in fail:
            raise fail[to[0]]
        sent.append(tuple(to))
    monkeypatch.setattr(mailer, "send", fake_send)
    return s, c, sent, fail


def test_permanently_refused_recipient_is_skipped(world):
    s, c, sent, fail = world
    add_event(c)
    out = mailer.send_events(c, s)
    assert sent == [(GOOD,)] and pending(c) == 0 and BAD in out
    assert refused_audits(c) == 1
    detail = c.execute("SELECT detail FROM audit WHERE action = 'event mail refused'").fetchone()[0]
    assert detail.startswith(f"{BAD}: 550")
    # the next batch: the good address gets only the new event, the refusal is not audited again
    add_event(c, "port scan")
    mailer.send_events(c, s)
    assert sent == [(GOOD,), (GOOD,)] and pending(c) == 0 and refused_audits(c) == 1


def test_temporary_refusal_of_one_is_not_resent(world):
    s, c, sent, fail = world
    fail[BAD] = refused(BAD, 450)         # greylisting: GOOD got it, so the batch is done (no duplicates for GOOD)
    add_event(c)
    mailer.send_events(c, s)
    mailer.send_events(c, s)
    assert sent == [(GOOD,)] and pending(c) == 0 and refused_audits(c) == 0


# ---- review round 2, R2-1: try everyone; nobody accepted = retry, somebody accepted = done ----
POLICY = b"5.7.1 <x>: Recipient address rejected: Access denied"


@pytest.mark.parametrize("bad", ["aaa@example.com", "zzz@example.com"])     # refused one sorts first / last
def test_one_policy_refusal_neither_blocks_nor_repeats(world, bad, caplog):
    s, c, sent, fail = world
    s = dataclasses.replace(s, mail_to=(GOOD, bad))
    fail[bad] = refused(bad, 554, POLICY)
    add_event(c)
    for _ in range(3):
        mailer.send_events(c, s)
    assert sent == [(GOOD,)] and pending(c) == 0 and refused_audits(c) == 1
    assert any(r.levelname == "ERROR" and bad in r.getMessage() for r in caplog.records)   # 5.7.x: our set-up?


@pytest.mark.parametrize("code, msg", [(550, b"5.7.1 relaying denied"), (451, b"4.3.0 try later")])
def test_nobody_accepted_keeps_the_events(world, code, msg):
    s, c, sent, fail = world
    fail[BAD] = refused(BAD, code, msg)
    fail[GOOD] = refused(GOOD, code, msg)
    add_event(c)
    with pytest.raises(smtplib.SMTPRecipientsRefused):
        mailer.send_events(c, s)
    assert sent == [] and pending(c) == 1 and refused_audits(c) == 0


def test_only_recipient_gone_is_audited_once_a_day(world):
    """R2-2: the events stay pending (nobody got them), but a mailbox that is gone for good shows in the audit."""
    s, c, sent, fail = world
    s = dataclasses.replace(s, mail_to=(BAD,))
    add_event(c)
    for _ in range(3):
        with pytest.raises(smtplib.SMTPRecipientsRefused):
            mailer.send_events(c, s)
    assert pending(c) == 1 and refused_audits(c) == 1
    detail = c.execute("SELECT detail FROM audit WHERE action = 'event mail refused'").fetchone()[0]
    assert detail.startswith(f"{BAD}: 550 5.1.1")


def test_mixed_temporary_and_gone_is_retried(world):
    s, c, sent, fail = world
    fail[GOOD] = refused(GOOD, 451, b"4.7.1 try again later")
    add_event(c)
    with pytest.raises(smtplib.SMTPRecipientsRefused):
        mailer.send_events(c, s)
    assert pending(c) == 1 and refused_audits(c) == 1          # BAD's mailbox is gone: audited


def test_permanent_data_error_is_skipped_once(world):
    s, c, sent, fail = world
    fail[BAD] = smtplib.SMTPDataError(552, b"5.3.4 message too big")
    add_event(c)
    out = mailer.send_events(c, s)
    assert sent == [(GOOD,)] and pending(c) == 0 and BAD in out
    detail = c.execute("SELECT detail FROM audit WHERE action = 'event mail refused'").fetchone()[0]
    assert detail.startswith(f"{BAD}: 552")
    add_event(c, "port scan")
    mailer.send_events(c, s)
    assert sent == [(GOOD,), (GOOD,)] and pending(c) == 0 and refused_audits(c) == 1


@pytest.mark.parametrize("code, msg, audited", [(451, b"4.3.0 try later", 0), (554, b"5.7.1 policy rejection", 1)])
def test_data_error_of_one_is_not_resent(world, code, msg, audited):
    s, c, sent, fail = world
    fail[BAD] = smtplib.SMTPDataError(code, msg)
    add_event(c)
    mailer.send_events(c, s)
    assert sent == [(GOOD,)] and pending(c) == 0 and refused_audits(c) == audited
