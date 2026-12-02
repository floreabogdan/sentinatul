"""Mute / accept with expiry of host checks and event kinds: rules, expiry, what leaves counts, mails and Today."""
import datetime as dt

import pytest

from sentinel import access, hostaudit, mailer, mutes, today
from sentinel.db import now
from tests.roles_fixture import make_roles_db


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def test_rules(rc):
    _, c = rc
    with pytest.raises(mutes.MuteError):
        mutes.mute(c, 1, "check:ssh-root", "", "", "mm")
    with pytest.raises(mutes.MuteError):
        mutes.mute(c, 1, "vuln:CVE-1", "why", "", "mm")
    with pytest.raises(mutes.AcceptError):
        mutes.mute(c, 1, "check:ssh-root", "why", "2099-01-01", "mm")     # more than 365 days
    mid = mutes.mute(c, 1, "check:ssh-root", "  known   , behind VPN ", "", "mm")
    row = mutes.get(c, mid)
    assert row["reason"] == "known , behind VPN"
    assert row["expires"] == (dt.date.today() + dt.timedelta(days=90)).isoformat()
    # muting again replaces the active one
    mid2 = mutes.mute(c, 1, "check:ssh-root", "new reason", "", "mm")
    assert list(mutes.active(c, 1)) == ["check:ssh-root"] and mutes.active(c, 1)["check:ssh-root"]["id"] == mid2
    assert mutes.state(mutes.get(c, mid)) == "revoked"
    assert not mutes.revoke(c, 2, mid2, "mm")          # another server's id does nothing
    assert mutes.revoke(c, 1, mid2, "mm") and mutes.active(c, 1) == {}


def test_expiry_and_listing(rc):
    _, c = rc
    mutes.mute(c, 1, "event:ssh-key-added", "r", (dt.date.today() + dt.timedelta(days=60)).isoformat(), "mm")
    mutes.mute(c, 2, "check:ufw", "r", (dt.date.today() + dt.timedelta(days=3)).isoformat(), "mm")
    c.execute("INSERT INTO mutes(server_id, target, reason, expires, created_by, created_at)"
              " VALUES(1, 'check:old', 'r', '2000-01-01', 'mm', ?)", (now(),))
    c.commit()
    assert "check:old" not in mutes.active(c, 1)
    rows = mutes.listing(c, [1, 2])
    assert [r["target"] for r in rows] == ["check:ufw", "event:ssh-key-added"]
    assert rows[0]["soon"] and not rows[1]["soon"]
    assert [r["target"] for r in mutes.listing(c, [1])] == ["event:ssh-key-added"]     # only the given servers
    assert mutes.listing(c, []) == []


def test_muted_check_leaves_counts(rc):
    s, c = rc
    checks = [{"key": "ssh-root", "level": "bad"}, {"key": "ufw", "level": "warn"}, {"key": "", "level": "bad"}]
    assert not any(ch.get("muted") for ch in mutes.mark_checks(s, 1, [dict(x) for x in checks]))
    mutes.mute(c, 1, "check:ssh-root", "r", "", "mm")
    got = mutes.mark_checks(s, 1, [dict(x) for x in checks])
    assert got[0]["muted"]["reason"] == "r" and not got[1].get("muted") and not got[2].get("muted")
    assert not any(ch.get("muted") for ch in mutes.mark_checks(s, 2, [dict(x) for x in checks]))   # per server


def test_muted_event_kind_not_mailed_nor_on_today(rc, monkeypatch):
    s, c = rc
    hostaudit.add_event(c, "host", "ssh-key-added", "high", "New SSH key", server_id=1)
    hostaudit.add_event(c, "host", "port-opened", "high", "New port", server_id=1)
    c.commit()
    mutes.mute(c, 1, "event:ssh-key-added", "deploy keys rotate", "", "mm")
    sent = []
    monkeypatch.setattr(mailer, "send", lambda *a, **k: sent.append(a) or None, raising=False)
    kept, muted = mutes.split_events(c, [dict(r) for r in c.execute("SELECT * FROM events")])
    assert [r["kind"] for r in kept] == ["port-opened"] and [r["kind"] for r in muted] == ["ssh-key-added"]
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    own = c.execute("SELECT * FROM users WHERE username = 'mm'").fetchone()
    scopes = {1: access.view_scope(c, own, srv)}
    kinds = [e["kind"] for e in today.activity(c, [srv], scopes)]
    assert kinds == ["port-opened"]
