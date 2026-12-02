"""Probe updater, task 1: which release a probe is offered, "Update now" requests, auto-update with the
canary server (redwood-staging by default; auto-update off for now), and what the probes report back (sentinel/probeupdates.py)."""
import datetime as dt
import json
import sqlite3

import pytest

from sentinel import auth, mailer, probeupdates, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for

NOW = dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)


def add_release(c, seq, version=None, **over):
    row = {"seq": seq, "version": version or f"1.2.{seq}", "sha256": "a" * 64, "size": 10, "manifest": "{}",
           "min_from_seq": 1, "needs_reinstall": 0, "min_python": "3.9", "released_at": "2026-11-24T10:00:00Z",
           "changelog": f"release {seq}", "uploaded_at": "2026-11-24T10:00:00+00:00", "uploaded_by": "git",
           "yanked_at": None, "yanked_by": None, **over}
    c.execute(f"INSERT OR REPLACE INTO probe_releases({', '.join(row)}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))
    c.commit()


def report(c, sid, seq=7, updates="manual", **extra):
    status = {"version": "1.2.0", "actions": [], **({"release_seq": seq} if seq else {}), "updates": updates, **extra}
    servers.record_status(c, servers.get(c, sid), status=status)
    return servers.get(c, sid)


def offered(c, sid, seq, kind="manual"):
    """Sentinel handed `seq` to this server's probe (as offer_for(mark=True) records it)."""
    c.execute("INSERT OR IGNORE INTO probe_offers(server_id, seq, kind, offered_at) VALUES(?, ?, ?, 'x')", (sid, seq, kind))
    c.commit()


def confirmed_at(c, sid, seq, when):
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at) VALUES(?, ?, 'confirmed', '',"
              " '', ?)", (sid, seq, when.isoformat(timespec="seconds")))
    c.commit()


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    add_release(c, 7)
    add_release(c, 8)
    yield s, c, sid
    c.close()


def test_clean_status_update_keys():
    raw = {"version": "1.2.0", "release_seq": 7, "updates": "auto", "secret": "x",
           "update": {"seq": 8, "state": "refused", "reason": "r" * 500, "at": "2026-11-24T10:00:00+00:00:junk"}}
    out = servers.clean_status(raw)
    assert out["release_seq"] == 7 and out["updates"] == "auto" and "secret" not in out
    assert out["update"] == {"seq": 8, "state": "refused", "reason": "r" * 200, "at": "2026-11-24T10:00:00+00:00"}
    for bad in ({"release_seq": 0}, {"release_seq": 10 ** 9 + 1}, {"release_seq": True}, {"release_seq": "7"},
                {"updates": "always"}, {"update": {"seq": 8, "state": "hacked"}}, {"update": {"seq": -1, "state": "refused"}},
                {"update": "x"}):
        assert servers.clean_status(bad) == {}, bad


def test_no_offer_to_probe_1x(env):
    s, c, sid = env
    srv = report(c, sid, seq=None)
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (sid,))
    assert probeupdates.offer_for(c, servers.get(c, sid), NOW) is None
    with pytest.raises(probeupdates.UpdateError, match="reinstall with probe ≥ 1.2"):
        probeupdates.request_update(c, srv, 8, "alix", "1.2.3.4")


def test_manual_request_offered_and_marked(env):
    s, c, sid = env
    srv = report(c, sid, seq=7)
    rid = probeupdates.request_update(c, srv, 8, "alix", "1.2.3.4")
    assert probeupdates.offer_for(c, srv, NOW) == (8, "manual")
    assert c.execute("SELECT taken_at FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] is None
    assert probeupdates.offer_for(c, srv, NOW, mark=True) == (8, "manual")
    taken = c.execute("SELECT taken_at FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0]
    assert taken
    assert probeupdates.offer_for(c, srv, NOW, mark=True) == (8, "manual")     # taken_at set once
    assert c.execute("SELECT taken_at FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] == taken
    assert tuple(c.execute("SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()) == (
        "probe update requested", "meridian: 1.2.8 (seq 8)")
    # a newer request replaces the open one
    add_release(c, 9)
    probeupdates.request_update(c, srv, 9, "alix", "1.2.3.4")
    assert c.execute("SELECT result FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] == "replaced"
    assert probeupdates.offer_for(c, srv, NOW) == (9, "manual")


@pytest.mark.parametrize("case, seq, reason", [
    ("yanked", 8, "was yanked"),
    ("needs_reinstall", 8, "needs a manual reinstall"),
    ("min_from_seq", 8, "updates only from seq 8 on"),
    ("not newer", 7, "not newer than the installed seq 7"),
    ("off", 8, "this server's config forbids updates"),
    ("unknown", 99, "no release with seq 99"),
])
def test_request_refused(env, case, seq, reason):
    s, c, sid = env
    if case == "yanked":
        c.execute("UPDATE probe_releases SET yanked_at = 'x' WHERE seq = 8")
    elif case == "needs_reinstall":
        c.execute("UPDATE probe_releases SET needs_reinstall = 1 WHERE seq = 8")
    elif case == "min_from_seq":
        c.execute("UPDATE probe_releases SET min_from_seq = 8 WHERE seq = 8")
    srv = report(c, sid, seq=7, updates="off" if case == "off" else "manual")
    with pytest.raises(probeupdates.UpdateError, match=reason):
        probeupdates.request_update(c, srv, seq, "alix", "1.2.3.4")
    assert c.execute("SELECT COUNT(*) FROM probe_update_requests").fetchone()[0] == 0


def test_request_closed_when_probe_already_there(env):
    s, c, sid = env
    srv = report(c, sid, seq=7)
    rid = probeupdates.request_update(c, srv, 8, "alix", "1.2.3.4")
    srv = report(c, sid, seq=8)
    assert probeupdates.offer_for(c, srv, NOW, mark=True) is None
    row = c.execute("SELECT closed_at, result FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()
    assert row["closed_at"] and row["result"] == "already on seq 8"


def test_request_closed_when_release_yanked_later(env):
    s, c, sid = env
    srv = report(c, sid, seq=7)
    rid = probeupdates.request_update(c, srv, 8, "alix", "1.2.3.4")
    c.execute("UPDATE probe_releases SET yanked_at = 'x' WHERE seq = 8")
    assert probeupdates.offer_for(c, srv, NOW) is None
    assert c.execute("SELECT result FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] == "1.2.8 was yanked"


def test_yank_closes_open_requests_at_once(env):
    """The yank closes the open "Update now" requests for that release itself, not at the next poll; a restore
    does not reopen them."""
    from sentinel import probereleases
    s, c, sid = env
    add_release(c, 9)
    bid = birch(c)
    srv, other = report(c, sid, seq=7), report(c, bid, seq=7)
    rid = probeupdates.request_update(c, srv, 8, "alix", "1.2.3.4")
    keep = probeupdates.request_update(c, other, 9, "alix", "1.2.3.4")
    assert probereleases.yank(c, 8, "alix", "1.2.3.4") is True
    row = c.execute("SELECT closed_at, result FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()
    assert row["closed_at"] and row["result"] == "1.2.8 was yanked"
    assert probeupdates.open_request(c, bid)["id"] == keep                    # another release: untouched
    assert c.execute("SELECT detail FROM audit WHERE action = 'probe release yanked'").fetchone()[0] == \
        "1.2.8 (seq 8), 1 open update request(s) closed"
    assert probereleases.restore(c, 8, "alix", "1.2.3.4") is True
    assert probeupdates.open_request(c, sid) is None and probeupdates.offer_for(c, srv, NOW) is None
    assert probeupdates.offerable(c, srv, 8) is None                           # Update now can ask again


def test_restore_keeps_canary_confirmations_and_rollbacks(env):
    """A restored release is the release it was: confirmed on the canary still counts, and a server that rolled
    it back stays blocked from it (so does auto-update everywhere)."""
    from sentinel import probereleases
    s, c, sid = env
    add_release(c, 9)
    bid = birch(c)
    srv, other = report(c, sid, seq=7), report(c, bid, seq=7)
    confirmed_at(c, 1, 8, NOW - dt.timedelta(hours=48))                       # on redwood-staging, the canary
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES(?, 9, 'rolled_back', ?)",
              (sid, NOW.isoformat()))
    c.commit()
    for seq in (8, 9):
        assert probereleases.yank(c, seq, "alix", None) is True
        assert probeupdates.offerable(c, other, seq) == f"1.2.{seq} was yanked"
        assert probereleases.restore(c, seq, "alix", None) is True
    assert probeupdates.canary_confirmed(c, 8, "redwood-staging", NOW)
    assert [r["seq"] for r in probeupdates.manual_candidates(c, other, "redwood-staging", NOW)] == [8]
    assert probeupdates.offerable(c, srv, 9) == "1.2.9 was rolled back on this server"
    assert probeupdates.rolled_back_anywhere(c, 9) and not probeupdates.canary_confirmed(c, 9, "redwood-staging", NOW)


def birch(c):
    bid, _ = servers.add(c, "birch", "Birch", "192.0.2.11", 22)
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (bid,))
    return bid


def auto_offer(c, srv, now, canary="meridian", **kw):
    """offer_for with auto-update switched on in Sentinel; these tests use meridian as the canary."""
    return probeupdates.offer_for(c, srv, now, canary=canary, auto=True, **kw)


def test_auto_update_is_off_unless_switched_on_in_sentinel(env):
    """Alix (m01801): updates go by "Update now" for now; the canary is redwood-staging once it runs the probe."""
    s, c, sid = env
    assert s.probe_auto_update is False and s.probe_canary == "redwood-staging"
    bid = birch(c)
    srv = report(c, bid, seq=7, updates="auto")
    confirmed_at(c, 1, 8, NOW - dt.timedelta(hours=30))
    assert probeupdates.offer_for(c, srv, NOW) is None                    # everything else is in place
    assert probeupdates.offer_for(c, srv, NOW, canary=s.probe_canary, auto=True) == (8, "auto")


def test_auto_needs_canary(env):
    """meridian (as canary here) confirmed the release 24 h ago: only then birch gets it automatically."""
    s, c, sid = env
    bid = birch(c)
    srv = report(c, bid, seq=7, updates="auto")
    assert auto_offer(c, srv, NOW) is None                    # never ran on the canary
    confirmed_at(c, 1, 8, NOW - dt.timedelta(hours=48))                   # redwood-staging is not the canary
    assert auto_offer(c, srv, NOW) is None
    confirmed_at(c, sid, 8, NOW - dt.timedelta(hours=23))
    assert auto_offer(c, srv, NOW) is None
    assert auto_offer(c, srv, NOW + dt.timedelta(hours=2)) == (8, "auto")
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES(?, 8, 'rolled_back', ?)",
              (sid, NOW.isoformat()))
    assert auto_offer(c, srv, NOW + dt.timedelta(hours=2)) is None


def test_auto_on_the_canary_needs_no_wait(env):
    s, c, sid = env
    c.execute("UPDATE servers SET auto_update = 1 WHERE id IN (1, ?)", (sid,))
    assert auto_offer(c, report(c, sid, seq=7, updates="auto"), NOW) == (8, "auto")
    # redwood-staging is an ordinary server for the canary rule (it may not even run a probe)
    assert auto_offer(c, report(c, 1, seq=7, updates="auto"), NOW) is None


def test_canary_server_comes_from_the_setting(env):
    s, c, sid = env
    bid = birch(c)
    srv = report(c, bid, seq=7, updates="auto")
    assert auto_offer(c, srv, NOW, canary="birch") == (8, "auto")
    confirmed_at(c, bid, 8, NOW - dt.timedelta(hours=30))
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (sid,))
    meridian = report(c, sid, seq=7, updates="auto")
    assert auto_offer(c, meridian, NOW, canary="birch") == (8, "auto")
    assert auto_offer(c, meridian, NOW, canary="nosuchserver") is None


def test_auto_never_offers_a_seq_rolled_back_anywhere(env):
    s, c, sid = env
    bid = birch(c)
    confirmed_at(c, sid, 8, NOW - dt.timedelta(hours=30))
    cid, _ = servers.add(c, "client", "Client", "192.0.2.12", 22)
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES(?, 8, 'rolled_back', ?)",
              (cid, NOW.isoformat()))
    srv = report(c, bid, seq=7, updates="auto")
    assert auto_offer(c, srv, NOW) is None
    add_release(c, 9)
    confirmed_at(c, sid, 9, NOW - dt.timedelta(hours=30))
    assert auto_offer(c, srv, NOW) == (9, "auto")
    # "Update now" is still possible for seq 8 on birch: Alix decides by hand
    probeupdates.request_update(c, srv, 8, "alix", "")
    assert auto_offer(c, srv, NOW) == (8, "manual")


def test_auto_requires_toggle_and_local_policy_auto(env):
    s, c, sid = env
    bid, _ = servers.add(c, "birch", "Birch", "192.0.2.11", 22)
    confirmed_at(c, sid, 8, NOW - dt.timedelta(hours=30))
    srv = report(c, bid, seq=7, updates="auto")
    assert auto_offer(c, srv, NOW) is None                    # toggle off
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (bid,))
    srv = report(c, bid, seq=7, updates="manual")
    assert auto_offer(c, srv, NOW) is None                    # the probe's own policy says manual
    srv = report(c, bid, seq=7, updates="auto")
    assert auto_offer(c, srv, NOW) == (8, "auto")


def test_auto_skips_seq_rolled_back_on_this_server(env):
    s, c, sid = env
    bid = birch(c)
    confirmed_at(c, sid, 8, NOW - dt.timedelta(hours=30))
    srv = report(c, bid, seq=7, updates="auto")
    offered(c, bid, 8, "auto")
    probeupdates.record(c, None, srv, {"seq": 8, "state": "rolled_back", "reason": "no check-in within 1 hour"})
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (bid,))
    assert auto_offer(c, servers.get(c, bid), NOW) is None
    with pytest.raises(probeupdates.UpdateError, match="rolled back on this server"):
        probeupdates.request_update(c, servers.get(c, bid), 8, "alix", "")


def test_record_dedup_and_rollback_effects(env, monkeypatch):
    s, c, sid = env
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, text, html=None, to=None: sent.append((subject, to)))
    c.execute("UPDATE servers SET auto_update = 1 WHERE id = ?", (sid,))
    srv = report(c, sid, seq=7)
    rid = probeupdates.request_update(c, srv, 8, "alix", "")
    assert probeupdates.offer_for(c, srv, NOW, mark=True) == (8, "manual")       # the poll hands it over
    for state in ("downloaded", "downloaded", "swapped", "swapped"):
        report(c, sid, seq=7, update={"seq": 8, "state": state, "reason": "", "at": "x"})
    assert [r["state"] for r in c.execute("SELECT state FROM probe_updates ORDER BY id")] == ["downloaded", "swapped"]
    assert c.execute("SELECT closed_at FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] is None
    servers.record_status(c, servers.get(c, sid), status={"release_seq": 7, "update": {
        "seq": 8, "state": "rolled_back", "reason": "no check-in within 1 hour"}}, settings=s)
    srv = servers.get(c, sid)
    assert srv["auto_update"] == 0
    assert c.execute("SELECT result FROM probe_update_requests WHERE id = ?", (rid,)).fetchone()[0] == (
        "rolled_back: no check-in within 1 hour")
    assert sent == [("[MERIDIAN] probe update to 1.2.8 rolled back", [auth.SUPERADMIN_EMAIL])]
    assert c.execute("SELECT action FROM audit WHERE action = 'probe update rolled back'").fetchone()
    # review M6: a probe alternating states for the same seq mails (and audits) once
    for state in ("refused", "rolled_back", "refused", "rolled_back"):
        probeupdates.record(c, s, servers.get(c, sid), {"seq": 8, "state": state, "reason": "again"})
    assert len(sent) == 1
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe update rolled back'").fetchone()[0] == 1
    assert c.execute("SELECT COUNT(*) FROM probe_updates WHERE state = 'rolled_back'").fetchone()[0] == 3


def test_rollback_mail_failure_is_logged(env, monkeypatch, caplog):
    s, c, sid = env
    def boom(*a, **k):
        raise RuntimeError("SMTP down")
    monkeypatch.setattr(mailer, "send", boom)
    srv = report(c, sid, seq=7)
    offered(c, sid, 8)
    assert probeupdates.record(c, s, srv, {"seq": 8, "state": "rolled_back", "reason": "x"})
    assert "SMTP down" in caplog.text
    assert c.execute("SELECT COUNT(*) FROM probe_updates").fetchone()[0] == 1


def test_record_ignores_seqs_not_offered_to_this_server(env, monkeypatch):
    """Re-review: a probe cannot invent rollbacks (fleet-wide auto stop, mails) for seqs it was never offered."""
    s, c, sid = env
    sent = []
    monkeypatch.setattr(mailer, "send", lambda *a, **k: sent.append(a))
    bid = birch(c)
    offered(c, bid, 8)                                     # offered to birch, not to meridian
    add_release(c, 9)
    srv = report(c, sid, seq=7)
    for seq in (99, 8, 8, 9):                              # unknown release, another server's offer, never offered
        for state in ("rolled_back", "refused"):
            assert not probeupdates.record(c, s, servers.get(c, sid), {"seq": seq, "state": state, "reason": "x"})
    assert c.execute("SELECT COUNT(*) FROM probe_updates").fetchone()[0] == 0 and sent == []
    assert not probeupdates.rolled_back_anywhere(c, 8)
    rows = [r[0] for r in c.execute("SELECT detail FROM audit WHERE action = 'probe update report ignored' ORDER BY id")]
    assert rows == ["meridian: seq 99 was never offered to it (reported rolled_back)",
                    "meridian: seq 8 was never offered to it (reported rolled_back)",
                    "meridian: seq 9 was never offered to it (reported rolled_back)"]
    # once offered in a poll, the report counts
    c.execute("UPDATE servers SET auto_update = 0 WHERE id = ?", (sid,))
    probeupdates.request_update(c, srv, 9, "alix", "")
    assert probeupdates.offer_for(c, srv, NOW, mark=True) == (9, "manual")
    assert probeupdates.record(c, s, servers.get(c, sid), {"seq": 9, "state": "downloaded", "reason": ""})


def test_ignored_reports_audit_is_capped_per_day(env):
    """Re-review S2: a probe inventing a new seq on every poll adds at most IGNORED_PER_DAY audit rows a day."""
    s, c, sid = env
    for seq in range(1000, 1100):
        probeupdates.record(c, s, servers.get(c, sid), {"seq": seq, "state": "rolled_back", "reason": "x"})
    n = c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe update report ignored'").fetchone()[0]
    assert n == probeupdates.IGNORED_PER_DAY == 20
    c.execute("UPDATE audit SET ts = '2000-01-01T00:00:00+00:00'")       # a day later: room again
    probeupdates.record(c, s, servers.get(c, sid), {"seq": 2000, "state": "refused", "reason": "x"})
    probeupdates.record(c, s, servers.get(c, sid), {"seq": 1000, "state": "refused", "reason": "x"})   # known
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe update report ignored'").fetchone()[0] == 21


def test_probe_config_has_updates(env):
    s, c, sid = env
    assert servers.probe_config(s, servers.get(c, sid), "t")["updates"] == "manual"
    c.execute("UPDATE servers SET update_policy = 'auto' WHERE id = ?", (sid,))
    # auto-update off in Sentinel (Alix, m01801): a stored 'auto' is written as manual
    assert servers.probe_config(s, servers.get(c, sid), "t")["updates"] == "manual"
    object.__setattr__(s, "probe_auto_update", True)
    assert servers.probe_config(s, servers.get(c, sid), "t")["updates"] == "auto"


def test_migration_sets_auto_on_redwood_servers(tmp_path):
    path = tmp_path / "old.db"
    c = connect(path)
    servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    servers.add(c, "client", "Client", "192.0.2.11", 22)
    c.close()
    raw = sqlite3.connect(path)     # back to the shape before this branch
    raw.execute("ALTER TABLE servers DROP COLUMN auto_update")
    raw.execute("ALTER TABLE servers DROP COLUMN update_policy")
    raw.commit()
    raw.close()
    c = connect(path)
    got = {r["slug"]: (r["update_policy"], r["auto_update"]) for r in c.execute("SELECT * FROM servers")}
    assert got == {"redwood-staging": ("auto", 0), "meridian": ("auto", 0), "client": ("manual", 0)}
    c.close()
    c = connect(path)       # idempotent
    assert {r["slug"]: r["update_policy"] for r in c.execute("SELECT * FROM servers")}["client"] == "manual"
    c.close()


def test_outdated_follows_release_seq(env):
    s, c, sid = env
    c.execute("UPDATE servers SET probe_sha256 = 'x' WHERE id = ?", (sid,))
    srv = report(c, sid, seq=7)
    assert probeupdates.latest_seq(c) == 8
    assert servers.health(srv, NOW, 8)["outdated"]
    assert not servers.health(report(c, sid, seq=8), NOW, 8)["outdated"]
    assert servers.health(report(c, sid, seq=None), NOW, 8)["outdated"]        # probe 1.x
