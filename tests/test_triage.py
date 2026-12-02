"""Triage of events and alerts: who sets the status, who writes notes, who may own it, what clients see."""
import pytest

from sentinel import hostaudit, triage
from sentinel.db import now
from tests.roles_fixture import make_client, make_roles_db


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def user(c, name):
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


def srv(c, sid=1):
    return c.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def event(c, scope="server", sid=1):
    hostaudit.add_event(c, "host", "ssh-key-added", "high", "New SSH key", scope=scope, server_id=sid)
    c.commit()
    return c.execute("SELECT MAX(id) FROM events").fetchone()[0]


def alert(c, sid=1):
    cur = c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id)"
                    " VALUES(?, ?, 'ssh-bf', 'SSH brute force', 'high', '203.0.113.5', ?)", (f"u{now()}", now(), sid))
    c.commit()
    return cur.lastrowid


def test_new_without_row_and_manager_sets_status(rc):
    _, c = rc
    eid = event(c)
    assert triage.get(c, "event", eid)["status"] == "new"
    mm = user(c, "mm")
    st = triage.set_state(c, mm, srv(c), "event", eid, "investigating", mm["id"])
    assert st["status"] == "investigating" and st["owner_id"] == mm["id"] and st["resolved_at"] is None
    st = triage.set_state(c, mm, srv(c), "event", eid, "resolved", mm["id"])
    first = st["resolved_at"]
    assert first
    assert triage.set_state(c, mm, srv(c), "event", eid, "false_positive", None)["resolved_at"] == first
    assert triage.set_state(c, mm, srv(c), "event", eid, "investigating", None)["resolved_at"] is None
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'triage'").fetchone()[0] == 4


@pytest.mark.parametrize("name", ["dd", "vv", "vs", "out"])
def test_only_managers_and_owner_set_status(rc, name):
    _, c = rc
    eid = event(c)
    with pytest.raises(PermissionError):
        triage.set_state(c, user(c, name), srv(c), "event", eid, "resolved", None)
    assert triage.set_state(c, user(c, "own"), srv(c), "event", eid, "resolved", None)["status"] == "resolved"


def test_owner_must_see_the_server(rc):
    _, c = rc
    eid = event(c)
    with pytest.raises(triage.TriageError):
        triage.set_state(c, user(c, "mm"), srv(c), "event", eid, "investigating", user(c, "out")["id"])
    with pytest.raises(triage.TriageError):
        triage.set_state(c, user(c, "mm"), srv(c), "event", eid, "bogus", None)


def test_object_of_another_server_is_invisible(rc):
    _, c = rc
    eid = event(c, sid=2)
    with pytest.raises(PermissionError):
        triage.set_state(c, user(c, "own"), srv(c, 1), "event", eid, "resolved", None)
    assert triage.load(c, "event", eid, 1) is None and triage.load(c, "nope", eid, 2) is None


def test_notes_rights_follow_scope(rc):
    _, c = rc
    host_ev, alpha_ev = event(c, "server"), event(c, "alpha")
    s = srv(c)
    triage.add_note(c, user(c, "dd"), s, "event", alpha_ev, "looking at it")
    with pytest.raises(PermissionError):         # developer of alpha: host events are not his... unless host_view
        triage.add_note(c, user(c, "vv"), s, "event", alpha_ev, "viewer")
    with pytest.raises(PermissionError):
        triage.add_note(c, user(c, "out"), s, "event", alpha_ev, "stranger")
    with pytest.raises(triage.TriageError):
        triage.add_note(c, user(c, "mm"), s, "event", host_ev, "   ")
    triage.add_note(c, user(c, "mm"), s, "event", host_ev, "ok")
    assert [n["body"] for n in triage.notes(c, "event", alpha_ev, user(c, "mm"))] == ["looking at it"]


def test_alerts_need_host_view(rc):
    _, c = rc
    aid = alert(c)
    s = srv(c)
    assert triage.can_see(c, user(c, "vh"), s, "alert", triage.load(c, "alert", aid, 1))
    assert not triage.can_see(c, user(c, "vv"), s, "alert", triage.load(c, "alert", aid, 1))
    assert triage.set_state(c, user(c, "mm"), s, "alert", aid, "false_positive", None)["status"] == "false_positive"


def test_client_sees_staff_owner_as_redwood_and_cannot_pick_staff(rc):
    _, c = rc
    make_client(c, "vs")
    c.execute("UPDATE server_members SET role = 'manager' WHERE user_id = ?", (user(c, "vs")["id"],))
    c.commit()
    s, client, mm = srv(c), user(c, "vs"), user(c, "mm")
    names = [p["username"] for p in triage.owner_choices(c, s, client)]
    assert names == ["vs"]
    eid = event(c)
    triage.set_state(c, mm, s, "event", eid, "investigating", mm["id"])
    assert triage.owner_name(c, mm["id"], client) == "Redwood"
    assert triage.owner_name(c, mm["id"], mm) == "mm"
    with pytest.raises(triage.TriageError):                 # picking a staff owner: refused
        triage.set_state(c, client, s, "event", eid, "investigating", user(c, "own")["id"])
    triage.set_state(c, client, s, "event", eid, "resolved", mm["id"])  # keeping the current one is not picking
    assert triage.get(c, "event", eid)["owner_id"] == mm["id"]
    triage.add_note(c, mm, s, "event", eid, "staff note")
    assert triage.notes(c, "event", eid, client)[0]["author"] == "Redwood"
    assert "own" in [p["username"] for p in triage.owner_choices(c, s, mm)]


def test_counts(rc):
    _, c = rc
    ids = [event(c) for _ in range(3)]
    triage.set_state(c, user(c, "mm"), srv(c), "event", ids[0], "resolved", None)
    assert triage.counts(c, "event", ids) == {"new": 2, "investigating": 0, "resolved": 1, "false_positive": 0}
