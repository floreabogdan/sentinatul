"""Rescan now: who may ask, the 1 h cooldown, the hand-out in the poll and the done mark on upload."""
import datetime as dt

import pytest

from sentinel import rescan, servers
from tests.roles_fixture import make_roles_db

T0 = dt.datetime(2026, 11, 26, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE servers SET probe_info = ?, collector = 'probe' WHERE id = 1", ('{"commands": ["pause", "rescan"]}',))
    c.commit()
    yield s, c
    c.close()


def user(c, name):
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


def srv(c, sid=1):
    return servers.get(c, sid)


def test_rights(rc):
    _, c = rc
    for name in ("dd", "vv", "vs", "out"):
        with pytest.raises(PermissionError):
            rescan.request(c, user(c, name), srv(c), now=T0)
    assert rescan.request(c, user(c, "mm"), srv(c), now=T0)
    assert rescan.can(c, user(c, "own"), srv(c)) and not rescan.can(c, user(c, "dd"), srv(c))


def test_cooldown_and_old_probe(rc):
    _, c = rc
    mm = user(c, "mm")
    rescan.request(c, mm, srv(c), now=T0)
    with pytest.raises(rescan.RescanError):
        rescan.request(c, mm, srv(c), now=T0 + dt.timedelta(minutes=59))
    assert rescan.request(c, mm, srv(c), now=T0 + dt.timedelta(minutes=61))
    c.execute("UPDATE servers SET probe_info = ? WHERE id = 1", ('{"commands": ["pause"]}',))
    with pytest.raises(rescan.RescanError):
        rescan.request(c, mm, srv(c), now=T0 + dt.timedelta(hours=3))


def test_handout_and_done(rc):
    _, c = rc
    status = {"commands": ["rescan"]}
    assert rescan.pick(c, srv(c), status, now=T0) is None
    rid = rescan.request(c, user(c, "mm"), srv(c), now=T0)
    assert rescan.state(c, 1, now=T0)["state"] == "requested"
    assert rescan.pick(c, srv(c), {"commands": []}, now=T0) is None             # probe does not know it
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = 1", ((T0 - dt.timedelta(minutes=2)).isoformat(),))
    assert rescan.pick(c, srv(c), status, now=T0) is None                       # would be refused as too soon
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = 1", ((T0 - dt.timedelta(minutes=20)).isoformat(),))
    assert rescan.pick(c, srv(c), status, now=T0) == rid
    assert rescan.pick(c, srv(c), status, now=T0) is None                       # handed out once
    assert rescan.state(c, 1, now=T0)["state"] == "running"
    rescan.on_upload(c, 1, now=T0 + dt.timedelta(minutes=3))
    st = rescan.state(c, 1, now=T0 + dt.timedelta(minutes=4))
    assert st["state"] == "done" and st["cooldown"]
    assert not rescan.state(c, 1, now=T0 + dt.timedelta(hours=2))["cooldown"]


def test_unpicked_request_expires(rc):
    _, c = rc
    rescan.request(c, user(c, "mm"), srv(c), now=T0)
    later = T0 + dt.timedelta(minutes=70)
    assert rescan.pick(c, srv(c), {"commands": ["rescan"]}, now=later) is None
    assert rescan.state(c, 1, now=later)["state"] == "expired"
    rescan.request(c, user(c, "mm"), srv(c), now=later)
    c.execute("UPDATE servers SET last_upload_at = NULL WHERE id = 1")
    rescan.pick(c, srv(c), {"commands": ["rescan"]}, now=later)
    assert rescan.state(c, 1, now=later + dt.timedelta(hours=2))["state"] == "no-answer"
