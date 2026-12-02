"""probe-install-keys B1/B2/B4: the server lifecycle (pause, decommission, archive) in the registry."""
import datetime as dt
import json

import pytest

from sentinel import db, servers
from sentinel.db import LOCAL_SERVER, connect
from tests.test_phase23 import settings_for

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.timezone.utc)
FLEET_COLS = ("probe_command", "command_by", "command_at", "archived_at", "archived_by", "decommission_report")


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    yield s, c, sid
    c.close()


def set_row(c, sid, **cols):
    c.execute(f"UPDATE servers SET {', '.join(f'{k} = ?' for k in cols)} WHERE id = ?", (*cols.values(), sid))
    c.commit()
    return servers.get(c, sid)


def audits(c, action):
    return [r["detail"] for r in c.execute("SELECT detail FROM audit WHERE action = ?", (action,))]


# --- B1 ---------------------------------------------------------------------------------------------------

def test_migrate_fleet_idempotent(env):
    _, c, _ = env
    cols = db._columns(c, "servers")
    assert all(col in cols for col in FLEET_COLS)
    db.migrate_fleet(c)
    db.migrate_fleet(c)
    assert db._columns(c, "servers") == cols


@pytest.mark.parametrize("command,archived,state,expected", [
    (None, "2026-11-25T10:00:00+00:00", "running", "archived"),
    ("decommission", None, "running", "decommission_requested"),
    ("pause", None, "running", "pause_requested"),
    ("pause", None, None, "pause_requested"),
    ("pause", None, "paused", "paused"),
    (None, None, "paused", "resume_requested"),
    (None, None, "running", "active"),
    (None, None, None, "active"),
])
def test_lifecycle_states(env, command, archived, state, expected):
    _, c, sid = env
    srv = set_row(c, sid, probe_command=command, archived_at=archived)
    status = {"state": state} if state else {}
    assert servers.lifecycle(srv, status) == expected
    assert servers.LIFECYCLE_LABELS[expected]


def test_lifecycle_reads_probe_info_when_status_not_given(env):
    _, c, sid = env
    servers.record_status(c, servers.get(c, sid), status={"version": "1.3.0", "state": "paused"})
    assert servers.lifecycle(servers.get(c, sid)) == "resume_requested"


def test_lifecycle_local_always_active(env):
    _, c, _ = env
    assert servers.lifecycle(servers.local(c), {"state": "paused"}) == "active"


def test_clean_status_keeps_state_and_commands():
    out = servers.clean_status({"state": "paused", "commands": ["pause", "decommission", "set-token"]})
    assert out == {"state": "paused", "commands": ["pause", "decommission", "set-token"]}


def test_clean_status_drops_unknown_command():
    out = servers.clean_status({"state": "sleeping", "commands": ["pause", "rm -rf", 7, "set-token"] + ["pause"] * 20})
    assert "state" not in out
    assert out["commands"] == ["pause", "set-token"]
    assert servers.clean_status({"commands": "pause"}) == {}


def test_supports_old_probe_false():
    assert not servers.supports({"version": "1.2.0", "actions": []}, "pause")
    assert not servers.supports(None, "pause")
    assert not servers.supports({"commands": ["pause"]}, "decommission")
    assert servers.supports({"commands": ["pause", "decommission"]}, "decommission")


# --- B2 ---------------------------------------------------------------------------------------------------

def test_request_pause_sets_command_and_audits(env):
    _, c, sid = env
    servers.request_command(c, sid, "pause", "alix", "1.2.3.4")
    srv = servers.get(c, sid)
    assert srv["probe_command"] == "pause" and srv["command_by"] == "alix" and srv["command_at"]
    assert audits(c, "probe pause requested") == ["meridian"]
    servers.request_command(c, sid, "decommission", "alix", None)
    assert servers.get(c, sid)["probe_command"] == "decommission"
    assert audits(c, "probe decommission requested") == ["meridian"]


def test_request_command_on_local_refused(env):
    _, c, _ = env
    with pytest.raises(servers.ServerError):
        servers.request_command(c, LOCAL_SERVER, "pause", "alix", None)


def test_request_command_on_archived_refused(env):
    _, c, sid = env
    servers.archive(c, sid, "alix", None)
    for cmd in ("pause", "decommission"):
        with pytest.raises(servers.ServerError, match="archived"):
            servers.request_command(c, sid, cmd, "alix", None)
    with pytest.raises(servers.ServerError, match="archived"):
        servers.clear_command(c, sid, "alix", None)


def test_request_unknown_command_refused(env):
    _, c, sid = env
    with pytest.raises(servers.ServerError):
        servers.request_command(c, sid, "reboot", "alix", None)


def test_pause_refused_while_decommission(env):
    _, c, sid = env
    servers.request_command(c, sid, "decommission", "alix", None)
    with pytest.raises(servers.ServerError):
        servers.request_command(c, sid, "pause", "alix", None)
    assert servers.get(c, sid)["probe_command"] == "decommission"


def test_resume_clears_pause(env):
    _, c, sid = env
    servers.request_command(c, sid, "pause", "alix", None)
    servers.clear_command(c, sid, "maria", "1.2.3.4")
    srv = servers.get(c, sid)
    assert srv["probe_command"] is None and srv["command_by"] == "maria"
    assert audits(c, "probe resume requested") == ["meridian"]


def test_resume_refused_during_decommission(env):
    _, c, sid = env
    servers.request_command(c, sid, "decommission", "alix", None)
    with pytest.raises(servers.ServerError):
        servers.clear_command(c, sid, "alix", None)
    assert servers.get(c, sid)["probe_command"] == "decommission"


def test_archive_revokes_token_and_disables(env):
    _, c, sid = env
    token = servers.regenerate_key(c, sid, "alix", None)
    assert servers.by_token(c, token) is not None
    servers.request_command(c, sid, "decommission", "alix", None)
    servers.archive(c, sid, "probe", {"ban_removed": True, "detail": "ok", "timers": "pending"}, "192.0.2.10")
    srv = servers.get(c, sid)
    assert srv["archived_at"] and srv["archived_by"] == "probe" and srv["enabled"] == 0
    assert srv["token_hash"] is None and srv["probe_command"] is None
    assert json.loads(srv["decommission_report"]) == {"ban_removed": True, "detail": "ok", "timers": "pending"}
    assert servers.by_token(c, token) is None
    assert audits(c, "server archived") == ["meridian"]
    assert servers.lifecycle(srv) == "archived"
    with pytest.raises(servers.ServerError):     # an archived server is never enabled again
        servers.set_enabled(c, sid, True, "alix")
    with pytest.raises(servers.ServerError):     # nor given a new key
        servers.regenerate_key(c, sid, "alix", None)


def test_archive_twice_refused(env):
    _, c, sid = env
    servers.archive(c, sid, "alix", None)
    with pytest.raises(servers.ServerError):
        servers.archive(c, sid, "alix", None)
    assert audits(c, "server archived") == ["meridian"]


def test_archive_race_one_winner(env, monkeypatch):
    """review M-6: the probe's report and "Archive without the probe" both passed their checks; the UPDATE
    decides: the second one changes nothing, audits nothing (its caller mails nothing)."""
    _, c, sid = env
    servers.request_command(c, sid, "decommission", "alix", None)
    stale = servers.get(c, sid)
    servers.archive(c, sid, "alix", None)                                     # the owner wins
    monkeypatch.setattr(servers, "_remote", lambda conn, s, what: stale)      # the probe saw it before
    with pytest.raises(servers.ServerError):
        servers.archive(c, sid, "probe", {"ban_removed": True, "detail": "", "timers": "pending"},
                        command="decommission")
    srv = servers.get(c, sid)
    assert srv["archived_by"] == "alix" and srv["decommission_report"] is None
    assert audits(c, "server archived") == ["meridian"]


def test_archive_for_a_command_only_while_pending(env):
    _, c, sid = env
    with pytest.raises(servers.ServerError):
        servers.archive(c, sid, "probe", None, command="decommission")       # never asked
    assert servers.get(c, sid)["archived_at"] is None and audits(c, "server archived") == []


def test_archive_local_refused(env):
    _, c, _ = env
    with pytest.raises(servers.ServerError):
        servers.archive(c, LOCAL_SERVER, "alix", None)


def ago(**kw):
    return (NOW - dt.timedelta(**kw)).isoformat(timespec="seconds")


@pytest.mark.parametrize("cols,expected", [
    ({"probe_command": "decommission", "command_at": ago(hours=1), "last_poll_at": ago(minutes=1)}, False),
    ({"probe_command": "decommission", "command_at": ago(hours=3), "last_poll_at": ago(minutes=1)}, True),
    ({"probe_command": None, "command_at": None, "last_poll_at": ago(days=8)}, True),
    ({"probe_command": None, "command_at": None, "last_poll_at": ago(days=6)}, False),
    ({"probe_command": "pause", "command_at": ago(days=3), "last_poll_at": ago(hours=1)}, False),
    ({"probe_command": None, "command_at": None, "last_poll_at": None}, True),
    # a 1.2 probe without actions never polls but still uploads: it is alive, decommission it first
    ({"probe_command": None, "last_poll_at": None, "last_upload_at": ago(hours=2)}, False),
    ({"probe_command": None, "last_poll_at": ago(days=9), "last_upload_at": ago(days=8)}, True),
])
def test_archive_without_probe_window(env, cols, expected):
    _, c, sid = env
    cols.setdefault("probe_info", json.dumps({"version": "1.3.0", "commands": ["pause", "decommission"]}))
    srv = set_row(c, sid, **cols)
    assert servers.can_archive_without_probe(srv, NOW) is expected


@pytest.mark.parametrize("info,reason", [
    ({"version": "1.2.0", "actions": ["ban_ip"]}, "no_commands"),           # alive, cannot be decommissioned
    ({"version": "1.3.0", "commands": []}, "no_commands"),
    ({"version": "1.3.0", "commands": ["pause"]}, "no_commands"),
    ({"version": "1.3.0", "commands": ["pause", "decommission"]}, None),    # decommission it instead
])
def test_archive_reason_probe_without_commands(env, info, reason):
    """review M-3: a live probe that takes no commands can be archived at once (with a warning, routes/fleet)."""
    _, c, sid = env
    srv = set_row(c, sid, probe_info=json.dumps(info), last_poll_at=ago(minutes=1), last_upload_at=ago(minutes=30))
    assert servers.archive_reason(srv, NOW) == reason
    srv = set_row(c, sid, last_poll_at=ago(days=9), last_upload_at=ago(days=8))
    assert servers.archive_reason(srv, NOW) == "gone"


def test_archive_without_probe_never_twice_nor_local(env):
    _, c, sid = env
    assert not servers.can_archive_without_probe(servers.local(c), NOW)
    srv = set_row(c, sid, last_poll_at=ago(days=30), archived_at=ago(days=1))
    assert not servers.can_archive_without_probe(srv, NOW)


# --- B4 ---------------------------------------------------------------------------------------------------

def hourly(c, sid, actions=(), state="running", **cols):
    servers.record_status(c, servers.get(c, sid), status={"version": "1.3.0", "state": state,
                                                          "commands": ["pause", "decommission", "set-token"]})
    return set_row(c, sid, **{"actions": json.dumps(list(actions)), "last_upload_at": ago(minutes=30),
                               "last_inventory_at": ago(hours=1), **cols})


def test_health_poll_stale_hourly_probe(env):
    _, c, sid = env
    srv = hourly(c, sid, last_poll_at=ago(hours=3))
    assert servers.health(srv, NOW)["poll_stale"] is True
    srv = hourly(c, sid, actions=["ban_ip"], last_poll_at=ago(minutes=10))
    assert servers.health(srv, NOW)["poll_stale"] is True


def test_health_poll_fresh_within_two_hours(env):
    _, c, sid = env
    srv = hourly(c, sid, last_poll_at=ago(minutes=90))
    assert servers.health(srv, NOW)["poll_stale"] is False
    srv = hourly(c, sid, actions=["ban_ip"], last_poll_at=ago(minutes=2))
    assert servers.health(srv, NOW)["poll_stale"] is False


def test_health_paused_is_grey(env):
    _, c, sid = env
    srv = hourly(c, sid, state="paused", probe_command="pause", last_poll_at=ago(hours=1),
                 last_upload_at=ago(days=3), last_inventory_at=ago(days=3))
    h = servers.health(srv, NOW)
    assert h["paused"] is True
    assert not any(v for k, v in h.items() if k != "paused")
    # asked, not paused yet: lights on
    srv = hourly(c, sid, probe_command="pause", last_poll_at=ago(hours=1), last_upload_at=ago(days=3))
    assert servers.health(srv, NOW)["paused"] is False and servers.health(srv, NOW)["audit_stale"] is True


def test_health_old_probe_unchanged(env):
    _, c, sid = env
    servers.record_status(c, servers.get(c, sid), status={"version": "1.2.0"})
    srv = set_row(c, sid, actions="[]", last_poll_at=None, last_upload_at=ago(minutes=30), last_inventory_at=ago(hours=1))
    h = servers.health(srv, NOW)
    assert h["poll_stale"] is False and h["paused"] is False
    srv = set_row(c, sid, actions='["ban_ip"]', last_poll_at=ago(minutes=10))
    assert servers.health(srv, NOW)["poll_stale"] is True


def test_health_archived_all_false(env):
    _, c, sid = env
    servers.archive(c, sid, "alix", None)
    assert not any(servers.health(servers.get(c, sid), NOW).values())
