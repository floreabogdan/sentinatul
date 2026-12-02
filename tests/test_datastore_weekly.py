# tests/test_datastore_weekly.py
import datetime as dt

from sentinel import datastore, servers, watch
from tests.roles_fixture import user
from tests.test_datastore_server import add_project
from tests.test_reads import rc  # noqa: F401

TZ = dt.timezone(dt.timedelta(hours=2))
MON_0259 = dt.datetime(2026, 11, 30, 2, 59, tzinfo=TZ)
MON_0300 = dt.datetime(2026, 11, 30, 3, 0, tzinfo=TZ)


def status(c, allowed=("tail", "datastore")):
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads", "again"], "reads": list(allowed),
                                                         "mode": "root"})


def test_weekly_runs_once_per_week(rc):
    s, c, srv = rc
    status(c)
    add_project(c)
    datastore.save_plan(c, srv, "alpha", "mysql", ["mysql.version"], True, user(c, "own"))
    assert datastore.run_weekly(c, s, now=MON_0259) == 0
    assert datastore.run_weekly(c, s, now=MON_0300) == 1
    assert datastore.run_weekly(c, s, now=MON_0300 + dt.timedelta(minutes=5)) == 0
    row = c.execute("SELECT by_user, project_key FROM reads WHERE kind = 'datastore'").fetchone()
    assert tuple(row) == ("schedule", "alpha")


def test_weekly_skips(rc):
    s, c, srv = rc
    add_project(c)
    datastore.save_plan(c, srv, "alpha", "mysql", ["mysql.version"], False, user(c, "own"))
    status(c)
    assert datastore.run_weekly(c, s, now=MON_0300) == 0                 # plan not weekly
    datastore.save_plan(c, srv, "alpha", "mysql", ["mysql.version"], True, user(c, "own"))
    status(c, allowed=("tail",))
    assert datastore.run_weekly(c, s, now=MON_0300) == 0                 # probe cannot run checks
    status(c)
    c.execute("UPDATE servers SET archived_at = '2026-11-01T00:00:00Z' WHERE id = 1")
    c.commit()
    assert datastore.run_weekly(c, s, now=MON_0300) == 0                 # archived server


def test_watcher_runs_weekly_step(rc, monkeypatch):
    s, c, srv = rc
    called = []
    monkeypatch.setattr(datastore, "run_weekly", lambda conn, settings, now=None: called.append(1) or 0)
    watch.run_once(s, mail=False)
    assert called == [1]


def test_watcher_survives_weekly_failure(rc, monkeypatch):
    s, c, srv = rc
    monkeypatch.setattr(datastore, "run_weekly", lambda *a, **k: 1 / 0)
    watch.run_once(s, mail=False)                                        # logs a warning, does not raise
