"""The daily start of the certificate watch (next6 plan 03, Task 8): once a day after 03:00 UTC, off by setting."""
import datetime as dt
import inspect
import os
import threading
from pathlib import Path

from sentinel import ctwatch, watch
from sentinel.config import Settings
from sentinel.db import kv_get

from tests.roles_fixture import make_roles_db

EARLY = dt.datetime(2026, 11, 30, 2, 59, tzinfo=dt.timezone.utc)
NIGHT = dt.datetime(2026, 11, 30, 3, 5, tzinfo=dt.timezone.utc)


def test_once_a_day_after_three(tmp_path):
    s, c = make_roles_db(tmp_path, ct=True)
    spawned = []

    def spawn(*a):
        spawned.append(a)
    assert not ctwatch.start_if_due(s, EARLY, spawn=spawn)
    assert kv_get(c, "ct_last") is None
    assert ctwatch.start_if_due(s, NIGHT, spawn=spawn)
    assert kv_get(c, "ct_last") == "2026-11-30"
    assert not ctwatch.start_if_due(s, NIGHT + dt.timedelta(hours=6), spawn=spawn)
    assert ctwatch.start_if_due(s, NIGHT + dt.timedelta(days=1), spawn=spawn)
    assert spawned == [(s,), (s,)]


def test_switched_off_never_starts(tmp_path):
    s, c = make_roles_db(tmp_path, ct=False)
    spawned = []
    assert not ctwatch.start_if_due(s, NIGHT, spawn=lambda *a: spawned.append(a))
    assert spawned == [] and kv_get(c, "ct_last") is None


def test_not_started_while_a_round_runs(tmp_path):
    s, c = make_roles_db(tmp_path, ct=True)
    spawned = []
    assert ctwatch._lock.acquire(blocking=False)
    try:
        assert not ctwatch.start_if_due(s, NIGHT, spawn=lambda *a: spawned.append(a))
    finally:
        ctwatch._lock.release()
    assert spawned == [] and kv_get(c, "ct_last") is None       # it starts on the watcher's next turn


def test_default_spawn_runs_a_round_in_its_own_thread(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path, ct=True)
    done, seen = threading.Event(), []

    def fake_round(settings):
        seen.append((settings is s, threading.current_thread().name))
        done.set()
    monkeypatch.setattr(ctwatch, "run_round", fake_round)
    ctwatch._spawn(s)
    assert done.wait(5) and seen == [(True, "sentinel-ct")]


def test_setting_is_on_unless_off(tmp_path, monkeypatch):
    def made():
        return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False).ct
    monkeypatch.delenv("SENTINEL_CT", raising=False)
    assert made() is True
    for value, want in (("off", False), ("OFF", False), ("on", True), ("", True)):
        monkeypatch.setenv("SENTINEL_CT", value)
        assert made() is want


def test_the_test_run_has_the_watch_off():
    assert os.environ.get("SENTINEL_CT") == "off"            # tests/conftest.py: no test may reach the network


def test_the_watcher_starts_it_after_the_exposure_check():
    src = inspect.getsource(watch.start)
    assert "ctwatch.start_if_due(settings)" in src
    assert src.index("exposure.start_if_due(settings)") < src.index("ctwatch.start_if_due(settings)")


def test_the_two_settings_are_documented():
    root = Path(__file__).parent.parent
    for name in ("SENTINEL_PWNED", "SENTINEL_CT"):
        assert name in (root / "README.md").read_text(), name
        assert name in (root / ".env.example").read_text(), name
