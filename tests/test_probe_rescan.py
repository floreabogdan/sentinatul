"""Probe side of "Rescan now": the X-Probe-Rescan header of the poll runs one inventory collect, once per id and
at most once an hour; a paused probe and a bad id run nothing."""
import datetime as dt

import pytest

from tests.test_probe_commands import NOW, Web, do_poll, probe, sent_status, state_of  # noqa: F401
from tests.test_probe_actions import cfg_for


@pytest.fixture
def runs(probe, monkeypatch):
    got = []
    monkeypatch.setattr(probe, "run_rescan", lambda cfg_path: got.append(cfg_path) or 0)
    return got


def test_reported_feature(probe, tmp_path, runs):
    web = Web()
    do_poll(probe, tmp_path, web)
    assert "rescan" in sent_status(web)["commands"]
    assert runs == []


def test_rescan_runs_once_per_id_and_hourly(probe, tmp_path, runs):
    assert do_poll(probe, tmp_path, Web(headers={"x-probe-rescan": "7"})) == 0
    assert len(runs) == 1
    do_poll(probe, tmp_path, Web(headers={"x-probe-rescan": "7"}), now=NOW + dt.timedelta(hours=2))
    assert len(runs) == 1                                         # same id: never twice
    do_poll(probe, tmp_path, Web(headers={"x-probe-rescan": "8"}), now=NOW + dt.timedelta(minutes=10))
    assert len(runs) == 1                                         # cooldown
    do_poll(probe, tmp_path, Web(headers={"x-probe-rescan": "8"}), now=NOW + dt.timedelta(minutes=70))
    assert len(runs) == 2


def test_bad_id_and_paused(probe, tmp_path, runs):
    st = state_of(tmp_path)
    assert probe.rescan_from({"x-probe-rescan": "1; rm -rf /"}, st, NOW) == "dropped"
    assert probe.rescan_from({}, st, NOW) is None
    do_poll(probe, tmp_path, Web(headers={"x-probe-command": "pause", "x-probe-rescan": "9"}))
    assert runs == []


def test_failed_collect_reported(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "run_rescan", lambda cfg_path: 1)
    assert probe.rescan_from({"x-probe-rescan": "3"}, state_of(tmp_path), NOW) == "failed"
