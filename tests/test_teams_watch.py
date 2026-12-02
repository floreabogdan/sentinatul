import logging

from sentinel import teams, watch
from tests.teams_fixture import hook, teams_db


def test_round_calls_teams(tmp_path, monkeypatch):
    s, c = teams_db(tmp_path)
    hook(c, all_servers=1)
    seen = []

    def fake(conn, settings, **kw):
        seen.append((settings, kw))
        return {"sent": 2, "failed": 0, "skipped": 0}
    monkeypatch.setattr(teams, "send_pending", fake)
    out = watch.run_once(s, mail=True)
    assert seen == [(s, {})] and out["teams"] == {"sent": 2, "failed": 0, "skipped": 0}


def test_quiet_round_reports_nothing(tmp_path, monkeypatch):
    s, c = teams_db(tmp_path)
    monkeypatch.setattr(teams, "send_pending", lambda conn, settings: {"sent": 0, "failed": 0, "skipped": 0})
    assert "teams" not in watch.run_once(s, mail=True)


def test_no_mail_round_skips_teams(tmp_path, monkeypatch):
    s, c = teams_db(tmp_path)
    seen = []
    monkeypatch.setattr(teams, "send_pending", lambda conn, settings: seen.append(1) or {"sent": 1})
    out = watch.run_once(s, mail=False)
    assert seen == [] and "teams" not in out


def test_teams_failure_never_stops_the_round(tmp_path, monkeypatch, caplog):
    s, c = teams_db(tmp_path)
    caplog.set_level(logging.WARNING)

    def boom(conn, settings):
        raise RuntimeError("teams exploded")
    monkeypatch.setattr(teams, "send_pending", boom)
    out = watch.run_once(s, mail=True)
    assert "teams" not in out and "teams round failed: RuntimeError" in caplog.text
