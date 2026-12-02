import datetime as dt
import json
import subprocess
import sys

from sentinel import canary, servers
from tests.live_fixture import live_db

NOW = dt.datetime(2026, 12, 3, 12, 0, tzinfo=dt.timezone.utc)


def iso(t):
    return t.isoformat(timespec="seconds")


def confirmed(c, srv, hours_ago, seq=9):
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES (?, ?, 'confirmed', ?)",
              (srv["id"], seq, iso(NOW - dt.timedelta(hours=hours_ago))))


def beat(c, srv, minutes_ago, rss=41200, secs=3.5):
    at = int((NOW - dt.timedelta(minutes=minutes_ago)).timestamp())
    data = {"probe": {"version": "2.0.0", "seq": 9, "rss_kib": rss, "beat_seconds": secs}}
    c.execute("INSERT INTO probe_beats(server_id, at, data) VALUES (?, ?, ?)", (srv["id"], at, json.dumps(data)))


def by_name(r):
    return {g["name"]: g["ok"] for g in r["gates"]}


def test_canary_all_gates_pass(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    for m in range(4, 1200, 4):
        beat(c, srv, m)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert list(by_name(r)) == list(canary.GATES) and r["ok"] is True, r
    assert canary.text(r).splitlines()[-1] == "canary meridian seq 9: PASS"


def test_canary_each_gate_fails(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 30)                                      # only 30 h
    beat(c, srv, 30, rss=300000, secs=31.0)                    # over 256 MiB, over 25 s, newest 30 min old
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES (?, 9, 'rolled_back', ?)",
              (srv["id"], iso(NOW - dt.timedelta(hours=2))))
    c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id) VALUES (?, 'live', 'probe_silent',"
              " 'high', 'Probe stopped sending its beat', ?)", (iso(NOW - dt.timedelta(hours=3)), srv["id"]))
    r = canary.gates(c, s, srv, 9, now=NOW)
    g = by_name(r)
    assert (g["hours"], g["no_rollback"], g["no_probe_silent"], g["beats"], g["memory"], g["beat_time"]) == \
        (False, False, False, False, False, False)
    assert r["ok"] is False and canary.text(r).endswith(": FAIL")


def test_canary_unmeasured_is_not_a_pass(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    beat(c, srv, 4, rss=None, secs=None)                       # what live._probe stores for hostile values
    r = canary.gates(c, s, srv, 9, now=NOW)
    g = by_name(r)
    assert g["memory"] is None and g["beat_time"] is None and r["ok"] is False
    assert "NOT MEASURED" in canary.text(r)


def test_canary_never_installed(tmp_path):
    s, c, srv = live_db(tmp_path)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert by_name(r)["installed"] is False and r["since"] is None and r["ok"] is False


def test_canary_reports_its_coverage(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    for m in range(4, 4 * 301, 4):
        beat(c, srv, m)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert r["beats"] == 300 and r["covered_from"] == iso(NOW - dt.timedelta(minutes=1200))


def test_canary_cli_unknown_server(tmp_path, monkeypatch):
    s, c, srv = live_db(tmp_path)
    c.commit()
    env = {"SENTINEL_DB": str(s.db_path), "PATH": "/usr/bin:/bin"}
    r = subprocess.run([sys.executable, "-m", "sentinel", "canary", "nope", "--seq", "9"],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 2 and "unknown server: nope" in r.stderr
