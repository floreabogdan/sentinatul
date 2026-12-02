import datetime as dt
import json

from sentinel import live
from tests.live_fixture import live_db, beat_body

AT = 1_764_238_622


def raw(doc): return json.dumps(doc).encode()


def iso(t): return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="seconds")


def ev(t, action, container, exit=None):
    e = {"t": t, "action": action, "container": container, "image": "shop-php:latest"}
    if exit is not None:
        e["exit"] = exit
    return e


def kinds(c): return [r["kind"] for r in c.execute("SELECT kind FROM events ORDER BY id")]


def test_die_recreate_and_action_window_quiet(tmp_path):
    s, c, srv = live_db(tmp_path)
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, status, server_id, delivered_at)"
              " VALUES('a1', 'restart_container', '{\"container\": \"shop-php\"}', 'r', 'own', ?, 'done', ?, ?)",
              (iso(AT - 300), srv["id"], iso(AT - 120)))
    evs = [ev(AT - 60, "die", "shop-php", 0), ev(AT - 50, "die", "shop-php", 143), ev(AT - 40, "die", "shop-php", 137)]
    live.receive(c, s, srv, raw(beat_body(events=evs)), now=AT)
    assert "container_died" not in kinds(c) and "container_loop" not in kinds(c)
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + 200, "die", "shop-cron", 1)])), now=AT + 240)
    row = c.execute("SELECT severity, scope FROM events WHERE kind = 'container_died'").fetchone()
    assert (row["severity"], row["scope"]) == ("medium", "shop")


def test_event_time_clamped(tmp_path):
    s, c, srv = live_db(tmp_path)
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + 10**6, "start", "shop-php"), ev(5, "start", "shop-cron")])),
                 now=AT)
    ats = sorted(r[0] for r in c.execute("SELECT at FROM docker_events"))
    assert ats == [AT - 86400, AT + 300]


def test_loop_once_per_hour_and_oom(tmp_path):
    s, c, srv = live_db(tmp_path)
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + k * 60, "die", "shop-cron", 1) for k in range(6)])), now=AT + 400)
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + 1800 + k * 60, "die", "shop-cron", 1) for k in range(5)])),
                 now=AT + 2200)
    assert kinds(c).count("container_loop") == 1
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + 4000 + k * 60, "die", "shop-cron", 1) for k in range(5)])),
                 now=AT + 4400)
    assert kinds(c).count("container_loop") == 2
    live.receive(c, s, srv, raw(beat_body(events=[ev(AT + 5000, "oom", "shop-php")])), now=AT + 5100)
    assert c.execute("SELECT severity FROM events WHERE kind = 'container_oom'").fetchone()[0] == "high"


def test_same_beat_twice_raises_once(tmp_path):
    s, c, srv = live_db(tmp_path)
    body = raw(beat_body(events=[ev(AT - 10, "die", "shop-cron", 2)]))
    live.receive(c, s, srv, body, now=AT)
    live.receive(c, s, srv, body, now=AT + 240)
    assert kinds(c).count("container_died") == 1


def test_hostile_events(tmp_path):
    s, c, srv = live_db(tmp_path)
    bad = [{"t": "x", "action": "die", "container": "a"}, {"t": AT, "action": "exec_start", "container": "a"},
           {"t": AT, "action": "die", "container": "a b"}, "nope", {"t": AT, "action": "die", "container": "a",
           "exit": 10**9, "image": "i" * 5000}]
    live.receive(c, s, srv, raw(beat_body(events=bad * 200)), now=AT)
    rows = c.execute("SELECT exit_code, length(image) FROM docker_events").fetchall()
    assert [tuple(r) for r in rows] == [(None, 200)]
