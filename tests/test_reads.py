import json
from sentinel import servers
from sentinel.db import connect
from tests.test_phase23 import settings_for


def test_schema_and_watch_until(tmp_path):
    c = connect(settings_for(tmp_path).db_path)
    for t in ("reads", "datastore_plans", "datastore_results"):
        assert c.execute("SELECT name FROM sqlite_master WHERE name = ?", (t,)).fetchone()
    cols = {r[1] for r in c.execute("PRAGMA table_info(reads)")}
    assert cols == {"id", "server_id", "kind", "params", "params_hash", "project_key", "by_user", "state",
                    "requested_at", "sent_at", "done_at", "error", "result"}
    assert "watch_until" in {r[1] for r in c.execute("PRAGMA table_info(servers)")}
    pk = [r[1] for r in c.execute("PRAGMA table_info(datastore_results)") if r[5]]
    assert pk == ["server_id", "project_key", "store", "check_id", "at"]
    connect(settings_for(tmp_path).db_path).close()          # second open: migrations idempotent


def test_status_reads_cleaned():
    out = servers.clean_status({"commands": ["pause", "reads", "again", "bogus"],
                                "reads": ["collect", "tail", "rm -rf", "tail", 7]})
    assert out["commands"] == ["pause", "reads", "again"]
    assert out["reads"] == ["tail", "collect"]                # READ_KINDS order, no junk, no duplicates
    assert "reads" not in servers.clean_status({"reads": "tail"})


def test_probe_reads_needs_word(tmp_path):
    c = connect(settings_for(tmp_path).db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    servers.record_status(c, servers.get(c, sid), status={"commands": ["pause"], "reads": ["tail"]})
    assert servers.probe_reads(servers.get(c, sid)) == ()
    servers.record_status(c, servers.get(c, sid), status={"commands": ["reads"], "reads": ["tail"]})
    assert servers.probe_reads(servers.get(c, sid)) == ("tail",)


import datetime as dt
import pytest
from sentinel import reads
from tests.roles_fixture import make_roles_db, user

T0 = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.UTC)


def echo_kind(ttl=120):
    reads.register(reads.ReadKind("echo", "logs", lambda c, s, p: {"container": p["container"]},
                                  lambda c, st, s, row, d: json.dumps({"n": d["n"]}), ttl))


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads", "again"], "reads": ["tail"]})
    echo_kind()
    return s, c, servers.get(c, 1)


def test_request_dedupes_and_sets_watch(rc):
    s, c, srv = rc
    a = reads.request(c, s, srv, "echo", {"container": "alpha-php"}, user(c, "dd"), "alpha", now=T0)
    b = reads.request(c, s, srv, "echo", {"container": "alpha-php"}, user(c, "dd"), "alpha", now=T0)
    assert a == b and c.execute("SELECT COUNT(*) FROM reads").fetchone()[0] == 1
    assert servers.get(c, 1)["watch_until"] == int(T0.timestamp()) + 90
    with pytest.raises(PermissionError):
        reads.request(c, s, srv, "echo", {"container": "beta-php"}, user(c, "dd"), "beta", now=T0)
    with pytest.raises(KeyError):
        reads.request(c, s, srv, "nope", {}, user(c, "own"), now=T0)


def test_pending_marks_sent_and_shape(rc):
    s, c, srv = rc
    rid = reads.request(c, s, srv, "echo", {"container": "alpha-php"}, None, now=T0)
    items = reads.pending(c, srv, now=T0)
    assert items == [{"id": rid, "kind": "echo", "params": {"container": "alpha-php"}, "by": "schedule",
                      "expires_at": "2026-11-27T12:02:00Z"}]
    assert reads.pending(c, srv, now=T0) == []
    assert reads.get(c, 1, rid)["state"] == "sent"


def test_finish_ok_stores_and_deletes_older(rc):
    s, c, srv = rc
    p = {"container": "alpha-php"}
    first = reads.request(c, s, srv, "echo", p, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, first, {"ok": True, "data": {"n": 1}}, now=T0) == 200
    second = reads.request(c, s, srv, "echo", p, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, second, {"ok": True, "data": {"n": 2}}, now=T0) == 200
    assert reads.get(c, 1, first) is None
    assert reads.last(c, 1, "echo", p)["result"] == {"n": 2}


def test_finish_late_and_duplicate(rc):
    s, c, srv = rc
    rid = reads.request(c, s, srv, "echo", {"container": "alpha-php"}, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, rid, {"ok": True, "data": {"n": 1}}, now=T0) == 200
    assert reads.finish(c, s, srv, rid, {"ok": True, "data": {"n": 9}}, now=T0) == 409
    late = reads.request(c, s, srv, "echo", {"container": "x1"}, None, now=T0); reads.pending(c, srv, now=T0)
    reads.expire(c, T0 + dt.timedelta(seconds=121))
    assert reads.get(c, 1, late)["error"] == "no answer from the probe"
    assert reads.finish(c, s, srv, late, {"ok": True, "data": {"n": 3}}, now=T0) == 409
    assert reads.get(c, 1, late)["state"] == "failed" and reads.get(c, 1, rid)["result"] == {"n": 1}


@pytest.mark.parametrize("body", [None, [], {"ok": "yes"}, {"ok": True, "data": []}, {"ok": False, "error": 5}])
def test_finish_hostile_bodies(rc, body):
    s, c, srv = rc
    rid = reads.request(c, s, srv, "echo", {"container": "alpha-php"}, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, rid, body, now=T0) == 400
    assert reads.finish(c, s, srv, "20261127-deadbeef", {"ok": True}, now=T0) == 404
    assert reads.finish(c, s, servers.get(c, 2), rid, {"ok": True, "data": {"n": 1}}, now=T0) == 404


def test_refusal_and_bad_answer(rc):
    s, c, srv = rc
    rid = reads.request(c, s, srv, "echo", {"container": "a1"}, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, rid, {"ok": False, "error": "kind not enabled\x1b[31m"}, now=T0) == 200
    assert reads.get(c, 1, rid)["state"] == "failed" and "\x1b" not in reads.get(c, 1, rid)["error"]
    rid = reads.request(c, s, srv, "echo", {"container": "a2"}, None, now=T0); reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, rid, {"ok": True, "data": {}}, now=T0) == 200
    assert reads.get(c, 1, rid)["error"].startswith("bad answer")


def test_expire_rules(rc):
    s, c, srv = rc
    never = reads.request(c, s, srv, "echo", {"container": "a3"}, None, now=T0)
    reads.expire(c, T0 + dt.timedelta(seconds=601))
    assert reads.get(c, 1, never)["state"] == "expired"
    c.execute("UPDATE servers SET archived_at = '2026-11-01' WHERE id = 1")   # archived rows are trimmed too
    reads.expire(c, T0 + dt.timedelta(seconds=3601))
    assert c.execute("SELECT COUNT(*) FROM reads").fetchone()[0] == 0


def test_again_for(rc):
    s, c, srv = rc
    assert reads.again_for(c, srv, T0) is None
    reads.request(c, s, srv, "echo", {"container": "a4"}, None, now=T0)
    assert reads.again_for(c, servers.get(c, 1), T0) == 2
    reads.pending(c, servers.get(c, 1), now=T0)
    assert reads.again_for(c, servers.get(c, 1), T0 + dt.timedelta(seconds=30)) == 5
    assert reads.again_for(c, servers.get(c, 1), T0 + dt.timedelta(seconds=91)) is None
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads", "again"], "mode": "user"})
    reads.keepalive(c, 1, T0)
    assert reads.again_for(c, servers.get(c, 1), T0) is None          # plain-user probe: never X-Probe-Again


from sentinel import watch


def test_watcher_expires_reads(rc, monkeypatch):
    s, c, srv = rc
    rid = reads.request(c, s, srv, "echo", {"container": "a5"}, None, now=T0 - dt.timedelta(hours=2))
    watch.run_once(s, mail=False)
    assert reads.get(c, 1, rid) is None
    monkeypatch.setattr(reads, "expire", lambda *a, **k: 1 / 0)
    watch.run_once(s, mail=False)                       # a failing step never stops the round
