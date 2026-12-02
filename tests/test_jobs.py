"""The jobs table, its writers, who sees a job, the sweep (sentinel/jobs.py)."""
import datetime as dt
import sqlite3

import pytest

from sentinel import jobs
from sentinel import access, watch
from tests.roles_fixture import make_client, make_roles_db, user


@pytest.fixture
def jc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def row(c, jid):
    return dict(c.execute("SELECT * FROM jobs WHERE id = ?", (jid,)).fetchone())


def test_start_advance_finish(jc):
    s, c = jc
    jid = jobs.start(c, "exposure", 2, total=3, by_user="mm", step="checking the sites")
    r = row(c, jid)
    assert (r["kind"], r["server_id"], r["state"], r["done"], r["total"], r["by_user"]) == \
        ("exposure", 2, "running", 0, 3, "mm")
    assert r["started_at"] == r["updated_at"] and r["finished_at"] is None and r["ref"] == ""
    jobs.advance(c, jid, done=2)
    assert row(c, jid)["done"] == 2 and row(c, jid)["step"] == "checking the sites"
    jobs.advance(c, jid, step="checking the open ports", message="almost")
    assert row(c, jid)["step"] == "checking the open ports" and row(c, jid)["message"] == "almost"
    jobs.finish(c, jid, True, "3 of 3 sites checked.")
    r = row(c, jid)
    assert r["state"] == "done" and r["done"] == 3 and r["finished_at"] and r["message"] == "3 of 3 sites checked."
    jobs.advance(c, jid, done=1, step="again")                 # a finished job never changes
    jobs.finish(c, jid, False, "late")
    r = row(c, jid)
    assert r["state"] == "done" and r["done"] == 3 and r["step"] != "again" and r["message"] != "late"


def test_queued_then_running_then_failed(jc):
    s, c = jc
    jid = jobs.start(c, "rescan", 1, total=2, by_user="mm", ref="7", step="asked", state="queued")
    assert row(c, jid)["state"] == "queued" and jobs.find(c, "rescan", "7") == jid
    jobs.advance_ref(c, "rescan", 7, done=1, step="picked up by the probe")
    assert row(c, jid)["state"] == "running" and row(c, jid)["done"] == 1
    jobs.finish_ref(c, "rescan", "7", False, "The server did not run it.", step="failed")
    r = row(c, jid)
    assert r["state"] == "failed" and r["step"] == "failed" and r["done"] == 1
    assert jobs.find(c, "rescan", "7") is None
    jobs.advance_ref(c, "rescan", "nope", done=1)              # no such job: nothing happens, nothing raises
    jobs.finish_ref(c, "rescan", "nope")
    jobs.advance(c, None, done=1)
    jobs.finish(c, None)
    assert c.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_values_are_clipped(jc):
    s, c = jc
    jid = jobs.start(c, "k" * 100, 1, total=-5, by_user="u" * 500, ref="r" * 500, step="s" * 500, state="bogus")
    jobs.advance(c, jid, done="abc", total=10 ** 30, message="m" * 5000)
    r = row(c, jid)
    assert len(r["kind"]) == 40 and len(r["by_user"]) == 120 and len(r["ref"]) == 120 and len(r["step"]) == 80
    assert r["state"] == "running" and r["done"] == 0 and r["total"] == 10 ** 9 and len(r["message"]) == 300


def test_writers_keep_the_callers_transaction(jc):
    """Inside a caller's open transaction a jobs call does not commit it; alone it commits at once."""
    s, c = jc
    c.execute("UPDATE servers SET note = 'x' WHERE id = 1")
    assert c.in_transaction
    jid = jobs.start(c, "action", 1, ref="a1")
    jobs.advance(c, jid, done=1)
    assert c.in_transaction
    c.rollback()
    assert c.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0
    jobs.start(c, "action", 1, ref="a1")
    assert not c.in_transaction
    other = sqlite3.connect(str(s.db_path))
    assert other.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
    other.close()


def test_safe_swallows_everything(jc, monkeypatch):
    s, c = jc

    def boom(*a, **k):
        raise RuntimeError("no")
    monkeypatch.setattr(jobs, "advance", boom)
    assert jobs.safe(jobs.advance, c, 1, done=1) is None
    assert jobs.safe(jobs.start, c, "exposure", 1) > 0
    assert jobs.safe(len) is None                               # wrong arguments: the TypeError is swallowed too


# ---------------------------------------------------------------- who sees a job

def seed_jobs(c):
    """Two jobs on server 1 (redwood-staging), one on server 2 (meridian), one on no server."""
    a = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")          # the nightly run
    b = jobs.start(c, "rescan", 1, total=2, by_user="vv", ref="1", step="asked", state="queued")
    d = jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    e = jobs.start(c, "exposure", None, by_user="mm")
    return a, b, d, e


def ids(rows):
    return {r["id"] for r in rows}


def test_visible_by_role(jc):
    s, c = jc
    a, b, d, e = seed_jobs(c)
    assert ids(jobs.visible(c, user(c, "own"))) == {a, b, d, e}            # the owner: everything
    assert ids(jobs.visible(c, user(c, "mm"))) == {a, b, e}                # staff of server 1, plus his own
    assert ids(jobs.visible(c, user(c, "vv"))) == {a, b}                   # staff of server 1 (a viewer there)
    assert ids(jobs.visible(c, user(c, "out"))) == {d}                     # a user of another server
    make_client(c, "vv")                                                   # vv and dd become external clients
    make_client(c, "dd")
    assert ids(jobs.visible(c, user(c, "vv"))) == {b}                      # a client who started the job
    assert ids(jobs.visible(c, user(c, "dd"))) == set()                    # a client who did not
    access.remove_member(c, user(c, "vv")["id"], 1)
    assert ids(jobs.visible(c, user(c, "vv"))) == set()                    # he left the server: his job is hidden
    assert jobs.visible(c, None) == []


def test_by_user_only_for_staff(jc):
    s, c = jc
    seed_jobs(c)
    assert {r["by_user"] for r in jobs.visible(c, user(c, "mm"))} == {"", "vv", "mm"}
    make_client(c, "vv")
    assert [r["by_user"] for r in jobs.visible(c, user(c, "vv"))] == [""]


def test_visible_shape_since_and_limit(jc):
    s, c = jc
    a, b, d, e = seed_jobs(c)
    own = user(c, "own")
    rows = jobs.visible(c, own)
    assert [r["id"] for r in rows] == [e, d, b, a]                         # newest first
    r = rows[-1]
    assert (r["label"], r["slug"], r["state"], r["active"], r["done"], r["total"]) == \
        ("Exposure check", "redwood-staging", "running", True, 0, 4)
    assert r["server"] and rows[0]["server"] == "" and rows[0]["slug"] == ""
    assert set(r) == {"id", "kind", "label", "server", "slug", "state", "active", "step", "done", "total", "message",
                      "by_user", "started_at", "updated_at", "finished_at"}
    assert ids(jobs.visible(c, own, since_id=b)) == {d, e}
    assert [x["id"] for x in jobs.visible(c, own, limit=2)] == [e, d]
    assert ids(jobs.visible(c, own, since_id="x", limit="y")) == {a, b, d, e}    # hostile numbers: the defaults


def test_strip(jc):
    s, c = jc
    assert jobs.strip(c, user(c, "mm")) is None                            # no job at all
    a, b, d, e = seed_jobs(c)
    st = jobs.strip(c, user(c, "mm"))
    assert st["n"] == 3 and st["job"]["id"] == e                           # the newest running one
    assert jobs.strip(c, user(c, "out"))["job"]["id"] == d                 # only a queued one: that one
    for j in (a, b, d, e):
        jobs.finish(c, j)
    assert jobs.strip(c, user(c, "mm")) is None and jobs.strip(c, None) is None


# ---------------------------------------------------------------- the sweep

NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)


def aged(c, kind, state, minutes):
    """A job of `kind` in `state`, started and last updated `minutes` before NOW."""
    jid = jobs.start(c, kind, 1)
    ts = (NOW - dt.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    c.execute("UPDATE jobs SET state = ?, updated_at = ?, started_at = ? WHERE id = ?", (state, ts, ts, jid))
    c.commit()
    return jid


def test_sweep(jc):
    s, c = jc
    fresh, stale = aged(c, "exposure", "running", 29), aged(c, "exposure", "running", 31)
    q_new, q_old = aged(c, "rescan", "queued", 59), aged(c, "rescan", "queued", 61)
    a_new, a_old = aged(c, "action", "queued", 23 * 60), aged(c, "action", "queued", 25 * 60)
    old_done, kept_done = aged(c, "exposure", "done", 15 * 24 * 60), aged(c, "exposure", "done", 13 * 24 * 60)
    assert jobs.sweep(c, NOW) == 4                                         # 3 failed + 1 deleted
    st = {r["id"]: r for r in c.execute("SELECT * FROM jobs")}
    assert old_done not in st and kept_done in st
    assert [st[i]["state"] for i in (fresh, stale, q_new, q_old, a_new, a_old)] == \
        ["running", "failed", "queued", "failed", "queued", "failed"]
    assert st[stale]["message"] == "Stopped without an answer." and st[stale]["finished_at"]
    assert jobs.sweep(c, NOW) == 0


def test_the_watcher_sweeps(jc):
    s, c = jc
    jid = jobs.start(c, "exposure", 1)
    c.execute("UPDATE jobs SET updated_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (jid,))
    c.commit()
    assert watch.run_once(s, mail=False).get("jobs_swept") == 1
    assert row(c, jid)["state"] == "failed"
