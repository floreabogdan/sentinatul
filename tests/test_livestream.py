"""The caps and the event generator of the live stream (sentinel/livestream.py), without HTTP."""
import asyncio
import json
import threading
import time

import pytest

from sentinel import jobs, livestream
from sentinel.db import now as db_now
from tests.roles_fixture import make_client, make_roles_db, user


@pytest.fixture
def lc(tmp_path, monkeypatch):
    """A database where every user is signed in; tick 0.05 s, ping 0.1 s, the stream ends after 0.6 s."""
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE users SET session_token = 'tok-' || username")
    c.commit()
    monkeypatch.setattr(livestream, "TICK", 0.05)
    monkeypatch.setattr(livestream, "PING", 0.1)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 0.6)
    livestream._open.clear()
    yield s, c
    livestream._open.clear()
    c.close()


def run_stream(s, c, name, during=None, at=0.2):
    """Read the whole stream of user `name`; `during(c)` runs once, `at` seconds in. Returns (text, seconds)."""
    u = user(c, name)
    token = livestream.acquire(u["id"])

    async def main():
        out, t0, fired = [], time.monotonic(), during is None
        async for chunk in livestream.stream(s.db_path, u["id"], u["session_token"], token):
            out.append(chunk)
            if not fired and time.monotonic() - t0 >= at:
                fired = True
                during(c)
        return b"".join(out).decode(), time.monotonic() - t0
    return asyncio.run(main())


def events(text, name):
    """The JSON payload of every `event: <name>` in the stream text, in order."""
    out = []
    for block in text.split("\n\n"):
        lines = block.split("\n")
        if lines[0] == f"event: {name}":
            out.append(json.loads(lines[1][len("data: "):]))
    return out


def add_event(c, server_id, scope):
    c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id, scope)"
              " VALUES(?, 'test', 'k', 'high', 't', ?, ?)", (db_now(), server_id, scope))
    c.commit()


def test_caps(lc, monkeypatch):
    held = [livestream.acquire(7, now=100.0) for _ in range(3)]
    assert None not in held and livestream.acquire(7, now=100.0) is None          # 3 per user
    assert livestream.acquire(8, now=100.0) is not None                           # another user is not touched
    livestream.release(7, held[0])
    assert livestream.open_count() == 3 and livestream.acquire(7, now=100.0) is not None
    livestream.release(7, None)                                                    # unknown tokens: no error
    livestream.release(99, 1.0)
    monkeypatch.setattr(livestream, "TOTAL", 4)
    assert livestream.acquire(9, now=100.0) is None                               # the total cap (60, here 4)
    assert livestream.acquire(9, now=100.0 + livestream.MAX_SECONDS + 31) is not None   # a forgotten slot heals
    assert livestream.open_count() == 1


def test_stream_sends_jobs_alerts_pings_and_ends(lc, monkeypatch):
    s, c = lc
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    jobs.finish(c, jobs.start(c, "rescan", 1, total=2, by_user="mm"))             # finished before the stream
    add_event(c, 1, "server")                                                     # older than the stream
    on_loop, real = set(), livestream._snapshot

    def spy(*a):
        on_loop.add(threading.current_thread() is threading.main_thread())
        return real(*a)
    monkeypatch.setattr(livestream, "_snapshot", spy)

    def during(c):
        jobs.advance(c, jid, done=2)
        add_event(c, 1, "server")
    text, secs = run_stream(s, c, "mm", during)
    assert text.startswith("retry: 5000\n\n: ping\n\n")
    got = events(text, "job")
    assert [(j["id"], j["done"], j["total"]) for j in got] == [(jid, 0, 4), (jid, 2, 4)]
    assert got[0]["label"] == "Exposure check" and got[0]["active"] is True
    assert events(text, "alerts") == [{"new": 1}]
    assert text.count(": ping\n\n") >= 3
    assert 0.5 <= secs < 5                                           # it ended by itself
    assert on_loop == {False}                                        # SQLite ran in a worker thread
    assert livestream.open_count() == 0                              # the finally gave the slot back


@pytest.mark.parametrize("name, n_jobs, n_alerts", [("mm", 2, 3), ("vv", 2, 1), ("vv-client", 0, 1), ("out", 1, 0)])
def test_stream_by_role(lc, name, n_jobs, n_alerts):
    s, c = lc
    if name.endswith("-client"):
        name = name[:-7]
        make_client(c, name)                                         # not Redwood staff any more
    jobs.start(c, "exposure", 1, total=4)                            # the nightly run on server 1
    jobs.start(c, "rescan", 1, total=2, by_user="mm", state="queued")
    jobs.start(c, "action", 2, total=2, by_user="out", state="queued")

    def during(c):
        for server_id, scope in ((1, "server"), (1, "alpha"), (1, "beta"), (2, "server")):
            add_event(c, server_id, scope)
    text, _ = run_stream(s, c, name, during)
    assert len({j["id"] for j in events(text, "job")}) == n_jobs
    assert events(text, "alerts") == ([{"new": n_alerts}] if n_alerts else [])


def test_a_newline_in_a_job_text_cannot_forge_an_event(lc):
    s, c = lc
    jobs.start(c, "exposure", 1, by_user="mm", step='x\n\nevent: alerts\ndata: {"new": 99}')
    text, _ = run_stream(s, c, "mm")
    assert events(text, "alerts") == [] and len(events(text, "job")) == 1


def test_stream_ends_when_the_session_ends(lc, monkeypatch):
    s, c = lc
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)

    def sign_out(c):
        c.execute("UPDATE users SET session_token = NULL WHERE username = 'mm'")
        c.commit()
    _, secs = run_stream(s, c, "mm", sign_out, at=0.1)
    assert secs < 5 and livestream.open_count() == 0


def test_a_closed_generator_frees_its_slot(lc, monkeypatch):
    s, c = lc
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)
    u = user(c, "mm")
    token = livestream.acquire(u["id"])

    async def main():
        agen = livestream.stream(s.db_path, u["id"], u["session_token"], token)
        assert (await agen.__anext__()).startswith(b"retry: 5000")
        assert livestream.open_count() == 1
        await agen.aclose()                                          # what Starlette does when the client goes away
    asyncio.run(main())
    assert livestream.open_count() == 0


def test_a_muted_event_kind_is_not_counted(lc):
    """final review: a muted kind leaves Today and is not mailed; it does not pop the toast either."""
    from sentinel import mutes
    s, c = lc
    mutes.mute(c, 1, "event:k", "known noise", "", "mm")              # add_event raises kind 'k'

    def during(c):
        add_event(c, 1, "server")                                    # kind 'k': muted on server 1
        add_event(c, 1, "alpha")
        c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id, scope)"
                  " VALUES(?, 'test', 'other', 'high', 't', 1, 'server')", (db_now(),))
        c.commit()
    text, _ = run_stream(s, c, "mm", during)
    assert events(text, "alerts") == [{"new": 1}]


def test_serve_cuts_open_streams_on_shutdown(tmp_path, monkeypatch):
    """final review: a /live stream lives up to MAX_SECONDS; without a graceful-shutdown timeout uvicorn waits for
    it on SIGTERM and Docker SIGKILLs the app mid-write after its 10 s grace."""
    import uvicorn

    from sentinel import ai, watch
    from sentinel.__main__ import main
    got = {}
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "s.db"))
    monkeypatch.setattr(watch, "start", lambda settings: None)
    monkeypatch.setattr(ai, "start", lambda settings: None)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: got.update(kw))
    main(["serve", "--host", "127.0.0.1", "--port", "8090"])
    assert got["timeout_graceful_shutdown"] == 3
    assert got["timeout_graceful_shutdown"] < 10                     # under docker compose stop's grace
