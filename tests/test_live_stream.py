"""The live stream GET /live (sentinel/routes/jobs.py, sentinel/livestream.py)."""
import time

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs, livestream
from tests.roles_fixture import as_user, roles_app, user


@pytest.fixture(autouse=True)
def short_stream(monkeypatch):
    """Tick 0.05 s, ping 0.1 s, the stream ends by itself after 0.6 s; no slot is taken when a test starts."""
    monkeypatch.setattr(livestream, "TICK", 0.05)
    monkeypatch.setattr(livestream, "PING", 0.1)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 0.6)
    livestream._open.clear()
    yield
    livestream._open.clear()


def read(tc, url="/live"):
    """Open the stream and read it to its end: (response headers, [(seconds since start, chunk)])."""
    got, t0 = [], time.monotonic()
    with tc.stream("GET", url) as r:
        assert r.status_code == 200, r.status_code
        for chunk in r.iter_raw():
            got.append((time.monotonic() - t0, chunk))
        return r.headers, got


def test_live_first_bytes_arrive_before_the_end(tmp_path):
    app, s, c = roles_app(tmp_path)
    headers, got = read(as_user(app, "mm"))
    assert headers["content-type"].startswith("text/event-stream")
    assert headers["x-accel-buffering"] == "no"
    assert headers["cache-control"] in ("no-cache", "no-store")
    assert headers["x-content-type-options"] == "nosniff"          # the security headers are still there
    assert len(got) >= 2 and b": ping" in got[0][1]
    assert got[-1][0] - got[0][0] >= 0.2                             # the first piece came well before the last


def test_live_needs_a_session(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = TestClient(app).get("/live", follow_redirects=False)
    assert r.status_code == 401 and "Sign in" in r.text


def test_live_is_not_a_server_page(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert as_user(app, "mm").get("/s/redwood-staging/live", follow_redirects=False).status_code == 404


def body(tc):
    return b"".join(chunk for _, chunk in read(tc)[1]).decode()


def test_live_stream_ends_by_itself(tmp_path):
    app, s, c = roles_app(tmp_path)
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    headers, got = read(as_user(app, "mm"))
    text = b"".join(chunk for _, chunk in got).decode()
    assert text.startswith("retry: 5000\n\n: ping\n\n")
    assert f'event: job\ndata: {{"id":{jid},' in text
    assert 0.5 <= got[-1][0] < 5                                     # MAX_SECONDS (0.6 here) ended it
    assert livestream.open_count() == 0


def test_live_sends_only_the_jobs_the_user_may_see(tmp_path):
    app, s, c = roles_app(tmp_path)
    jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    assert "event: job" in body(as_user(app, "out"))
    assert "event: job" not in body(as_user(app, "mm"))              # mm is not on server 2


def test_closed_stream_frees_its_slot(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)             # only the close can end it
    with as_user(app, "mm").stream("GET", "/live") as r:
        assert next(r.iter_raw()).startswith(b"retry: 5000")
        assert livestream.open_count() == 1
    t0 = time.monotonic()
    while livestream.open_count() and time.monotonic() - t0 < 3:
        time.sleep(0.05)
    assert livestream.open_count() == 0


def test_caps_answer_503(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    mm, dd, uid = as_user(app, "mm"), as_user(app, "dd"), user(c, "mm")["id"]
    held = [livestream.acquire(uid) for _ in range(3)]
    r = mm.get("/live")
    assert r.status_code == 503 and "Too many live streams" in r.text and r.headers["retry-after"] == "5"
    assert "retry: 5000" in body(dd)                                 # another user still gets his stream
    monkeypatch.setattr(livestream, "TOTAL", 3)
    assert dd.get("/live").status_code == 503                        # the total cap
    livestream.release(uid, held[0])
    assert "retry: 5000" in body(mm) and livestream.open_count() == 2
