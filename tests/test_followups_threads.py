"""Parallel requests: the per-request SQLite connection is opened, used and closed in different worker
threads; that must not turn a burst of traffic into HTTP 500s."""
import threading
from collections import Counter

from fastapi.testclient import TestClient

from tests.test_followups_login2fa import password_step, setup_users
from tests.test_sentinel import client, csrf  # noqa: F401 (fixture)


def test_parallel_requests_get_no_500(client):
    tc, settings = client
    setup_users(settings)
    n = 30
    with TestClient(tc.app, raise_server_exceptions=False) as shared:   # one event loop, one worker pool
        page = password_step(shared)
        token = csrf(page)
        barrier, out = threading.Barrier(n), []

        def one(i):
            barrier.wait()
            if i % 2:
                out.append(shared.post("/2fa", data={"code": "000001", "csrf": token}).status_code)
            else:
                out.append(shared.get("/2fa").status_code)

        threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    statuses = Counter(out)
    assert sum(statuses.values()) == n and set(statuses) <= {200, 401, 429}, statuses


def test_sqlite_is_built_thread_safe():
    import sqlite3
    assert sqlite3.threadsafety > 0          # 0 = single-thread build: no connection may cross threads at all


def test_other_connections_keep_the_same_thread_check(tmp_path):
    import sqlite3

    import pytest

    from sentinel.db import connect
    conn, err = connect(tmp_path / "s.db"), []
    t = threading.Thread(target=lambda: err.append(pytest.raises(sqlite3.ProgrammingError, conn.execute, "SELECT 1")))
    t.start()
    t.join()
    assert err
