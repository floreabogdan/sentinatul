"""logs-part5 Task 3: POST /api/probe/v1/logs — storage, accounting, and every limit checked by Sentinel."""
import datetime as dt
import gzip
import json
import os
import shutil
from collections import namedtuple

import pytest
from fastapi.testclient import TestClient

from sentinel import hostaudit, remotelogs, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for

URL = "/api/probe/v1/logs"


@pytest.fixture
def api(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    meridian, meridian_token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    _b, birch_token = servers.add(c, "birch", "Birch", "192.0.2.20", 22)
    c.close()
    hostaudit._cache.clear()
    from sentinel.web import create_app
    return {"tc": TestClient(create_app(s)), "s": s, "meridian": meridian_token, "birch": birch_token, "meridian_id": meridian}


def batch(*recs):
    return gzip.compress("\n".join(json.dumps(r) for r in recs).encode())


def rec(lines=("1.2.3.4 - - [26/Nov/2026] \"GET / HTTP/1.1\" 200",), sid="nginx", typ="nginx", **kw):
    return {"source_id": sid, "type": typ, "file": "/var/log/nginx/access.log", "lines": list(lines), **kw}


def post(api, body, token="meridian"):
    return api["tc"].post(URL, content=body, headers={"Authorization": f"Bearer {api[token]}",
                                                       "Content-Type": "application/x-ndjson"})


def conn(api):
    return connect(api["s"].db_path)


def unthrottle(api):
    c = conn(api)
    c.execute("UPDATE servers SET logs_received_at = NULL")
    c.commit()
    c.close()


def files(api):
    base = remotelogs.logs_dir(api["s"])
    return sorted(str(p.relative_to(base)) for p in base.rglob("*") if p.is_file()) if base.exists() else []


def test_logs_requires_token(api):
    for _ in range(2):
        r = api["tc"].post(URL, content=batch(rec()), headers={"Authorization": "Bearer nope"})
        assert r.status_code == 401
    c = conn(api)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe token refused'").fetchone()[0] == 1
    assert files(api) == []


def test_logs_appends_per_day_file(api):
    r = post(api, batch(rec(["a"]), rec(["b", "Cookie: x"])))
    assert r.status_code == 200 and r.json() == {"ok": True, "lines": 2}
    (name,) = files(api)
    assert name.startswith("meridian/nginx/nginx-") and name.endswith(".log")
    p = remotelogs.logs_dir(api["s"]) / name
    assert oct(p.stat().st_mode & 0o777) == "0o640"
    assert oct(p.parent.stat().st_mode & 0o777) == "0o750"
    unthrottle(api)
    assert post(api, batch(rec(["c"]))).status_code == 200
    assert p.read_text() == "a\nb\nc\n"
    c = conn(api)
    row = c.execute("SELECT lines, bytes_gz, last_file FROM log_intake").fetchone()
    assert row["lines"] == 3 and row["bytes_gz"] > 0 and row["last_file"] == "/var/log/nginx/access.log"


def test_store_path_only_from_token_slug(api):
    r = post(api, batch(rec(["x"], file="../../birch/nginx/evil.log", server="birch", path="/etc/passwd")))
    assert r.status_code == 200
    base = remotelogs.logs_dir(api["s"])
    assert sorted(p.name for p in base.iterdir()) == ["meridian"]
    assert [f for f in files(api)] == [f"meridian/nginx/nginx-{remotelogs._day(dt.datetime.now(dt.timezone.utc))}.log"]
    assert sorted(p.name for p in (base / "meridian").iterdir()) == ["apache2", "nginx", "syslog"]


def test_bad_source_id_rejected_by_route(api):
    r = post(api, batch(rec(sid="../x")))
    assert r.status_code == 400 and "source_id" in r.json()["error"]
    assert files(api) == []
    c = conn(api)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe logs rejected'").fetchone()[0] == 1


def test_logs_gzip_bomb_rejected(api):
    bomb = gzip.compress(b"\n" * (50 << 20))
    assert len(bomb) < 1 << 20
    assert post(api, bomb).status_code == 413
    assert files(api) == []


def test_logs_body_too_big_413(api):
    assert post(api, os.urandom(remotelogs.MAX_GZ + 1)).status_code == 413


def test_logs_rate_limited(api):
    assert post(api, batch(rec())).status_code == 200
    r = post(api, batch(rec()))
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert post(api, batch(rec()), token="birch").status_code == 200     # per server


def _used(api, mb):
    c = conn(api)
    c.execute("UPDATE servers SET log_daily_mb = 1 WHERE slug = 'meridian'")
    day = remotelogs._day(dt.datetime.now(dt.timezone.utc))
    c.execute("INSERT INTO log_intake(server_id, source_id, type, day, bytes_gz) VALUES(?, 'old', 'nginx', ?, ?)",
              (api["meridian_id"], day, int(mb * (1 << 20))))
    c.commit()
    c.close()


def test_logs_over_budget_accepted_with_warning(api):
    _used(api, 1.5)
    r = post(api, batch(rec(["kept"])))
    assert r.status_code == 200 and r.json()["warning"] == "over-budget" and r.json()["lines"] == 1
    c = conn(api)
    assert c.execute("SELECT COUNT(*) FROM log_gaps").fetchone()[0] == 0


def test_logs_over_2x_budget_429_and_gap(api):
    _used(api, 2)
    r = post(api, batch(rec(["dropped"])))
    assert r.status_code == 429 and r.json() == {"error": "day-budget"}
    c = conn(api)
    g = c.execute("SELECT * FROM log_gaps").fetchone()
    assert g["reason"] == "day-budget" and g["bytes"] > 0 and g["server_id"] == api["meridian_id"]
    assert files(api) == []


def test_logs_low_disk_507(api, monkeypatch):
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda p: usage(10 << 30, 9 << 30, 1 << 30))
    assert post(api, batch(rec())).status_code == 507
    c = conn(api)
    assert "less than 5 GB" in c.execute("SELECT v FROM kv WHERE k = 'remote_logs_error'").fetchone()[0]


def test_logs_budget_header(api):
    c = conn(api)
    c.execute("UPDATE servers SET log_daily_mb = 250 WHERE slug = 'meridian'")
    c.commit()
    assert post(api, batch(rec())).headers["x-probe-logs-budget"] == "250"
    assert post(api, batch(rec())).headers["x-probe-logs-budget"] == "250"      # also on 429


def test_gap_record_stored(api):
    r = post(api, batch({"source_id": "nginx", "type": "nginx", "file": "/var/log/x",
                         "gap": {"reason": "rotated-away", "from": "2026-11-26T10:00:00Z", "bytes": 99}}))
    assert r.status_code == 200 and r.json()["lines"] == 0
    g = conn(api).execute("SELECT reason, from_ts, bytes FROM log_gaps").fetchone()
    assert tuple(g) == ("rotated-away", "2026-11-26T10:00:00Z", 99)


def test_disabled_server_refused(api):
    c = conn(api)
    c.execute("UPDATE servers SET enabled = 0 WHERE slug = 'meridian'")
    c.commit()
    assert post(api, batch(rec())).status_code == 401
    assert files(api) == []
