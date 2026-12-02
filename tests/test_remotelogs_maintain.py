"""logs-part5 Task 4: nightly gzip, 30-day and 100 GB retention, once per day, from the watcher."""
import datetime as dt
import gzip
import json
import os

from sentinel import remotelogs as rl
from sentinel import watch
from sentinel.db import connect, kv_get
from tests.test_phase23 import settings_for

NOW = dt.datetime(2026, 11, 26, 3, 0, tzinfo=dt.timezone.utc)


def setup(tmp_path):
    s = settings_for(tmp_path)
    return s, connect(s.db_path)


def put(s, slug, name, data=b"line\n", age=3600, archive=False):
    d = rl.logs_dir(s) / slug / "nginx" / ("archive" if archive else "")
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_bytes(gzip.compress(data) if archive else data)
    t = NOW.timestamp() - age
    os.utime(p, (t, t))
    return p


def test_maintain_gzips_yesterday_not_today(tmp_path):
    s, c = setup(tmp_path)
    old = put(s, "meridian", "nginx-2026-11-25.log", b"a\nb\n")
    today = put(s, "meridian", "nginx-2026-11-26.log")
    assert rl.maintain(s, c, NOW)["archived"] == 1
    assert not old.exists() and today.exists()
    arch = old.parent / "archive" / "nginx-2026-11-25.log.gz"
    assert gzip.decompress(arch.read_bytes()) == b"a\nb\n"


def test_maintain_skips_recently_written(tmp_path):
    s, c = setup(tmp_path)
    p = put(s, "meridian", "nginx-2026-11-25.log", age=60)
    assert rl.maintain(s, c, NOW)["archived"] == 0 and p.exists()


def test_archives_deleted_after_30_days(tmp_path):
    s, c = setup(tmp_path)
    old = put(s, "meridian", "nginx-2026-10-20.log.gz", archive=True)
    kept = put(s, "meridian", "nginx-2026-11-20.log.gz", archive=True)
    assert rl.maintain(s, c, NOW)["expired"] == 1
    assert not old.exists() and kept.exists()


def test_total_cap_deletes_oldest_first_and_records_days(tmp_path, monkeypatch):
    s, c = setup(tmp_path)
    blob = os.urandom(400_000)
    a = put(s, "meridian", "nginx-2026-11-10.log.gz", archive=True)
    a.write_bytes(blob)
    b = put(s, "birch", "nginx-2026-11-12.log.gz", archive=True)
    b.write_bytes(blob)
    cc = put(s, "meridian", "nginx-2026-11-20.log.gz", archive=True)
    cc.write_bytes(blob)
    monkeypatch.setenv("SENTINEL_REMOTE_LOGS_GB", str(500_000 / (1 << 30)))
    assert rl.maintain(s, c, NOW)["trimmed"] == 2
    assert not a.exists() and not b.exists() and cc.exists()
    kept = json.loads(kv_get(c, "remote_logs_trimmed"))
    assert kept == {"meridian": 15, "birch": 13}


def test_maintain_if_due_once_per_day(tmp_path):
    s, c = setup(tmp_path)
    assert rl.maintain_if_due(s, c, NOW.replace(hour=0, minute=10)) is None      # before 00:30
    assert rl.maintain_if_due(s, c, NOW) is not None
    assert rl.maintain_if_due(s, c, NOW + dt.timedelta(hours=5)) is None
    assert rl.maintain_if_due(s, c, NOW + dt.timedelta(days=1)) is not None


def test_meta_rows_kept_90_days(tmp_path):
    s, c = setup(tmp_path)
    c.execute("INSERT INTO log_intake(server_id, source_id, type, day) VALUES(1, 'a', 'nginx', '2026-07-01')")
    c.execute("INSERT INTO log_intake(server_id, source_id, type, day) VALUES(1, 'a', 'nginx', '2026-11-01')")
    c.execute("INSERT INTO log_gaps(server_id, source_id, at, reason) VALUES(1, 'a', '2026-07-01T00:00:00+00:00', 'x')")
    c.commit()
    rl.maintain(s, c, NOW)
    assert [r[0] for r in c.execute("SELECT day FROM log_intake")] == ["2026-11-01"]
    assert c.execute("SELECT COUNT(*) FROM log_gaps").fetchone()[0] == 0


def test_watch_runs_maintenance(tmp_path, monkeypatch):
    s, c = setup(tmp_path)
    seen = []
    monkeypatch.setattr(rl, "maintain_if_due", lambda settings, conn: seen.append(1) or {"archived": 1})
    out = watch.run_once(s, lapi=None, mail=False)
    assert seen == [1] and out["remote_logs"] == {"archived": 1}

    def boom(settings, conn):
        raise OSError("disk gone")
    monkeypatch.setattr(rl, "maintain_if_due", boom)
    watch.run_once(s, lapi=None, mail=False)
    assert "disk gone" in kv_get(c, "remote_logs_error")
