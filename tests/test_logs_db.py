"""logs-part5 Task 1: schema for log intake, gaps, proposal groups, per-server alert columns; 1-year purge."""
import datetime as dt
import sqlite3

from sentinel import db
from tests.test_phase23 import settings_for


def _old_db(path):
    """A DB as main had it before logs-part5: connect, then drop what migrate_logs adds."""
    c = db.connect(path)
    c.execute("INSERT INTO cs_alerts(uuid, created_at, ip) VALUES('u1', '2026-11-01T00:00:00+00:00', '1.2.3.4')")
    c.commit()
    c.close()
    raw = sqlite3.connect(path)
    for t, col in (("servers", "log_daily_mb"), ("servers", "logs_received_at"), ("cs_alerts", "n_events"),
                   ("cs_alerts", "mixed"), ("actions", "group_id")):
        raw.execute("DROP INDEX IF EXISTS cs_alerts_server")
        raw.execute("DROP INDEX IF EXISTS actions_group")
        raw.execute(f"ALTER TABLE {t} DROP COLUMN {col}")
    raw.execute("DROP TABLE log_intake")
    raw.execute("DROP TABLE log_gaps")
    raw.commit()
    raw.close()


def test_migrate_logs_adds_columns_once(tmp_path):
    s = settings_for(tmp_path)
    _old_db(s.db_path)
    for _ in range(2):
        c = db.connect(s.db_path)
        assert "log_daily_mb" in db._columns(c, "servers")
        assert {"n_events", "mixed"} <= set(db._columns(c, "cs_alerts"))
        assert "group_id" in db._columns(c, "actions")
        c.close()
    c = db.connect(s.db_path)
    assert c.execute("SELECT log_daily_mb FROM servers WHERE id = 1").fetchone()[0] == 100


def test_migrate_logs_keeps_cs_alerts_rows(tmp_path):
    s = settings_for(tmp_path)
    _old_db(s.db_path)
    c = db.connect(s.db_path)
    r = c.execute("SELECT server_id, n_events, mixed FROM cs_alerts WHERE uuid = 'u1'").fetchone()
    assert tuple(r) == (1, 0, "")


def test_log_tables_exist(tmp_path):
    c = db.connect(settings_for(tmp_path).db_path)
    assert db._columns(c, "log_intake")[:4] == ["server_id", "source_id", "type", "day"]
    assert "reason" in db._columns(c, "log_gaps")


def test_purge_old_keeps_recent_rows(tmp_path):
    c = db.connect(settings_for(tmp_path).db_path)
    now = dt.datetime(2026, 11, 26, tzinfo=dt.timezone.utc)
    for i, ts in enumerate(("2025-11-01T00:00:00+00:00", "2025-12-01T00:00:00+00:00")):
        c.execute("INSERT INTO cs_alerts(uuid, created_at) VALUES(?, ?)", (f"a{i}", ts))
        c.execute("INSERT INTO events(ts, source, kind, severity, title) VALUES(?, 's', 'k', 'low', 't')", (ts,))
    c.commit()
    assert db.purge_old(c, now, batch=1) == {"cs_alerts": 1, "events": 1}
    assert [r[0] for r in c.execute("SELECT uuid FROM cs_alerts")] == ["a1"]
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
