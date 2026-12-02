from sentinel import db

LIVE = ("container_samples", "container_hours", "site_samples", "site_hours", "docker_events", "probe_beats",
        "error_sigs", "disk_usage")

def test_live_tables_and_columns(tmp_path):
    conn = db.connect(tmp_path / "s.db")
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert set(LIVE) <= names
    for t in LIVE:
        assert "server_id" in {r[1] for r in conn.execute(f"PRAGMA table_info({t})")}
    cols = {r[1] for r in conn.execute("PRAGMA table_info(servers)")}
    assert {"last_beat_at", "audit_collected_at", "inventory_collected_at"} <= cols
    assert conn.execute("PRAGMA foreign_key_list(container_samples)").fetchall() == []

def test_migrate_live_is_idempotent(tmp_path):
    db.connect(tmp_path / "s.db").close()
    db._READY.clear()
    conn = db.connect(tmp_path / "s.db")
    db.migrate_live(conn)
    assert conn.execute("SELECT COUNT(*) FROM error_sigs").fetchone()[0] == 0
