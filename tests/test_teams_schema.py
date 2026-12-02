from sentinel.db import connect


def cols(c, table):
    return [r[1] for r in c.execute(f"PRAGMA table_info({table})")]


def test_teams_tables_exist(tmp_path):
    c = connect(tmp_path / "t.db")
    assert cols(c, "teams_hooks") == ["id", "name", "url", "min_severity", "approvals", "all_servers", "enabled",
                                      "fails", "last_error", "last_ok_at", "created_by", "created_at"]
    assert cols(c, "teams_routes") == ["hook_id", "server_id", "project_key"]
    assert cols(c, "teams_log") == ["hook_id", "kind", "ref_id", "ts", "status"]


def test_teams_defaults_and_keys(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO teams_hooks(name, url, created_by, created_at) VALUES('a', 'u', 'own', 't')")
    row = c.execute("SELECT min_severity, approvals, all_servers, enabled, fails, last_error, last_ok_at"
                    " FROM teams_hooks").fetchone()
    assert tuple(row) == ("high", 0, 0, 1, 0, "", None)
    c.execute("INSERT INTO teams_routes(hook_id, server_id) VALUES(1, 1)")
    assert c.execute("SELECT project_key FROM teams_routes").fetchone()[0] == ""
    c.execute("INSERT OR IGNORE INTO teams_routes(hook_id, server_id, project_key) VALUES(1, 1, '')")
    assert c.execute("SELECT COUNT(*) FROM teams_routes").fetchone()[0] == 1
    for _ in range(2):
        c.execute("INSERT OR IGNORE INTO teams_log(hook_id, kind, ref_id, ts, status) VALUES(1, 'event', 7, 't', 202)")
    assert c.execute("SELECT COUNT(*) FROM teams_log").fetchone()[0] == 1


def test_connect_twice_keeps_rows(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO teams_hooks(name, url, created_by, created_at) VALUES('a', 'u', 'own', 't')")
    c.commit()
    c.close()
    assert connect(tmp_path / "t.db").execute("SELECT COUNT(*) FROM teams_hooks").fetchone()[0] == 1
