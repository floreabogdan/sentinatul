"""Parallel db.connect() on one DB file: every web request opens the DB and runs the schema."""
import sqlite3
import threading

from sentinel.db import connect

THREADS = 12
ROUNDS = 5


def _open_all(path) -> list[BaseException]:
    start = threading.Barrier(THREADS)
    errors: list[BaseException] = []

    def one():
        try:
            start.wait()
            c = connect(path)
            c.execute("SELECT COUNT(*) FROM v_findings_due").fetchone()
            c.close()
        except BaseException as e:      # noqa: BLE001 - collected and asserted below
            errors.append(e)

    threads = [threading.Thread(target=one) for _ in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def test_parallel_connect_on_a_fresh_db_never_fails(tmp_path):
    for i in range(ROUNDS):
        errors = _open_all(tmp_path / f"fresh{i}.db")
        assert not errors, [repr(e) for e in errors]


def test_parallel_connect_on_an_existing_db_never_fails(tmp_path):
    path = tmp_path / "t.db"
    connect(path).close()
    for _ in range(ROUNDS):
        errors = _open_all(path)
        assert not errors, [repr(e) for e in errors]


def test_views_are_left_alone_when_current_and_replaced_when_changed(tmp_path):
    path = tmp_path / "t.db"
    connect(path).close()
    raw = sqlite3.connect(path)
    before = raw.execute("SELECT name, sql FROM sqlite_master WHERE type = 'view' ORDER BY name").fetchall()
    assert [n for n, _ in before] == ["v_findings", "v_findings_all", "v_findings_due"]
    raw.execute("DROP VIEW v_findings_due")
    raw.execute("CREATE VIEW v_findings_due AS SELECT * FROM v_findings WHERE 0")     # an outdated rule
    raw.commit()
    connect(path).close()
    assert raw.execute("SELECT name, sql FROM sqlite_master WHERE type = 'view' ORDER BY name").fetchall() == before
    # a connect with current views writes nothing to the schema
    cookie = raw.execute("PRAGMA schema_version").fetchone()[0]
    connect(path).close()
    assert raw.execute("PRAGMA schema_version").fetchone()[0] == cookie
    raw.close()


def test_connect_needs_no_write_lock_once_the_schema_is_set(tmp_path):
    """A long import holds the write lock; a new connection (every request, the watcher) must still open."""
    import sqlite3
    from sentinel import db
    p = tmp_path / "s.db"
    db.connect(p).close()
    writer = sqlite3.connect(p, timeout=0.1)
    writer.execute("BEGIN IMMEDIATE")
    writer.execute("INSERT INTO kv(k, v) VALUES('x', 'y')")
    try:
        conn = db.connect(p)
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    finally:
        writer.rollback()
        writer.close()


def test_connect_runs_the_migrations_again_after_a_schema_change(tmp_path):
    from sentinel import db
    p = tmp_path / "s.db"
    db.connect(p).close()
    c = db.connect(p)
    c.execute("DROP INDEX audit_server")
    c.commit()
    c.close()
    c = db.connect(p)
    assert c.execute("SELECT 1 FROM sqlite_master WHERE name = 'audit_server'").fetchone()
