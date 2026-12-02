"""servers table and the server_id migration (redwood-staging = server 1)."""
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from sentinel import insights
from sentinel.db import LOCAL_SERVER, SCHEMA_VERSION, connect, counts

SCHEMA_V0 = (Path(__file__).parent / "fixtures" / "schema_v0.sql").read_text()
COUNT_KEYS = ["runs", "targets_active", "findings_open", "p1", "p2", "p3", "p4", "ssh_keys", "events",
              "cs_alerts", "actions", "key_requests", "ai_notes"]


def make_old_db(path: Path) -> sqlite3.Connection:
    """A DB as sentinel left it at commit a1a6929 (no servers, no server_id)."""
    c = sqlite3.connect(path)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA_V0)
    return c


def fill(c: sqlite3.Connection) -> None:
    ts = "2026-11-20T10:00:00+00:00"
    c.executemany("INSERT INTO runs(id, dir, hostname, imported_at, meta) VALUES(?, ?, 'redwood', ?, '{}')",
                  [(1, "run-1", ts), (2, "run-2", ts)])
    c.executemany("INSERT INTO targets(id, kind, name, project, active) VALUES(?, ?, ?, ?, ?)",
                  [(3, "image", "nginx:1", "web", 1), (7, "image", "php:8", "shop", 1),
                   (9, "host", "redwood-staging", None, 1), (12, "image", "old:1", "gone", 0)])
    c.executemany("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, resolved_at)"
                  " VALUES(?, ?, ?, '1.0', ?, ?, ?)", [
                      (3, "CVE-1", "openssl", "", "HIGH", None),        # P1 via KEV
                      (3, "CVE-2", "zlib", "1.1", "CRITICAL", None),    # P2 critical with a fix
                      (7, "CVE-2", "zlib", "1.1", "CRITICAL", None),
                      (7, "CVE-3", "curl", "", "HIGH", None),           # P3
                      (9, "CVE-4", "linux", "", "LOW", None),           # P4
                      (9, "CVE-5", "bash", "", "HIGH", "2026-11-21"),   # resolved
                      (12, "CVE-6", "glibc", "", "CRITICAL", None),     # inactive target
                  ])
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES('CVE-1', 1)")
    c.executemany("INSERT INTO ssh_keys(fingerprint, user, file, comment, first_seen) VALUES(?, ?, ?, ?, ?)",
                  [("SHA256:a", "root", "/root/.ssh/authorized_keys", "alix", ts),
                   ("SHA256:a", "deploy", "/home/deploy/.ssh/authorized_keys", "alix", ts)])
    c.executemany("INSERT INTO events(ts, source, kind, severity, title, scope) VALUES(?, 'host', ?, 'high', ?, ?)",
                  [(ts, "ssh_key_added", "New key", "server"), (ts, "cert", "Cert expires", "web")])
    c.execute("INSERT INTO cs_alerts(uuid, created_at, ip) VALUES('u-1', ?, '1.2.3.4')", (ts,))
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, status)"
              " VALUES('a1', 'restart', '{}', 'restart web', 'alix', ?, 'queued')", (ts,))
    c.execute("INSERT INTO key_requests(id, user, fingerprint, requested_by, requested_at)"
              " VALUES('k1', 'deploy', 'SHA256:a', 'alix', ?)", (ts,))
    c.execute("INSERT INTO ai_notes(key, kind, status) VALUES('host:checks', 'host', 'done')")
    c.execute("INSERT INTO users(username, pw_hash, email) VALUES('alix', 'x', 'a@b.c')")
    c.commit()


def columns(c, table):
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})")}


def test_fresh_db_has_local_server(tmp_path):
    c = connect(tmp_path / "n.db")
    assert tuple(c.execute("SELECT slug, name, address, variant FROM servers WHERE id = 1").fetchone()) == \
        ("redwood-staging", "redwood-staging", "11.22.33.44", "local")
    assert c.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 1
    assert LOCAL_SERVER == 1
    for table in ("runs", "targets", "events", "ssh_keys", "cs_alerts", "actions", "key_requests", "v_findings_all"):
        assert "server_id" in columns(c, table), table
    assert {"delivered_at"} <= columns(c, "actions") & columns(c, "key_requests")
    assert not list(tmp_path.glob("n.db.pre-servers-*"))     # nothing to migrate, no backup
    assert counts(c) == dict.fromkeys(COUNT_KEYS, 0)


def test_migration_keeps_local_data(tmp_path):
    path = tmp_path / "t.db"
    old = make_old_db(path)
    fill(old)
    before = counts(old)            # same SQL as `python -m sentinel counts`, run on the old schema
    assert before == {"runs": 2, "targets_active": 3, "findings_open": 5, "p1": 1, "p2": 1, "p3": 1, "p4": 1,
                      "ssh_keys": 2, "events": 2, "cs_alerts": 1, "actions": 1, "key_requests": 1, "ai_notes": 1}
    ids = [r[0] for r in old.execute("SELECT id FROM targets ORDER BY id")]
    tcols = ", ".join(r[1] for r in old.execute("PRAGMA table_info(targets)"))
    kcols = ", ".join(r[1] for r in old.execute("PRAGMA table_info(ssh_keys)"))
    targets_before = [tuple(r) for r in old.execute(f"SELECT {tcols} FROM targets ORDER BY id")]
    keys_before = [tuple(r) for r in old.execute(f"SELECT {kcols} FROM ssh_keys ORDER BY fingerprint, user")]
    view_before = [tuple(r) for r in old.execute("SELECT * FROM v_findings_all ORDER BY id")]
    vcols = ", ".join(d[0] for d in old.execute("SELECT * FROM v_findings_all LIMIT 0").description)
    snap_before = insights.Snapshot(old).total
    old.close()

    c = connect(path)               # migrates
    assert counts(c) == before
    assert [r[0] for r in c.execute("SELECT id FROM targets ORDER BY id")] == ids
    for table in ("targets", "runs", "events", "ssh_keys", "cs_alerts", "actions", "key_requests"):
        assert c.execute(f"SELECT COUNT(*) FROM {table} WHERE server_id <> 1").fetchone()[0] == 0, table
    assert [tuple(r) for r in c.execute(f"SELECT {tcols} FROM targets ORDER BY id")] == targets_before
    assert [tuple(r) for r in c.execute(f"SELECT {kcols} FROM ssh_keys ORDER BY fingerprint, user")] == keys_before
    # the view only gains columns (server_id, exploit); every old column keeps its value
    view_after = [tuple(r) for r in c.execute(f"SELECT {vcols}, server_id FROM v_findings_all ORDER BY id")]
    assert [row[:-1] for row in view_after] == view_before and {row[-1] for row in view_after} == {1}
    snap_after = insights.Snapshot(c).total
    assert (snap_after.counts, snap_after.total) == (snap_before.counts, snap_before.total)
    assert c.execute("SELECT delivered_at FROM actions").fetchone()[0] is None
    assert c.execute("SELECT delivered_at FROM key_requests").fetchone()[0] is None
    assert tuple(c.execute("SELECT slug, variant FROM servers WHERE id = 1").fetchone()) == ("redwood-staging", "local")
    assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert c.execute("PRAGMA foreign_key_check").fetchall() == []
    indexes = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"targets_server", "events_server", "runs_server"} <= indexes
    c.execute("DELETE FROM targets WHERE id = 12")   # the cascade to findings still works on the rebuilt table
    assert c.execute("SELECT COUNT(*) FROM findings WHERE target_id = 12").fetchone()[0] == 0
    c.rollback()
    c.close()

    backups = list(tmp_path.glob("t.db.pre-servers-*"))
    assert len(backups) == 1        # backup next to it, readable only by the owner
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    b = sqlite3.connect(backups[0])
    assert "server_id" not in columns(b, "targets")
    assert counts(b) == before
    b.close()

    c2 = connect(path)              # second connect: no-op
    assert c2.execute("PRAGMA user_version").fetchone()[0] == 1
    assert counts(c2) == before
    assert len(list(tmp_path.glob("t.db.pre-servers-*"))) == 1


def test_migration_of_db_older_than_v0(tmp_path):
    # a DB from before phase 2 has no events/ssh_keys/actions/... tables yet
    path = tmp_path / "o.db"
    old = make_old_db(path)
    fill(old)
    for t in ("events", "ssh_keys", "cs_alerts", "actions", "key_requests"):
        old.execute(f"DROP TABLE {t}")
    old.commit()
    old.close()
    c = connect(path)
    assert c.execute("SELECT COUNT(*) FROM targets").fetchone()[0] == 4
    assert c.execute("SELECT COUNT(*) FROM v_findings").fetchone()[0] == 5
    assert "server_id" in columns(c, "ssh_keys") and "delivered_at" in columns(c, "actions")


def test_failed_foreign_key_check_rolls_back(tmp_path):
    path = tmp_path / "f.db"
    old = make_old_db(path)
    fill(old)
    old.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed) VALUES(999, 'CVE-9', 'x', '1')")
    old.commit()
    old.close()
    with pytest.raises(RuntimeError, match="migration: foreign key check failed"):
        connect(path)
    c = sqlite3.connect(path)
    assert "server_id" not in columns(c, "targets")
    assert c.execute("SELECT name FROM sqlite_master WHERE name = 'servers'").fetchone() is None
    assert c.execute("PRAGMA user_version").fetchone()[0] == 0


def test_same_target_name_on_two_servers(tmp_path):
    c = connect(tmp_path / "n.db")
    c.execute("INSERT INTO servers(id, slug, name) VALUES(2, 'meridian', 'meridian')")
    c.execute("INSERT INTO targets(server_id, kind, name) VALUES(1, 'image', 'nginx:1')")
    c.execute("INSERT INTO targets(server_id, kind, name) VALUES(2, 'image', 'nginx:1')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO targets(server_id, kind, name) VALUES(2, 'image', 'nginx:1')")
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user) VALUES(1, 'SHA256:a', 'root')")
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user) VALUES(2, 'SHA256:a', 'root')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user) VALUES(1, 'SHA256:a', 'root')")


def test_concurrent_start_migrates_once(tmp_path, monkeypatch):
    # process B saw the old schema, then waited for the lock while process A migrated
    path = tmp_path / "r.db"
    old = make_old_db(path)
    fill(old)
    old.close()
    connect(path).close()                       # process A
    for b in tmp_path.glob("r.db.pre-servers-*"):
        b.unlink()
    from sentinel import db
    real, calls = db._columns, []

    def stale(conn, table):                     # B's first look predates A's commit
        calls.append(table)
        cols = real(conn, table)
        return [c for c in cols if c != "server_id"] if len(calls) == 1 else cols

    monkeypatch.setattr(db, "_columns", stale)
    c = sqlite3.connect(path)
    assert db.migrate_servers(c, path) is None  # no "duplicate column name"
    assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert not list(tmp_path.glob("r.db.pre-servers-*"))
    monkeypatch.setattr(db, "_columns", real)
    assert counts(c)["targets_active"] == 3


def test_counts_cli(tmp_path, monkeypatch, capsys):
    from sentinel.__main__ import main
    path = tmp_path / "c.db"
    old = make_old_db(path)
    fill(old)
    old.close()
    monkeypatch.setenv("SENTINEL_DB", str(path))
    assert main(["counts"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1
    assert json.loads(out[0]) == {"runs": 2, "targets_active": 3, "findings_open": 5, "p1": 1, "p2": 1, "p3": 1,
                                  "p4": 1, "ssh_keys": 2, "events": 2, "cs_alerts": 1, "actions": 1,
                                  "key_requests": 1, "ai_notes": 1}
    assert list(json.loads(out[0])) == COUNT_KEYS


@pytest.mark.skipif(not os.environ.get("SENTINEL_PROD_COPY"), reason="needs a copy of the production DB")
def test_migration_on_prod_copy(tmp_path):
    path = tmp_path / "t.db"
    src = sqlite3.connect(f"file:{os.environ['SENTINEL_PROD_COPY']}?mode=ro", uri=True)
    old = sqlite3.connect(path)
    src.backup(old)
    src.close()
    old.row_factory = sqlite3.Row
    before = counts(old)
    snap_before = insights.Snapshot(old).total
    old.close()
    c = connect(path)
    after = counts(c)
    snap_after = insights.Snapshot(c).total
    print("\nbefore", json.dumps(before), "\nafter ", json.dumps(after))
    assert after == before
    assert (snap_after.counts, snap_after.total) == (snap_before.counts, snap_before.total)
    assert c.execute("PRAGMA foreign_key_check").fetchall() == []
