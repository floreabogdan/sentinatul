"""extract_data.py on a small real-schema database. Hermetic: git and pytest are replaced."""
import datetime as dt
import importlib.util
from pathlib import Path

import pytest

from sentinel import db as sdb

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_data.py"
spec = importlib.util.spec_from_file_location("extract_data", SCRIPT)
ed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed)

NOW = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)
KEYS = ["snapshot_date", "servers_total", "vulns_open_fleet", "p1_open_fleet", "p2_open_fleet", "rs_name",
        "rs_vulns_open", "rs_p1_open", "rs_p2_open", "rs_projects", "rs_containers", "rs_ssh_keys",
        "rs_attack_ips_24h", "projects_fleet", "packages_fleet", "project_days", "project_commits", "python_lines", "tests_count"]


def finding(c, tid, cve, severity="HIGH", fixed=""):
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, last_seen)"
              " VALUES(?, ?, 'pkg', '1.0', ?, ?, '2026-11-20', '2026-11-27')", (tid, cve, fixed, severity))


@pytest.fixture
def dbfile(tmp_path, monkeypatch):
    monkeypatch.setattr(ed, "repo_stats", lambda repo, now: {"project_days": 5, "project_commits": 630,
                                                             "python_lines": 26000})
    monkeypatch.setattr(ed, "count_tests", lambda repo: 2406)
    path = tmp_path / "s.db"
    c = sdb.connect(path)
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(2, 'meridian', 'elmwood', '', 1)")
    for tid, sid in ((10, 1), (20, 2)):
        c.execute("INSERT INTO targets(id, server_id, kind, name, active, pkg_count) VALUES(?, ?, 'image', ?, 1, 100)",
                  (tid, sid, f"img{tid}"))
    # P1: on the CISA KEV list; P2: critical with a fix; P3: high, no fix
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES('CVE-2025-0001', 1)")
    finding(c, 10, "CVE-2025-0001")
    finding(c, 10, "CVE-2025-0002", "CRITICAL", "1.1")
    finding(c, 10, "CVE-2025-0003")
    finding(c, 20, "CVE-2025-0001")
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user) VALUES(1, 'SHA256:a', 'root')")
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user, removed_at) VALUES(1, 'SHA256:b', 'dev', '2026-11-26')")
    for i, (ip, ts) in enumerate((("192.0.2.1", "2026-11-27T05:00:00+00:00"), ("192.0.2.2", "2026-11-26T07:00:00+00:00"),
                                  ("192.0.2.1", "2026-11-27T01:00:00+00:00"), ("192.0.2.3", "2026-11-25T01:00:00+00:00"))):
        c.execute("INSERT INTO cs_alerts(uuid, created_at, ip, server_id) VALUES(?, ?, ?, 1)", (f"u{i}", ts, ip))
    c.commit()
    c.close()
    return path


def test_extract_counts_match_inserted_rows(dbfile):
    d = ed.extract(dbfile, Path("."), NOW)
    assert d["servers_total"] == 2
    assert d["p1_open_fleet"] == 1          # the KEV CVE sits on both servers: counted once, as on Fleet
    assert d["p2_open_fleet"] == 1
    assert d["vulns_open_fleet"] == 3
    assert d["kev_open_fleet"] == 1
    assert (d["rs_p1_open"], d["rs_p2_open"], d["rs_vulns_open"]) == (1, 1, 3)
    assert d["packages_fleet"] == 200
    assert d["rs_ssh_keys"] == 1            # the removed key does not count
    assert d["rs_attack_ips_24h"] == 2      # 192.0.2.1 twice, 192.0.2.2; the alert 2 days old is out


def test_extract_returns_every_documented_key(dbfile):
    d = ed.extract(dbfile, Path("."), NOW)
    assert [k for k in KEYS if k not in d] == []
    assert d["rs_name"] == "redwood-staging" and d["tests_count"] == 2406


def test_snapshot_date_is_romanian():
    assert ed.romanian_date(dt.datetime(2026, 11, 27).date()) == "27 noiembrie 2026"


def test_snapshot_time_is_the_newest_data(dbfile):
    assert ed.snapshot_time(dbfile) == dt.datetime(2026, 11, 27, 5, 0, tzinfo=dt.timezone.utc)
