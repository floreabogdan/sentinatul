"""Fixed in the last 90 days: window, one row per vulnerability, days open, and the viewer's project scope."""
import datetime as dt

import pytest

from sentinel import access, fixed
from tests.roles_fixture import make_roles_db

TODAY = dt.date(2026, 11, 26)


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    rows = [          # fixture targets: 1 alpha-php (project alpha), 2 beta-php (beta)
(1, "CVE-A", "2026-11-01", "2026-11-20"), (2, "CVE-A", "2026-10-01", "2026-11-21"),
            (2, "CVE-B", "2026-06-01", "2026-09-10"), (1, "CVE-OLD", "2026-01-01", "2026-05-01"),
            (1, "CVE-OPEN", "2026-11-01", None)]
    for tid, vid, first, res in rows:
        c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, severity, first_seen, last_seen,"
                  " resolved_at) VALUES(?, ?, 'p', '1', 'HIGH', ?, ?, ?)", (tid, vid, first, first, res))
    c.commit()
    yield s, c
    c.close()


def scope_of(c, name):
    u = c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    return srv, access.view_scope(c, u, srv)


def test_window_and_rows(rc):
    _, c = rc
    srv, sc = scope_of(c, "mm")
    v = fixed.view(c, srv, sc, today=TODAY)
    assert [r["vuln_id"] for r in v["rows"]] == ["CVE-A", "CVE-B"]
    assert v["rows"][0]["n"] == 2 and v["rows"][0]["days_open"] == 51     # 2026-10-01 → 2026-11-21
    assert v["total"] == 2 and v["month"] == 1


def test_developer_sees_only_his_projects(rc):
    _, c = rc
    srv, sc = scope_of(c, "dd")            # developer of alpha
    v = fixed.view(c, srv, sc, today=TODAY)
    assert [(r["vuln_id"], r["n"]) for r in v["rows"]] == [("CVE-A", 1)]


def test_weeks_cover_the_window_oldest_first(rc):
    """One (Monday, count) per week of the window, for the "Fixed per week" chart; the counts add up to the rows."""
    _, c = rc
    srv, sc = scope_of(c, "mm")
    v = fixed.view(c, srv, sc, today=TODAY)
    days = [w for w, _ in v["weeks"]]
    assert days == sorted(days) and all(dt.date.fromisoformat(w).weekday() == 0 for w in days)
    assert sum(n for _, n in v["weeks"]) == len(v["rows"])
