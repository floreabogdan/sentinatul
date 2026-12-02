# tests/projreports_fixture.py
from sentinel import projreports as pr
from tests.aiproj_fixture import add_project
from tests.roles_fixture import make_roles_db

W47, W48 = pr.utc_bounds("W2026-47"), pr.utc_bounds("W2026-48")


def report_db(tmp_path, **kw):
    s, c = make_roles_db(tmp_path, **kw)
    add_project(c, 1, "alpha", facts={"kind": "magento2", "sites": ["shop.example.ro"]})
    # the image target of area alpha is the roles fixture's alpha-php (an area takes its targets from its
    # containers); its seeded findings are replaced so the numbers below do not depend on today's date
    tid = c.execute("SELECT id FROM targets WHERE server_id = 1 AND kind = 'image' AND name = 'alpha-php'").fetchone()[0]
    c.execute("DELETE FROM findings WHERE target_id = ?", (tid,))
    rows = [("CVE-2026-1", "high", W47[0], None, "1.2"), ("CVE-2026-2", "critical", W48[0], None, ""),
            ("CVE-2026-3", "low", W47[0], W48[0], "2.0"), ("CVE-2026-4", None, W48[0], None, "")]
    for vid, sev, first, res, fixed in rows:
        c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, resolved_at)"
                  " VALUES(?, ?, 'libx', '1.0', ?, ?, ?, ?)", (tid, vid, fixed, sev, first, res))
    c.execute("INSERT INTO error_sigs VALUES(1, 'alpha', 's1', 'php', 'Fatal error in /var/www/x.php', 9, ?, ?, 'new')",
              (W48[0], W48[0]))
    for at, action, code in ((W48[2] + 60, "create", None), (W48[2] + 61, "start", None), (W48[2] + 900, "die", 137),
                             (W48[2] + 901, "oom", None), (W48[2] + 960, "start", None)):
        c.execute("INSERT INTO docker_events VALUES(1, ?, ?, 'alpha-php', 'php:8.3', ?, 'alpha')", (at, action, code))
    c.executemany("INSERT INTO site_hours VALUES(1, 'shop.example.ro', ?, 10, ?, 200, 400)",
                  [(W47[2], 10), (W48[2], 10), (W48[2] + 3600, 8)])
    c.commit()
    return s, c
