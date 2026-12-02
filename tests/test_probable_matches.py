"""A match the advisory only half supports ("probable") is shown, but it is never P1/P2 and never escalates."""
from sentinel import access, escalate, today
from sentinel.db import connect

NOW = "2026-11-27T06:00:00+00:00"
CVE = "CVE-2025-54236"
PROBABLE = ("GHSA-x; probable: the advisory lists Magento 2.4.9 only as a single version, without a range "
            "(check Adobe's bulletin)")


def _finding(c, target, pkg, installed, status, severity="CRITICAL", fixed=""):
    tid = c.execute("INSERT INTO targets(server_id, kind, name, active) VALUES(1, 'lockfile', ?, 1)",
                    (target,)).lastrowid
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, status, severity, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)", (tid, CVE, pkg, installed, fixed, status, severity, NOW, NOW))


def test_probable_match_is_p3_and_does_not_escalate(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, ssvc_exploitation) VALUES(?, 1, 'active')", (CVE,))
    _finding(c, "/var/www/juniper/composer.lock", "mage-os/product-community-edition", "3.6.0", PROBABLE)
    c.commit()
    assert [r["priority"] for r in c.execute("SELECT priority FROM v_findings_due")] == [3]
    assert escalate.current(c) == {}

    _finding(c, "/var/www/demo/composer.lock", "magento/product-community-edition", "2.4.8-p1", "GHSA-x")
    c.commit()
    got = {r["installed"]: r["priority"] for r in c.execute("SELECT installed, priority FROM v_findings_due")}
    assert got == {"3.6.0": 3, "2.4.8-p1": 1}
    assert escalate.current(c)[(1, CVE)]["priority"] == 1


def _kev_items(c):
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    scopes = {1: access.Scope(None, False, None)}            # every target, no host items (no settings needed)
    return [i for i in today.queue(c, None, [srv], scopes, []) if i["key"].startswith("kev:")]


def test_probable_kev_match_is_not_waiting_on_today(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES(?, 1)", (CVE,))
    _finding(c, "/var/www/juniper/composer.lock", "mage-os/product-community-edition", "3.6.0", PROBABLE,
             fixed="3.6.1")
    c.commit()
    assert _kev_items(c) == []

    _finding(c, "/var/www/demo/composer.lock", "magento/product-community-edition", "2.4.8-p1", "GHSA-x",
             fixed="2.4.8-p3")
    c.commit()
    assert [i["title"] for i in _kev_items(c)] == [f"Update magento/product-community-edition — {CVE}"]


def test_probable_medium_match_is_p4(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES(?, 1)", (CVE,))
    _finding(c, "/var/www/juniper/composer.lock", "mage-os/product-community-edition", "3.6.0", PROBABLE,
             severity="MEDIUM")
    c.commit()
    assert [r["priority"] for r in c.execute("SELECT priority FROM v_findings_due")] == [4]
