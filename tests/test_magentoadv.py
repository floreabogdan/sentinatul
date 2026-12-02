import io
import json
import zipfile

from sentinel import magentoadv as m
from sentinel.db import connect

CORE = "magento/community-edition"
# last_affected style (most GHSA Magento entries), a fixed range, an exact-version-only entry, a Magento 1 one
ENTRIES = [
    {"id": "GHSA-aaaa", "aliases": ["CVE-2024-1"], "summary": "XXE", "published": "2024-06-01T00:00:00Z",
     "database_specific": {"severity": "CRITICAL"},
     "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
     "affected": [{"package": {"name": CORE}, "ranges": [{"type": "ECOSYSTEM", "events": [
         {"introduced": "2.4.6-p1"}, {"last_affected": "2.4.6-p5"}]}]},
                  {"package": {"name": CORE}, "ranges": [{"type": "ECOSYSTEM", "events": [
                      {"introduced": "2.4.7-beta1"}, {"last_affected": "2.4.7-p1"}]}]}]},
    {"id": "GHSA-bbbb", "aliases": ["CVE-2024-2"], "database_specific": {"severity": "MODERATE"},
     "affected": [{"package": {"name": "magento/project-community-edition"}, "ranges": [{"type": "ECOSYSTEM",
                   "events": [{"introduced": "0"}, {"fixed": "2.4.6-p10"}]}]}]},
    {"id": "GHSA-cccc", "aliases": [], "affected": [{"package": {"name": CORE}, "versions": ["2.4.9"]}]},
    {"id": "GHSA-dddd", "aliases": ["CVE-2024-4"], "affected": [{"package": {"name": "magento/core"},
                                                                 "versions": ["1.9.4.5"]}]},
    {"id": "GHSA-eeee", "withdrawn": "2024-01-01", "affected": [{"package": {"name": CORE}, "versions": ["2.4.6"]}]},
]


def _db(tmp_path):
    conn = connect(tmp_path / "w.db")
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        for e in ENTRIES:
            f.writestr(e["id"] + ".json", json.dumps(e))
        f.writestr("GHSA-other.json", json.dumps({"id": "GHSA-other", "affected": [{"package": {"name": "x/y"}}]}))
    assert m.parse(conn, z) == 3        # Magento 1, withdrawn and other packages are left out
    return conn


def test_ranges_and_patch_versions():
    r = m.ranges_of(ENTRIES[0])
    assert m.hit(r, "2.4.6-p3")[0] and m.hit(r, "2.4.6-p5")[0] and m.hit(r, "2.4.7")[0]
    assert not m.hit(r, "2.4.6")[0] and not m.hit(r, "2.4.6-p6")[0] and not m.hit(r, "2.4.6-p10")[0]
    assert not m.hit(r, "2.4.7-p2")[0] and not m.hit(r, "2.4.8")[0]
    fixed = m.ranges_of(ENTRIES[1])
    assert m.hit(fixed, "2.4.6-p9") == (True, "2.4.6-p10") and not m.hit(fixed, "2.4.6-p10")[0]
    assert m.hit(fixed, "2.3.7-p4")[0]
    assert m.next_fix(r, "2.4.6-p3", "2.4.6-p8") == "2.4.6-p6"
    assert m.next_fix(r, "2.4.6-p3", "2.4.6-p5") == ""     # no newer patch release is known to exist
    exact = m.ranges_of(ENTRIES[2])
    assert m.exact_only(exact, "2.4.9") and not m.exact_only(r, "2.4.6-p3")
    assert m.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_mageos_mapping():
    assert m.mageos_base("1.0.1") == ("2.4.6-p3", "Mage-OS 1.0.1 is built on Magento 2.4.6-p3")
    base, status = m.mageos_base("1.0.7")        # not in the list: the nearest lower one, marked probable
    assert base == "2.4.7-p4" and status.startswith("probable:")
    assert m.mageos_base("0.9.0") is None
    c = m.checked_as("mage-os/product-community-edition 1.0.1")
    assert c["mageos"] and c["base"] == "2.4.6-p3" and c["installed"] == "1.0.1"
    assert m.checked_as(None)["status"] == "version unknown"
    f = {x["advisory"]: x for x in m.matches([{**dict(zip(["id", "cve", "severity", "cvss", "summary", "url",
                                                           "published"], [e["id"], None, "HIGH", None, "", "", None])),
                                               "ranges": m.ranges_of(e)} for e in ENTRIES[:2]],
                                             "mage-os/product-community-edition 1.0.1")}
    assert f["GHSA-aaaa"]["fixed"] == "1.0.4"     # the first Mage-OS release on an unaffected Magento base
    assert "built on Magento 2.4.6-p3" in f["GHSA-aaaa"]["status"]


def _run(conn, magento, sid=1, rid=None):
    meta = {"projects": [{"name": "shop", "path": "/var/www/shop", "magento": magento}],
            "scans": [{"name": "shop/src/composer.lock", "kind": "lockfile", "path": "/var/www/shop/src/composer.lock"}]}
    conn.execute("INSERT INTO runs(dir, meta, server_id) VALUES(?, ?, ?)", (f"r{sid}-{magento}", json.dumps(meta), sid))
    conn.execute("INSERT OR IGNORE INTO targets(server_id, kind, name, project, active) VALUES(?, 'lockfile',"
                 " 'shop/src/composer.lock', 'shop', 1)", (sid,))
    return m.rematch(conn, sid)


def _open(conn, sid=1):
    return {(r["vuln_id"], r["installed"], r["fixed"]) for r in conn.execute(
        "SELECT f.* FROM findings f JOIN targets t ON t.id = f.target_id WHERE t.server_id = ?"
        " AND f.resolved_at IS NULL AND f.source = 'magento-advisory'", (sid,))}


def test_findings_open_and_close_on_version_change(tmp_path):
    conn = _db(tmp_path)
    assert _run(conn, "magento/product-community-edition 2.4.6-p3") == {"findings": 2, "new": 2}
    assert _open(conn) == {("CVE-2024-1", "2.4.6-p3", "2.4.6-p6"), ("CVE-2024-2", "2.4.6-p3", "2.4.6-p10")}
    _run(conn, "magento/product-community-edition 2.4.6-p7")      # upgraded: the XXE is gone
    assert _open(conn) == {("CVE-2024-2", "2.4.6-p7", "2.4.6-p10")}
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE resolved_at IS NOT NULL").fetchone()[0] == 2
    _run(conn, "magento/product-community-edition 2.4.8")
    assert _open(conn) == set()
    _run(conn, "magento/product-community-edition 2.4.9")         # exact-version-only entry: probable
    (st,) = conn.execute("SELECT status FROM findings WHERE resolved_at IS NULL").fetchone()
    assert "probable" in st
    tid = conn.execute("SELECT id FROM targets").fetchone()[0]
    assert m.coverage(conn, {"magento": "magento/product-community-edition 2.4.9", "tids": [tid]})["text"] == \
        "Magento advisories checked against 2.4.9"
    assert m.coverage(conn, {"magento": "magento/product-community-edition", "tids": []})["text"] == \
        "Magento advisories: version unknown"
    assert m.coverage(conn, {"magento": None}) is None


def test_scope_accepted_and_scanner_import(tmp_path):
    conn = _db(tmp_path)
    conn.execute("INSERT INTO servers(id, slug, name) VALUES(2, 'other', 'other')")
    _run(conn, "magento/product-community-edition 2.4.6-p3", sid=1)
    _run(conn, "magento/product-community-edition 2.4.8", sid=2)
    assert len(_open(conn, 1)) == 2 and _open(conn, 2) == set()     # each server's own project version only
    tid = conn.execute("SELECT id FROM targets WHERE server_id = 1").fetchone()[0]
    conn.execute("INSERT INTO accepted_risks(server_id, vuln_id, target_id, reason, expires, created_by, created_at)"
                 " VALUES(1, 'CVE-2024-1', ?, 'isolated patch', '2999-01-01', 'a', '2024-01-01')", (tid,))
    due = {r[0] for r in conn.execute("SELECT vuln_id FROM v_findings_due WHERE server_id = 1")}
    assert due == {"CVE-2024-2"}


def test_import_keeps_and_closes(tmp_path):
    from sentinel import importer
    from tests.test_fixplan import lock_run
    conn = _db(tmp_path)

    def imp(name, version):
        d = lock_run(tmp_path / "in", name)
        meta = json.loads((d / "meta.json").read_text())
        meta["scans"][1].update(project="foo", path="/var/www/foo/composer.lock")
        meta["projects"] = [{"name": "foo", "path": "/var/www/foo", "magento": f"magento/product-community-edition {version}"}]
        (d / "meta.json").write_text(json.dumps(meta))
        importer.import_run(conn, d)
        return {(r["vuln_id"], r["target"]) for r in conn.execute(
            "SELECT vuln_id, target FROM v_findings WHERE source = 'magento-advisory'")}
    want = {("CVE-2024-1", "/var/www/foo/composer.lock"), ("CVE-2024-2", "/var/www/foo/composer.lock")}
    assert imp("r1", "2.4.6-p3") == want
    assert imp("r2", "2.4.6-p3") == want         # the scanner's own resolve pass leaves them alone
    assert imp("r3", "2.4.6-p10") == set()       # upgraded
