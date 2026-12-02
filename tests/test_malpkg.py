"""Known-malicious npm / Composer packages (sentinel/malpkg.py): OSV MAL- parsing, matching, findings, events."""
import json
import zipfile

import httpx

from sentinel import malpkg
from sentinel.db import connect, kv_get


def entry(aid, name, eco="npm", versions=None, modified="2026-11-20T10:00:00Z"):
    a = {"package": {"name": name, "ecosystem": eco}}
    if versions:
        a["versions"] = versions
    else:
        a["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
    return {"id": aid, "modified": modified, "summary": f"Malicious code in {name} ({eco})", "affected": [a]}


def make_zip(path, entries):
    with zipfile.ZipFile(path, "w") as z:
        for e in entries:
            z.writestr(f"{e['id']}.json", json.dumps(e))
        z.writestr("GHSA-xxxx-yyyy-zzzz.json", json.dumps({"id": "GHSA-xxxx-yyyy-zzzz", "affected": []}))
    return path


def test_parse_and_match_rules():
    assert malpkg.rows_of({"id": "GHSA-1", "affected": [{"package": {"name": "x", "ecosystem": "npm"}}]}) == []
    assert malpkg.rows_of({**entry("MAL-1", "x"), "withdrawn": "2026-01-01"}) == []
    every = json.loads(malpkg.rows_of(entry("MAL-1", "evil"))[0][3])
    assert malpkg.affected(every, "1.0.0") and malpkg.affected(every, "git+https://x")
    hijack = json.loads(malpkg.rows_of(entry("MAL-2", "chalk", versions=["5.6.1"]))[0][3])
    assert malpkg.affected(hijack, "5.6.1") and not malpkg.affected(hijack, "5.6.0")
    report = {"Results": [{"Type": "npm", "Packages": [{"Name": "chalk", "Version": "5.6.1"}]},
                          {"Type": "composer", "Packages": [{"Name": "a/b", "Version": "1.0"}]},
                          {"Type": "gomod", "Packages": [{"Name": "c", "Version": "1"}]}]}
    assert malpkg.packages_of(report) == {("npm", "chalk", "5.6.1"), ("Packagist", "a/b", "1.0")}
    assert malpkg._ts("2026-11-26T18:30:05.0378876Z") < malpkg._ts("2026-11-26T18:30:05.03788763Z")


def test_findings_events_and_resolve(tmp_path):
    c = connect(tmp_path / "t.db")
    tid = c.execute("INSERT INTO targets(server_id, kind, name, active) VALUES(1, 'lockfile',"
                    " '/var/www/shop/package-lock.json', 1)").lastrowid
    malpkg.store_packages(c, tid, {("npm", "chalk", "5.6.1"), ("npm", "evil", "0.0.1"), ("npm", "left-pad", "1.3.0")})
    assert malpkg.rematch(c)["skipped"]
    n = malpkg.parse_npm(c, make_zip(tmp_path / "all.zip", [entry("MAL-1", "evil"), entry("MAL-2", "chalk", versions=["5.6.0"])]))
    assert n == 2 and kv_get(c, malpkg.SINCE).startswith("2026-11-20T10:00:00.")
    assert malpkg.rematch(c) == {"findings": 1, "new": 1, "resolved": 0}
    f = c.execute("SELECT * FROM findings WHERE source = 'malicious-package'").fetchone()
    assert (f["vuln_id"], f["pkg"], f["severity"], f["status"]) == ("MAL-1", "evil", "CRITICAL", "malicious package")
    ev = c.execute("SELECT * FROM events WHERE kind = 'malicious_package'").fetchall()
    assert len(ev) == 1 and ev[0]["severity"] == "critical" and "evil 0.0.1" in ev[0]["title"]
    assert malpkg.rematch(c)["new"] == 0                   # daily rerun: no second event
    malpkg.store_packages(c, tid, {("npm", "chalk", "5.6.1")})   # the next scan: removed
    assert malpkg.rematch(c)["resolved"] == 1
    assert c.execute("SELECT resolved_at FROM findings WHERE vuln_id = 'MAL-1'").fetchone()[0]


def test_daily_recent_reports(tmp_path):
    c = connect(tmp_path / "t.db")
    malpkg.parse_npm(c, make_zip(tmp_path / "all.zip", [entry("MAL-1", "evil")]))
    csv = tmp_path / "modified_id.csv"
    csv.write_text("2026-11-26T08:00:00.5Z,MAL-9\n2026-11-25T08:00:00Z,GHSA-abcd\n2026-11-20T10:00:00Z,MAL-1\n")
    assert malpkg.parse_recent(c, csv) == 1
    asked = []

    def handler(req):
        asked.append(req.url.path)
        return httpx.Response(200, json=entry("MAL-9", "chalk", versions=["5.6.1"]))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert malpkg.fetch_pending(c, client) == {"fetched": 1, "pending": 0}
    assert asked == ["/npm/MAL-9.json"]
    assert c.execute("SELECT name FROM mal_packages WHERE id = 'MAL-9'").fetchone()[0] == "chalk"


def test_scoped_npm_name_is_rebuilt_from_the_package_url():
    report = {"Results": [{"Type": "node-pkg", "Packages": [
        {"Name": "compat-data", "Version": "7.29.7", "Identifier": {"PURL": "pkg:npm/%40babel/compat-data@7.29.7"}},
        {"Name": "gen-mapping", "Version": "0.3.13",
         "Identifier": {"PURL": "pkg:npm/@jridgewell/gen-mapping@0.3.13"}},
        {"Name": "chalk", "Version": "5.6.1", "Identifier": {"PURL": "pkg:npm/chalk@5.6.1"}},
        {"Name": "@scope/kept", "Version": "1.0.0", "Identifier": {"PURL": "pkg:npm/%40scope/kept@1.0.0"}},
        {"Name": "odd", "Version": "2.0.0", "Identifier": {"PURL": "pkg:npm/%40other/different@2.0.0"}},
        {"Name": "bare", "Version": "3.0.0"}]}]}
    assert malpkg.packages_of(report) == {
        ("npm", "@babel/compat-data", "7.29.7"), ("npm", "@jridgewell/gen-mapping", "0.3.13"),
        ("npm", "chalk", "5.6.1"), ("npm", "@scope/kept", "1.0.0"), ("npm", "odd", "2.0.0"), ("npm", "bare", "3.0.0")}


def test_composer_names_are_left_alone():
    report = {"Results": [{"Type": "composer", "Packages": [
        {"Name": "a/b", "Version": "1.0", "Identifier": {"PURL": "pkg:composer/a/b@1.0"}}]}]}
    assert malpkg.packages_of(report) == {("Packagist", "a/b", "1.0")}


def test_npm_security_placeholder_is_not_malicious():
    every = [["0", None, None]]
    assert malpkg.affected(every, "1.2.3")
    assert not malpkg.affected(every, "0.0.1-security")
    assert not malpkg.affected(every, "0.0.1-security.0")
