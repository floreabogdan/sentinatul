"""Application libraries inside docker images, the Sentinel side (plan C4, C6): the SBOM member of a bundle,
the probe config and the import of the `trivy sbom` results."""
import datetime as dt
import itertools
import json

import pytest

from sentinel import imagelibs, servers
from sentinel.db import connect
from tests.test_probe_api import api, bundle, post, probe_dirs  # noqa: F401  (api is a fixture)

HID = "d" * 64
SBOM = f"images/{HID}/app-libs.cdx.json"


def sbom(components=None) -> bytes:
    comps = components if components is not None else [
        {"type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15",
         "properties": [{"name": "sentinel:path", "value": "/app/node_modules/lodash/package.json"}]}]
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                       "metadata": {"component": {"type": "container", "name": "shop:1"}},
                       "components": comps}).encode()


_TICK = itertools.count(1)


def _upload(api, member: bytes, name=SBOM):
    # each upload is a newer inventory: an older or equal one is dropped (S3, plan 04)
    at = (dt.datetime(2026, 11, 24, 10, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=next(_TICK))).isoformat()
    def tamper(m):
        m["identity"]["collected_at"] = at
    r = post(api["tc"], api["meridian"], bundle(kind="inventory", files={name: member}, tamper=tamper))
    dirs = probe_dirs(api, "meridian")
    return r, (api["data"] / "probe" / "meridian" / dirs[-1]) if dirs else None


# ---------------------------------------------------------------- C4: the SBOM member

def test_sbom_member_accepted(api):
    r, d = _upload(api, sbom())
    assert r.status_code == 200, r.text
    assert json.loads((d / SBOM).read_text())["components"][0]["name"] == "lodash"
    assert imagelibs.rejected(d) == {}


def test_sbom_member_too_big_dropped_upload_ok(api):
    big = sbom([{"type": "library", "name": f"p{i}", "version": "1", "purl": f"pkg:npm/p{i}@1",
                 "description": "x" * 200} for i in range(20000)])
    assert len(big) > imagelibs.SBOM_MAX
    r, d = _upload(api, big)
    assert r.status_code == 200, r.text
    assert not (d / SBOM).exists()
    assert imagelibs.rejected(d) == {HID: "over 4 MB"}
    assert (d / "audit.json").is_file()


def test_sbom_member_not_cyclonedx_dropped(api):
    for body, why in ((b"not json", "not JSON"), (json.dumps({"bomFormat": "SPDX", "components": []}).encode(),
                                                        "not a CycloneDX SBOM"),
                      (json.dumps({"bomFormat": "CycloneDX", "components": {}}).encode(), "not a CycloneDX SBOM")):
        with connect(api["s"].db_path) as c:        # the 5 minute upload rate limit
            c.execute("UPDATE servers SET last_upload_at = NULL")
            c.commit()
        r, d = _upload(api, body)
        assert r.status_code == 200, r.text
        assert not (d / SBOM).exists() and imagelibs.rejected(d) == {HID: why}


def test_sbom_member_bad_path_refused(api):
    for name in ("images/abc/app-libs.cdx.json", f"images/{HID}/other.cdx.json", "host/app-libs.cdx.json"):
        r, _ = _upload(api, sbom(), name)
        assert r.status_code == 400, name
        assert probe_dirs(api, "meridian") == []


def test_probe_config_has_image_libs(api):
    with connect(api["s"].db_path) as c:
        cfg = servers.probe_config(api["s"], servers.get(c, api["meridian_id"]), "tok")
    assert cfg["docker"] is True and cfg["image_libs"] is True and cfg["image_libs_max_new"] == 5


# ---------------------------------------------------------------- importer and pages (plan C6)

def _vuln(vid, pkg, ver="1.0", path=None, sev="HIGH"):
    v = {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": ver, "FixedVersion": "9.9", "Severity": sev}
    if path:
        v["PkgPath"] = path
    return v


def _run(inbox, name, scans):
    """A run dir: scans = [(kind, target, file or None (failed), vulns, extra)]."""
    d = inbox / name
    d.mkdir(parents=True)
    meta = []
    for i, (kind, target, part, vulns, os_) in enumerate(scans):
        if vulns is None:
            meta.append({"kind": kind, "name": target, "ok": False, "error": f"{part or 'os'} failed",
                         **({"part": part} if part else {})})
            continue
        f = f"r{i}.json"
        rep = {"Results": [{"Packages": [{}] * len(vulns), "Vulnerabilities": vulns}]}
        if os_:
            rep["Metadata"] = {"OS": {"Family": "debian", "Name": "12.8"}}
        (d / f).write_text(json.dumps(rep))
        meta.append({"kind": kind, "name": target, "file": f, "ok": True, **({"part": part} if part else {})})
    (d / "meta.json").write_text(json.dumps({"hostname": "t", "collected_at": "2026-11-26T10:00:00Z",
                                             "scans": meta}))
    return d


@pytest.fixture
def conn(tmp_path, monkeypatch):
    from sentinel import importer
    ticks = (f"2026-11-26T10:{m:02d}:00+00:00" for m in itertools.count())
    monkeypatch.setattr(importer, "now", lambda: next(ticks))
    c = connect(tmp_path / "t.db")
    yield c
    c.close()


def _open(c, target):
    return {(r["vuln_id"], r["pkg"]): r["path"] for r in c.execute(
        "SELECT vuln_id, pkg, path FROM v_findings WHERE target = ?", (target,))}


def test_import_joins_os_and_lib_results_on_one_image(conn, tmp_path):
    from sentinel import importer
    img = "shop/php:8.2"
    os_v, lib_v = [_vuln("CVE-OS", "openssl")], [_vuln("CVE-LIB", "lodash", path="/app/node_modules/lodash/package.json")]
    importer.import_run(conn, _run(tmp_path, "r1", [("image", img, None, os_v, True), ("image", img, "libs", lib_v, False)]))
    t = conn.execute("SELECT * FROM targets WHERE name = ?", (img,)).fetchall()
    assert len(t) == 1 and t[0]["os"] == "debian 12.8" and t[0]["pkg_count"] == 2 and t[0]["error"] is None
    assert set(_open(conn, img)) == {("CVE-OS", "openssl"), ("CVE-LIB", "lodash")}
    # the library scan failed this time: the OS findings are refreshed, the library findings are kept, not resolved
    importer.import_run(conn, _run(tmp_path, "r2", [("image", img, None, os_v, True), ("image", img, "libs", None, False)]))
    assert set(_open(conn, img)) == {("CVE-OS", "openssl"), ("CVE-LIB", "lodash")}
    t = conn.execute("SELECT * FROM targets WHERE name = ?", (img,)).fetchone()
    assert t["error"] == "libs failed" and t["os"] == "debian 12.8"
    # both fine again, the library is gone: resolved
    importer.import_run(conn, _run(tmp_path, "r3", [("image", img, None, os_v, True), ("image", img, "libs", [], False)]))
    assert set(_open(conn, img)) == {("CVE-OS", "openssl")}
    assert conn.execute("SELECT error FROM targets WHERE name = ?", (img,)).fetchone()[0] is None


def test_lib_finding_shows_path(conn, tmp_path):
    from sentinel import access, importer, software
    path = "/srv/app/vendor/composer/installed.json"
    importer.import_run(conn, _run(tmp_path, "r1", [("image", "shop/php:8.2", "libs",
                                                       [_vuln("CVE-G", "guzzlehttp/guzzle", path=path)], False)]))
    assert _open(conn, "shop/php:8.2") == {("CVE-G", "guzzlehttp/guzzle"): path}
    srv = conn.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    rows = software.search(conn, [srv], "guzzle", {1: access.FULL})["rows"]
    assert [r["paths"] for r in rows if r["type"] == "package"] == [[path]]


def test_lockfile_and_image_same_package_grouped(conn, tmp_path):
    from sentinel import access, importer, software
    importer.import_run(conn, _run(tmp_path, "r1", [
        ("lockfile", "/var/www/shop/package-lock.json", None, [_vuln("CVE-L1", "lodash-es")], False),
        ("image", "shop/node:20", "libs", [_vuln(f"CVE-M{i}", "lodash-merge") for i in range(3)], False),
        ("image", "shop/node:20", None, [], True),
        ("image", "shop/app:1", "libs", [_vuln("CVE-L1", "lodash-es", path="/app/node_modules/lodash-es/package.json"),
                                          _vuln("CVE-L2", "lodash-es", path="/app/node_modules/lodash-es/package.json"),
                                          _vuln("CVE-L3", "lodash-es", path="/app/node_modules/lodash-es/package.json"),
                                          _vuln("CVE-L4", "lodash-es", path="/app/node_modules/lodash-es/package.json")],
         False)]))
    srv = conn.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    rows = [r for r in software.search(conn, [srv], "lodash", {1: access.FULL})["rows"] if r["type"] == "package"]
    # by vulns alone: app 4, node 3, lockfile 1; grouped: both lodash-es rows (lockfile, image) side by side
    assert [(r["name"], r["kind"], r["vulns"]) for r in rows] == [
        ("lodash-es", "image", 4), ("lodash-es", "lockfile", 1), ("lodash-merge", "image", 3)]
    assert rows[1]["paths"] == [] and rows[0]["paths"] == ["/app/node_modules/lodash-es/package.json"]


def test_old_runs_without_sbom_unchanged(conn, tmp_path):
    from sentinel import importer
    from tests.test_sentinel import vuln, write_run
    importer.import_run(conn, write_run(tmp_path, "r1", {"nginx:1": [vuln("CVE-1"), vuln("CVE-2")]}, failed=["x:1"]))
    importer.import_run(conn, write_run(tmp_path, "r2", {"nginx:1": [vuln("CVE-2")]}, failed=["x:1"]))
    t = conn.execute("SELECT * FROM targets WHERE name = 'nginx:1'").fetchone()
    assert (t["pkg_count"], t["os"], t["error"]) == (0, "debian 12.8", None)
    assert conn.execute("SELECT error FROM targets WHERE name = 'x:1'").fetchone()[0] == "boom"
    rows = conn.execute("SELECT vuln_id, resolved_at IS NULL AS open, path FROM findings ORDER BY vuln_id").fetchall()
    assert [tuple(r) for r in rows] == [("CVE-1", 0, None), ("CVE-2", 1, None)]


def test_sbom_rejected_shown_as_blind_spot(api):
    from sentinel import probeapi
    d = api["data"] / "probe" / "rs" / "20261126T100000Z"
    d.mkdir(parents=True)
    (d / "capabilities.json").write_text(json.dumps({"collectors": {"image_libs": {"status": "ok", "reason": "1 images"}}}))
    assert probeapi.capabilities(api["s"], "rs")["gaps"] == []
    (d / imagelibs.REJECTED).write_text(json.dumps([{"image": HID, "reason": "over 4 MB"}]))
    gaps = probeapi.capabilities(api["s"], "rs")["gaps"]
    assert gaps == [{"name": "image_libs", "status": "error", "reason": "SBOM rejected for 1 image (over 4 MB)"}]
