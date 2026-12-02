"""staging-on-probe A8: the collector once redwood-staging uses the probe (--update-db, --local-images) and the
nightly script's branch on `python -m sentinel server collector redwood-staging`."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from sentinel import importer, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_remote_scan import collect, trivy_target  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "sentinel-scan.sh"


def test_update_db_runs_download_only(collect, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--update-db", "--cache", str(tmp_path / "c"),
                                     "--out", str(tmp_path / "inbox")])
    assert collect.main() == 0
    assert len(collect.calls) == 1 and "--download-db-only" in collect.calls[0]
    assert not (tmp_path / "inbox").exists()                    # no run written


def test_local_images_skips_host_and_lockfiles(collect, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(collect, "containers", lambda: [{"name": "web", "image": "nginx:1.27"},
                                                        {"name": "cache", "image": "redis:7"},
                                                        {"name": "web2", "image": "nginx:1.27"}])
    proj = tmp_path / "projects" / "shop"
    proj.mkdir(parents=True)
    (proj / "composer.lock").write_text("{}")
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--local-images", "--out", str(tmp_path / "inbox"),
                                     "--cache", str(tmp_path / "c"), "--projects", str(tmp_path / "projects")])
    assert collect.main() == 0
    assert [trivy_target(collect, c) for c in collect.calls] == [("image", "nginx:1.27"), ("image", "redis:7")]
    assert all("--skip-db-update" in c and "--image-src" in c for c in collect.calls)
    run = (tmp_path / "inbox" / "latest").resolve()
    meta = json.loads((run / "meta.json").read_text())
    assert meta["images_only"] is True and "server" not in meta
    assert {s["kind"] for s in meta["scans"]} == {"image"}
    # imported as the local server's, image targets only
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    c.execute("UPDATE servers SET collector = 'probe' WHERE id = 1")
    c.commit()
    out = importer.import_run(c, run)
    assert out["targets"] == 2 and importer.owned_kinds(c, meta, 1, out["run"]) == ("image",)


def test_scan_script_branches_on_collector():
    """Static: the script asks the app, runs the old collect only for `collector`, only DB + local images for
    `probe`, stops on anything else, and keeps the rescan + sync for both."""
    text = SCRIPT.read_text()
    assert "python -m sentinel server collector redwood-staging" in text
    probe = text.split('if [ "$MODE" = "probe" ] || [ -z "$MODE" ]; then')[1].split('elif [ "$MODE" = "collector" ]; then')[0]
    old = text.split('elif [ "$MODE" = "collector" ]; then')[1].split("else\n")[0]
    assert "--update-db" in probe and "--local-images" in probe and "--projects" not in probe
    assert "--projects /var/www/docker /var/www/utils" in old and "--update-db" not in old
    tail = text.split('fi\n# the servers')[1]
    assert "--rescan-remote" in tail and "python -m sentinel sync" in tail
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0


def _fake_bin(tmp_path, answer: str, rc: int = 0) -> dict:
    """PATH with fake docker/flock/python3 that log their argv; docker answers `server collector`."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "log"
    (bin_ / "docker").write_text(f"#!/bin/sh\necho \"docker $*\" >> {log}\n"
                                 f"case \"$*\" in *'server collector'*) echo {answer}; exit {rc};; esac\n")
    (bin_ / "flock").write_text(f"#!/bin/sh\nwhile [ \"${{1#-}}\" != \"$1\" ]; do case $1 in -E|-w) shift;; esac; shift; done\n"
                                f"shift\nexec \"$@\"\n")
    (bin_ / "python3").write_text(f"#!/bin/sh\necho \"python3 $*\" >> {log}\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    return {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "SENTINEL_APP": str(tmp_path),
            "SENTINEL_RETRY_WAIT": "0"}


def _run_script(tmp_path, answer, rc=0):
    env = _fake_bin(tmp_path, answer, rc)
    (tmp_path / "data").mkdir()
    out = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)
    log = (tmp_path / "log").read_text() if (tmp_path / "log").exists() else ""
    return out, log


def test_scan_script_probe_mode_runs(tmp_path):
    out, log = _run_script(tmp_path, "probe")
    assert out.returncode == 0, out.stderr
    lines = [l for l in log.splitlines() if l.startswith("python3")]
    assert ["--update-db" in lines[0], "--local-images" in lines[1], "--rescan-remote" in lines[2]] == [True] * 3
    assert len(lines) == 3 and "python -m sentinel sync" in log


def test_scan_script_collector_mode_runs(tmp_path):
    out, log = _run_script(tmp_path, "collector")
    assert out.returncode == 0, out.stderr
    lines = [l for l in log.splitlines() if l.startswith("python3")]
    assert "--projects" in lines[0] and "--rescan-remote" in lines[1] and len(lines) == 2


def test_scan_script_app_unreachable_still_rescans_the_others(tmp_path):
    """review M5: the app asked twice; still down = no own scan of this host (neither the old collect nor the
    local images), but the Trivy DB update and the other servers' rescans run, and the script ends non-zero."""
    out, log = _run_script(tmp_path, "", rc=1)
    assert out.returncode != 0 and "this host's own scan skipped" in out.stderr
    assert log.count("server collector") == 2
    lines = [l for l in log.splitlines() if l.startswith("python3")]
    assert len(lines) == 2 and "--update-db" in lines[0] and "--rescan-remote" in lines[1]
    assert "--projects" not in log and "--local-images" not in log


def test_scan_script_unexpected_answer_scans_nothing(tmp_path):
    out, log = _run_script(tmp_path, "maybe")
    assert out.returncode != 0 and "nothing scanned" in out.stderr
    assert "python3" not in log and "sentinel sync" not in log


def test_cli_server_collector(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    env = {**os.environ, "SENTINEL_DB": str(s.db_path)}
    run = lambda slug: subprocess.run([sys.executable, "-m", "sentinel", "server", "collector", slug],  # noqa: E731
                                      cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert run("redwood-staging").stdout == "collector\n"
    servers.use_probe(c, s, 1)
    assert run("redwood-staging").stdout == "probe\n"
    servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    assert run("meridian").stdout == "probe\n"
    assert run("nope").returncode != 0


# ---------------------------------------------------------------- probe 1.6: libraries inside images (plan C5)

def _sbom(comps) -> str:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                       "metadata": {"component": {"type": "container", "name": "shop/php:8.2"}}, "components": comps})


def _lib(i, purl, name, version, path):
    return {"bom-ref": f"lib-{i}", "type": "library", "name": name, "version": version, "purl": purl,
            "properties": [{"name": "sentinel:path", "value": path}]}


def test_remote_scan_runs_sbom_scan_per_image(collect, tmp_path):  # noqa: F811
    from tests.test_remote_scan import HID, HID2, inventory, job
    data = tmp_path / "data"
    unpacked = inventory(data)
    (unpacked / "images" / HID / "app-libs.cdx.json").write_text(
        _sbom([_lib(1, "pkg:npm/lodash@4.17.15", "lodash", "4.17.15", "/app/node_modules/lodash/package.json")]))
    run_dir = collect.remote_scan(data, job(), tmp_path / "cache")
    targets = [trivy_target(collect, c) for c in collect.calls]
    assert ("sbom", f"/scan/images/{HID}/app-libs.cdx.json") in targets
    assert ("sbom", f"/scan/images/{HID2}/app-libs.cdx.json") not in targets      # no SBOM, no scan
    rootfs = next(c for c in collect.calls if c[-1] == f"/scan/images/{HID}")
    assert rootfs[rootfs.index("--skip-files") + 1] == "app-libs.cdx.json"         # read once, by `trivy sbom`
    sbom_cmd = next(c for c in collect.calls if c[-1].endswith(".cdx.json"))
    for flag in ("--skip-db-update", "--offline-scan", "--cap-drop"):
        assert flag in sbom_cmd
    assert sbom_cmd[sbom_cmd.index("--network") + 1] == "none"
    meta = json.loads((run_dir / "meta.json").read_text())
    libs = [s for s in meta["scans"] if s.get("part") == "libs"]
    assert libs == [{"kind": "image", "name": "shop/php:8.2", "file": "image-libs--shop_php_8.2.json", "ok": True,
                     "error": None, "part": "libs"}]
    assert (run_dir / libs[0]["file"]).is_file()


def test_remote_scan_without_sbom_unchanged(collect, tmp_path):  # noqa: F811
    from tests.test_remote_scan import inventory, job
    data = tmp_path / "data"
    inventory(data)
    run_dir = collect.remote_scan(data, job(), tmp_path / "cache")
    assert not any("sbom" in c or "--skip-files" in c for c in collect.calls)
    assert not [s for s in json.loads((run_dir / "meta.json").read_text())["scans"] if s.get("part")]


def test_sbom_lib_paths_from_bom_ref_and_purl(collect, tmp_path):  # noqa: F811
    sbom = tmp_path / "app-libs.cdx.json"
    sbom.write_text(_sbom([_lib(1, "pkg:npm/a@1", "a", "1", "/x/a"), _lib(2, "pkg:npm/b@1", "b", "1", "/x/b")]))
    report = {"Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "a", "PkgIdentifier": {"BOMRef": "lib-1"}},
        {"VulnerabilityID": "CVE-2", "PkgName": "b", "PkgIdentifier": {"PURL": "pkg:npm/b@1"}},
        {"VulnerabilityID": "CVE-3", "PkgName": "c", "PkgIdentifier": {"PURL": "pkg:npm/c@1"}}]}]}
    out = collect.lib_paths(subprocess.CompletedProcess([], 0, json.dumps(report), ""), sbom)
    vs = json.loads(out.stdout)["Results"][0]["Vulnerabilities"]
    assert [v.get("PkgPath") for v in vs] == ["/x/a", "/x/b", None]
    bad = subprocess.CompletedProcess([], 0, "not json", "")
    assert collect.lib_paths(bad, sbom) is bad
    sbom.write_text("[1,")
    ok = subprocess.CompletedProcess([], 0, json.dumps(report), "")
    assert collect.lib_paths(ok, sbom) is ok


def test_trivy_sbom_matches_known_cves(tmp_path):
    """The real Trivy (aquasec/trivy:0.76.2) over an SBOM like the probe's: each known-vulnerable library gets
    at least one CVE. Needs docker and a Trivy DB (SENTINEL_TRIVY_CACHE or /var/cache/sentinel-trivy)."""
    import shutil
    import tempfile

    import pytest

    from tests.test_remote_scan import _load
    real = _load()
    cache = Path(os.environ.get("SENTINEL_TRIVY_CACHE", "/var/cache/sentinel-trivy"))
    if shutil.which("docker") is None or not (cache / "db" / "trivy.db").is_file():
        pytest.skip("needs docker and a Trivy DB")
    if subprocess.run(["docker", "image", "inspect", real.TRIVY_IMAGE], capture_output=True).returncode != 0:
        pytest.skip(f"needs {real.TRIVY_IMAGE}")
    # the docker daemon must see the dir: a private /tmp (sandboxes) can point this elsewhere
    d = Path(tempfile.mkdtemp(dir=os.environ.get("SENTINEL_TEST_DOCKER_TMP") or tmp_path))
    try:
        libs = {"django": ("pkg:pypi/django@3.2.0", "3.2.0"), "lodash": ("pkg:npm/lodash@4.17.15", "4.17.15"),
                "guzzlehttp/guzzle": ("pkg:composer/guzzlehttp/guzzle@7.4.0", "7.4.0"),
                "org.apache.logging.log4j:log4j-core": (
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.14.1")}
        (d / "app-libs.cdx.json").write_text(_sbom([_lib(i, p, n, v, f"/app/{i}") for i, (n, (p, v))
                                                     in enumerate(libs.items(), 1)]))
        os.chmod(d, 0o755)
        os.chmod(d / "app-libs.cdx.json", 0o644)
        res = real.trivy(cache, [f"{d}:/scan:ro"], ["sbom", *real.REMOTE_COMMON, "/scan/app-libs.cdx.json"],
                         timeout=600, sandbox=True)
        assert res.returncode == 0, res.stderr[-500:]
        res = real.lib_paths(res, d / "app-libs.cdx.json")
        vulns = [v for r in json.loads(res.stdout).get("Results") or [] for v in r.get("Vulnerabilities") or []]
        for name in libs:
            mine = [v for v in vulns if v["PkgName"] == name]
            assert any(v["VulnerabilityID"].startswith("CVE-") for v in mine), name
            assert {v.get("PkgPath") for v in mine} == {f"/app/{list(libs).index(name) + 1}"}
    finally:
        shutil.rmtree(d, ignore_errors=True)
