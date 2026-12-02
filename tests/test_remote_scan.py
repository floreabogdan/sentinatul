"""Remote scan: Trivy over a probe's unpacked inventory (collector/sentinel-collect.py --remote / --rescan-remote).
Trivy is faked: `run` records every command and answers with a canned report."""
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

from sentinel import importer, insights
from tests.test_sentinel import conn, vuln  # noqa: F401 (fixture)

ROOT = Path(__file__).resolve().parent.parent
HID = "ab" * 32
HID2 = "cd" * 32
STAMP = "20261124T090000Z"


def _load():
    spec = importlib.util.spec_from_file_location("sentinel_collect_remote", ROOT / "collector" / "sentinel-collect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def collect(monkeypatch):
    mod = _load()
    calls = []

    def fake_run(cmd, timeout=1800):
        calls.append(cmd)
        report = {"Metadata": {"OS": {"Family": "debian", "Name": "12.8"}},
                  "Results": [{"Target": cmd[-1], "Vulnerabilities": [vuln(f"CVE-{len(calls)}", pkg=cmd[-1])]}]}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(report), "")

    monkeypatch.setattr(mod, "run", fake_run)
    monkeypatch.setattr(mod, "kernel_report", lambda kern, os_id, os_ver: {
        "Results": [{"Vulnerabilities": [vuln("CVE-K", pkg=kern["package"], installed=kern["version"])]}]})
    mod.calls = calls
    return mod


def trivy_target(collect, cmd):
    """(subcommand, path) of a Trivy command line."""
    return cmd[cmd.index(collect.TRIVY_IMAGE) + 1], cmd[-1]


def facts(slug="meridian"):
    return {
        "server": slug, "kind": "inventory",
        "identity": {"version": "1", "hostname": "meridian-web1", "collected_at": "2026-11-24T09:00:00+00:00",
                     "os_release": {"ID": "debian", "VERSION_ID": "12"}},
        "host": {"os_release": {"ID": "debian", "VERSION_ID": "12", "PRETTY_NAME": "Debian GNU/Linux 12 (bookworm)"},
                 "debian_version": "12.8",
                 "kernel": {"release": "6.1.0-28-amd64", "package": "linux-image-6.1.0-28-amd64",
                            "version": "6.1.119-1", "installed": [], "reboot_required": False},
                 "ssh_ports": [22], "listeners": [{"addr": "0.0.0.0", "port": 443, "public": True}],
                 "services": {"nginx": "nginx/1.22.1"}, "vhosts": [{"server_name": "shop.example"}],
                 "addresses": []},
        "docker": {"available": True, "compose_files": [], "containers": [
            {"name": "shop-php-1", "image": "shop/php:8.2", "status": "Up", "ports": "", "project": "shop",
             "workdir": "/srv/www/shop", "image_id": f"sha256:{HID}", "networks": ["shop_default"],
             "virtual_host": "shop.example"}]},
        "projects": [{"name": "shop", "path": "/srv/www/shop", "owner": "www",
                      "lockfiles": ["composer.lock", "app/package-lock.json", "big/yarn.lock"],
                      "too_large": ["big/yarn.lock"], "magento": "magento/product-community-edition 2.4.7"}],
        "images": {HID: {"image": "shop/php:8.2", "files": ["var/lib/dpkg/status"]},
                   HID2: {"image": None, "files": ["etc/os-release"]}},
    }


def inventory(data: Path, slug="meridian", stamp=STAMP, f=None) -> Path:
    d = data / "probe" / slug / stamp
    (d / "host" / "var" / "lib" / "dpkg").mkdir(parents=True)
    (d / "host" / "facts.json").write_text(json.dumps(f or facts(slug)))
    (d / "host" / "var" / "lib" / "dpkg" / "status").write_text("Package: openssl\n")
    (d / "host" / "etc").mkdir()
    (d / "host" / "etc" / "os-release").write_text("ID=debian\nVERSION_ID=12\n")
    for hid in (HID, HID2):
        (d / "images" / hid / "etc").mkdir(parents=True)
        (d / "images" / hid / "etc" / "os-release").write_text("ID=debian\n")
    (d / "projects" / "shop" / "app").mkdir(parents=True)
    (d / "projects" / "shop" / "composer.lock").write_text("{}")
    (d / "projects" / "shop" / "app" / "package-lock.json").write_text("{}")
    return d


def job(slug="meridian", stamp=STAMP):
    return {"server": slug, "unpacked": f"probe/{slug}/{stamp}", "collected_at": "2026-11-24T09:00:00+00:00"}


def test_remote_scan_commands(collect, tmp_path):
    data = tmp_path / "data"
    unpacked = inventory(data)
    out = collect.remote_scan(data, job(), tmp_path / "cache")
    trivy_calls = [c for c in collect.calls if "docker" in c]
    assert trivy_calls == collect.calls            # the kernel goes to OSV, not through `run`
    for cmd in trivy_calls:
        assert cmd[cmd.index("--network") + 1] == "none"
        for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan"):
            assert flag in cmd
        assert cmd[cmd.index("--cache-backend") + 1] == "memory"
        assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
        assert cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"
        assert cmd.index("--cap-drop") < cmd.index(collect.TRIVY_IMAGE)      # docker's flags, not Trivy's
        mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
        assert mounts == [f"{(tmp_path / 'cache').resolve()}:/root/.cache/trivy:ro", f"{unpacked.resolve()}:/scan:ro"]
        assert not any("docker.sock" in a or "--privileged" in a for a in cmd)
    assert not (tmp_path / "cache").exists()        # never created nor written by a remote scan
    assert sorted(trivy_target(collect, c) for c in trivy_calls) == sorted([
        ("rootfs", "/scan/host"), ("rootfs", f"/scan/images/{HID}"), ("rootfs", f"/scan/images/{HID2}"),
        ("fs", "/scan/projects/shop/composer.lock"), ("fs", "/scan/projects/shop/app/package-lock.json")])
    # big/yarn.lock was too large to ship: listed in the project, not scanned
    assert out.parent == data / "inbox" / "meridian" and (data / "inbox" / "meridian" / "latest").resolve() == out


def test_remote_meta_shape_imports(collect, conn, tmp_path):
    conn.execute("INSERT INTO servers(id, slug, name) VALUES(2, 'meridian', 'meridian')")
    conn.commit()
    insights._cache.clear()
    data = tmp_path / "data"
    inventory(data)
    out = collect.remote_scan(data, job(), tmp_path / "cache")
    meta = json.loads((out / "meta.json").read_text())
    assert meta["schema"] == 3 and meta["server"] == "meridian" and meta["hostname"] == "meridian-web1"
    assert meta["os"] == "Debian GNU/Linux 12 (bookworm)" and meta["kernel"] == "6.1.0-28-amd64"
    assert meta["collected_at"] == "2026-11-24T09:00:00+00:00" and meta["ssh_ports"] == [22]
    assert meta["vhosts"] == [{"server_name": "shop.example"}] and meta["services"] == {"nginx": "nginx/1.22.1"}
    assert meta["containers"][0]["name"] == "shop-php-1"
    assert meta["projects"] == [{"name": "shop", "path": "/srv/www/shop",
                                 "lockfiles": ["/srv/www/shop/composer.lock", "/srv/www/shop/app/package-lock.json",
                                               "/srv/www/shop/big/yarn.lock"],
                                 "magento": "magento/product-community-edition 2.4.7"}]
    scans = {(s["kind"], s["name"]): s for s in meta["scans"]}
    assert set(scans) == {("host", "meridian-web1"), ("kernel", "6.1.0-28-amd64"), ("image", "shop/php:8.2"),
                          ("image", f"sha256:{HID2[:12]}"), ("lockfile", "shop/composer.lock"),
                          ("lockfile", "shop/app/package-lock.json")}
    assert scans[("lockfile", "shop/composer.lock")]["path"] == "/srv/www/shop/composer.lock"
    assert scans[("lockfile", "shop/composer.lock")]["project"] == "shop"
    assert all(s["ok"] for s in meta["scans"])

    res = importer.import_run(conn, out)
    assert res["run"] == f"meridian/{out.name}" and res["targets"] == 6
    snap = insights.snapshot(conn, 2)
    shop = next(a for a in snap.areas if a["name"] == "shop")
    assert shop["path"] == "/srv/www/shop" and shop["vhosts"] == ["shop.example"]
    assert [c["name"] for c in shop["containers"]] == ["shop-php-1"] and shop["containers"][0]["tid"]
    assert sorted(l["name"] for l in shop["lockfiles"]) == ["shop/app/package-lock.json", "shop/composer.lock"]
    assert conn.execute("SELECT COUNT(*) FROM targets WHERE server_id = 1").fetchone()[0] == 0


@pytest.mark.parametrize("unpacked", ["../../etc", f"probe/birch/{STAMP}", "probe/meridian", "probe/meridian/missing",
                                      f"/{STAMP}"])
def test_job_outside_probe_dir_refused(collect, tmp_path, unpacked):
    data = tmp_path / "data"
    inventory(data)
    inventory(data, "birch")
    with pytest.raises(ValueError):
        collect.remote_scan(data, {**job(), "unpacked": unpacked}, tmp_path / "cache")
    assert not (data / "inbox").exists() and collect.calls == []


@pytest.mark.parametrize("server", ["..", "", "a/b", None])
def test_bad_server_slug_refused(collect, tmp_path, server):
    data = tmp_path / "data"
    inventory(data)
    with pytest.raises(ValueError):
        collect.remote_scan(data, {**job(), "server": server}, tmp_path / "cache")
    assert not (data / "inbox").exists()


def test_facts_of_another_server_refused(collect, tmp_path):
    data = tmp_path / "data"
    inventory(data, f=facts("birch"))
    with pytest.raises(ValueError, match="birch"):
        collect.remote_scan(data, job(), tmp_path / "cache")
    assert not (data / "inbox").exists()


def test_lockfile_escaping_the_inventory_is_skipped(collect, tmp_path):
    data = tmp_path / "data"
    f = facts()
    f["projects"][0]["lockfiles"] = ["../../host/var/lib/dpkg/status", "composer.lock"]
    inventory(data, f=f)
    collect.remote_scan(data, job(), tmp_path / "cache")
    assert [p for sub, p in map(lambda c: trivy_target(collect, c), collect.calls) if sub == "fs"] == \
        ["/scan/projects/shop/composer.lock"]


def test_cli_remote_queue(collect, tmp_path, monkeypatch):
    data = tmp_path / "data"
    inventory(data)
    queue = data / "scan-queue"
    queue.mkdir()
    (queue / f"meridian-{STAMP}.json").write_text(json.dumps(job()))
    (queue / "evil-20261124T080000Z.json").write_text(json.dumps({**job(), "unpacked": "../../etc"}))
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--remote", str(data), "--cache", str(tmp_path / "c")])
    assert collect.main() == 1
    assert sorted(p.name for p in queue.iterdir()) == ["evil-20261124T080000Z.json.failed"]
    assert len(list((data / "inbox" / "meridian").glob("*T*Z"))) == 1


def test_cli_remote_empty_queue(collect, tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--remote", str(tmp_path), "--cache", str(tmp_path / "c")])
    assert collect.main() == 0 and collect.calls == []


def test_cli_rescan_remote_takes_newest_inventory(collect, tmp_path, monkeypatch):
    data = tmp_path / "data"
    inventory(data, stamp="20261120T090000Z")
    newest = inventory(data, stamp="20261123T090000Z")
    audit_only = data / "probe" / "meridian" / "20261124T090000Z" / "host"     # an audit bundle: no inventory
    audit_only.mkdir(parents=True)
    (audit_only / "facts.json").write_text(json.dumps(facts()))
    (data / "probe" / "birch").mkdir()                                     # nothing uploaded yet
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--rescan-remote", str(data), "--cache", str(tmp_path / "c")])
    assert collect.main() == 0
    mounts = {c[i + 1] for c in collect.calls for i, a in enumerate(c) if a == "-v" and c[i + 1].endswith(":/scan:ro")}
    assert mounts == {f"{newest.resolve()}:/scan:ro"}
    assert len(list((data / "inbox" / "meridian").glob("*T*Z"))) == 1


def test_prune_keeps_newest(collect, tmp_path):
    data = tmp_path / "data"
    inventory(data)
    base = data / "inbox" / "meridian"
    for i in range(3):
        (base / f"2026112{i}T000000Z").mkdir(parents=True)
    out = collect.remote_scan(data, job(), tmp_path / "cache", keep=2)
    assert sorted(p.name for p in base.glob("*T*Z")) == ["20261122T000000Z", out.name]


def test_local_trivy_command_unchanged(collect, tmp_path):
    collect.trivy(tmp_path, ["/a:/b:ro"], ["rootfs", "/host"])
    assert collect.calls == [["nice", "-n", "15", "docker", "run", "--rm", "-v", f"{tmp_path}:/root/.cache/trivy",
                              "-v", "/a:/b:ro", collect.TRIVY_IMAGE, "rootfs", "/host"]]


def test_failed_trivy_scan_is_recorded_not_written(collect, tmp_path, monkeypatch):
    data = tmp_path / "data"
    inventory(data)
    ok_run = collect.run

    def run(cmd, timeout=1800):
        if cmd[-1] == f"/scan/images/{HID2}":
            collect.calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "FATAL unable to analyze rootfs")
        return ok_run(cmd, timeout)

    monkeypatch.setattr(collect, "run", run)
    out = collect.remote_scan(data, job(), tmp_path / "cache")
    meta = json.loads((out / "meta.json").read_text())
    bad = [s for s in meta["scans"] if not s["ok"]]
    assert bad == [{"kind": "image", "name": f"sha256:{HID2}"[:19], "file": None, "ok": False,
                    "error": "FATAL unable to analyze rootfs"}]
    assert not (out / f"image--{collect.slug(bad[0]['name'])}.json").exists()
    assert len(meta["scans"]) == 6 and (out / "host.json").exists()


def test_trivy_timeout_removes_the_container(collect, tmp_path, monkeypatch):
    data = tmp_path / "data"
    inventory(data)
    ok_run = collect.run

    def run(cmd, timeout=1800):
        if cmd[-1] == "/scan/host":
            collect.calls.append(cmd)
            raise subprocess.TimeoutExpired(cmd, timeout)
        return ok_run(cmd, timeout)

    monkeypatch.setattr(collect, "run", run)
    out = collect.remote_scan(data, job(), tmp_path / "cache")
    hung = next(c for c in collect.calls if c[-1] == "/scan/host")
    name = hung[hung.index("--name") + 1]
    assert ["docker", "rm", "-f", name] in collect.calls
    host = next(s for s in json.loads((out / "meta.json").read_text())["scans"] if s["kind"] == "host")
    assert host["ok"] is False and "timeout" in host["error"] and not (out / "host.json").exists()
    assert sum(s["ok"] for s in json.loads((out / "meta.json").read_text())["scans"]) == 5    # the rest went on


def test_symlinked_image_dir_is_skipped(collect, tmp_path):
    data = tmp_path / "data"
    d = inventory(data)
    (d / "images" / ("ef" * 32)).symlink_to(d / "host")
    collect.remote_scan(data, job(), tmp_path / "cache")
    assert sorted(p for sub, p in map(lambda c: trivy_target(collect, c), collect.calls) if sub == "rootfs") == \
        sorted(["/scan/host", f"/scan/images/{HID}", f"/scan/images/{HID2}"])


def test_queue_job_is_claimed_before_the_scan(collect, tmp_path, monkeypatch):
    """A scan that hangs or dies leaves *.json.running, not *.json: the path unit does not refire on it."""
    data = tmp_path / "data"
    queue = data / "scan-queue"
    queue.mkdir(parents=True)
    (queue / "meridian-1.json").write_text(json.dumps(job()))
    seen = []

    def scan(data_, job_, cache, keep):
        seen.append(sorted(p.name for p in queue.iterdir()))
        raise KeyboardInterrupt                      # killed mid-scan (stop, timeout of the unit)

    monkeypatch.setattr(collect, "remote_scan", scan)
    with pytest.raises(KeyboardInterrupt):
        collect.scan_queue(data, tmp_path / "c", 14)
    assert seen == [["meridian-1.json.running"]]
    assert sorted(p.name for p in queue.iterdir()) == ["meridian-1.json.running"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the read-only queue dir (CI step containers run as root)")
def test_queue_job_that_cannot_be_claimed_is_left_and_reported(collect, tmp_path):
    data = tmp_path / "data"
    inventory(data)
    queue = data / "scan-queue"
    queue.mkdir()
    (queue / "meridian-1.json").write_text(json.dumps(job()))
    queue.chmod(0o555)
    try:
        assert collect.scan_queue(data, tmp_path / "c", 14) == 1
    finally:
        queue.chmod(0o755)
    assert collect.calls == [] and [p.name for p in queue.iterdir()] == ["meridian-1.json"]


def test_local_run_still_written(collect, tmp_path, monkeypatch):
    """The local collector (redwood-staging) after the record() extraction: same files, schema 2, no sandbox."""
    for fn, val in (("containers", []), ("listeners", []), ("ssh_ports", [22]),
                    ("kernel_info", {"release": "6.1", "package": None, "version": None})):
        monkeypatch.setattr(collect, fn, lambda val=val: val)
    proj = tmp_path / "projects" / "shop"
    proj.mkdir(parents=True)
    (proj / "composer.lock").write_text("{}")
    monkeypatch.setattr("sys.argv", ["sentinel-collect", "--out", str(tmp_path / "inbox"), "--cache",
                                     str(tmp_path / "cache"), "--projects", str(tmp_path / "projects"), "--skip-images"])
    assert collect.main() == 0
    run_dir = (tmp_path / "inbox" / "latest").resolve()
    meta = json.loads((run_dir / "meta.json").read_text())
    assert meta["schema"] == 2 and [s["kind"] for s in meta["scans"]] == ["host", "lockfile"]
    assert (run_dir / "host.json").exists() and (run_dir / "lock--shop--composer.lock.json").exists()
    assert all("--network" not in c and "--cap-drop" not in c and not any(a.endswith("trivy:ro") for a in c)
               for c in collect.calls)


def test_slug_latest_refused_even_with_an_inventory(collect, tmp_path):
    """inbox/latest is the local run's symlink: a server called `latest` would write through it."""
    data = tmp_path / "data"
    inventory(data, "latest")
    with pytest.raises(ValueError):
        collect.remote_scan(data, job("latest"), tmp_path / "cache")
    assert not (data / "inbox").exists() and collect.calls == []


def test_stale_running_jobs_are_marked_failed(collect, tmp_path):
    import os
    import time
    data = tmp_path / "data"
    queue = data / "scan-queue"
    queue.mkdir(parents=True)
    old, fresh = queue / "meridian-1.json.running", queue / "meridian-2.json.running"
    old.write_text("{}")
    fresh.write_text("{}")
    t = time.time() - collect.STALE_RUNNING - 60
    os.utime(old, (t, t))
    assert collect.scan_queue(data, tmp_path / "c", 14) == 0
    assert sorted(p.name for p in queue.iterdir()) == ["meridian-1.json.failed", "meridian-2.json.running"]


def test_claim_refreshes_mtime(collect, tmp_path, monkeypatch):
    import os
    data = tmp_path / "data"
    queue = data / "scan-queue"
    queue.mkdir(parents=True)
    j = queue / "meridian-1.json"
    j.write_text(json.dumps(job()))
    os.utime(j, (1, 1))                     # queued long ago
    ages = []
    monkeypatch.setattr(collect, "remote_scan",
                        lambda *a: ages.append((queue / "meridian-1.json.running").stat().st_mtime) or None)
    collect.scan_queue(data, tmp_path / "c", 14)
    assert ages and ages[0] > 1000
