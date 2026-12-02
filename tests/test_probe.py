"""The single-file probe (probe/sentinel-probe.py, built by probe/build.py from collector/sentinel-audit.py)."""
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import pytest

from tests import probeload
# these build trees that must be owned by someone other than root; under root every tmp file is root's
NOT_ROOT = pytest.mark.skipif(os.geteuid() == 0, reason="needs a non-root user: the test trees must not be owned by root")

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "probe"
PROBE = ROOT / "probe" / "sentinel-probe.py"


def _load(path: Path, name: str):
    return probeload.load(path, name)


@pytest.fixture(scope="module")
def probe():
    return _load(PROBE, "sentinel_probe")


@pytest.fixture
def cfg():
    c = json.loads((FIX / "config.json").read_text())
    c["project_roots"] = [str(FIX / "projects")]
    return c


def test_build_is_current():
    r = subprocess.run([sys.executable, str(ROOT / "probe" / "build.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_build_check_detects_a_stale_file(tmp_path):
    stale = tmp_path / "sentinel-probe.py"
    stale.write_bytes(PROBE.read_bytes() + b"\n# edited by hand\n")
    r = subprocess.run([sys.executable, str(ROOT / "probe" / "build.py"), "--check", "--out", str(stale)],
                       capture_output=True, text=True)
    assert r.returncode == 1


def test_build_refuses_a_name_defined_twice():
    spec = importlib.util.spec_from_file_location("probe_build", ROOT / "probe" / "build.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    assert b.clashes("def a(x): pass\nclass B: pass\ndef a(): pass\n") == ["a"]
    assert b.clashes(probeload.legacy_source()) == []


def test_shared_constants_match_collector(probe):
    collect = _load(ROOT / "collector" / "sentinel-collect.py", "sentinel_collect")
    audit = _load(ROOT / "collector" / "sentinel-audit.py", "audit_for_probe")
    assert probe.LOCKFILES == collect.LOCKFILES
    assert probe.PRUNE == collect.PRUNE
    assert probe.MAX_DEPTH == collect.MAX_DEPTH
    assert probe.SCHEMA == audit.SCHEMA and probe.KEY_TYPES == audit.KEY_TYPES
    assert probe.PROBE_VERSION == "2.0.4"


def test_compose_rule_is_the_dashboard_rule(probe):
    from sentinel import hostaudit
    cases = [{"mode": "0666"}, {"mode": "0644", "world_writable": True}, {"mode": "0664", "group": "docker"},
             {"mode": "0664", "group": "www"}, {"mode": "0664", "group": "www", "group_members": ["root", "dev"]},
             {"mode": "0664", "group": "www", "group_members": ["marco"]}, {"mode": "bad"}, {"mode": "0640"}]
    for c in cases:
        assert probe.writable_by_others(c, ["dev"]) == hostaudit.writable_by_others(c, ["dev"]), c


def test_safe_read_never_follows_symlinks(probe, tmp_path):
    (tmp_path / "secret").write_text("root only")
    root = tmp_path / "proj"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "composer.lock").write_text("{}")
    (root / "link.lock").symlink_to(tmp_path / "secret")
    (root / "linkdir").symlink_to(tmp_path)
    os.mkfifo(root / "fifo")
    assert probe.safe_read(str(root), "sub/composer.lock") == b"{}"
    assert probe.safe_read(str(root), "link.lock") is None
    assert probe.safe_read(str(root), "linkdir/secret") is None
    assert probe.safe_read(str(root), "fifo") is None
    assert probe.safe_read(str(root), "../secret") is None
    assert probe.safe_read(str(root), "/etc/passwd") is None
    assert probe.safe_read(str(root), "sub") is None
    assert probe.safe_read(str(root), "sub/composer.lock", limit=1) is None


def test_walk_projects_skips_symlinks_and_prunes(probe, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "composer.lock").write_text("{}")
    roots = tmp_path / "docker"
    shop = roots / "shop"
    for d in ("node_modules/x", "vendor", "a/b/c/d/e", "app", ".composer-global"):
        (shop / d).mkdir(parents=True)
    (shop / "composer.lock").write_text(json.dumps(
        {"packages": [{"name": "magento/product-community-edition", "version": "2.4.7"}]}))
    (shop / "node_modules" / "x" / "package-lock.json").write_text("{}")
    (shop / "vendor" / "composer.lock").write_text("{}")
    (shop / "a" / "b" / "c" / "d" / "e" / "yarn.lock").write_text("")  # depth 5: pruned
    (shop / "a" / "b" / "c" / "d" / "yarn.lock").write_text("")        # depth 4: found (as sentinel-collect)
    (shop / ".composer-global" / "composer.lock").write_text("{}")
    (shop / "app" / "out").symlink_to(outside)
    (shop / "app" / "package-lock.json").symlink_to(outside / "composer.lock")
    (roots / "linked").symlink_to(outside)
    extra = tmp_path / "elsewhere" / "api"
    extra.mkdir(parents=True)
    (extra / "go.sum").write_text("")
    got = probe.walk_projects([str(roots)], [str(extra), str(shop), str(outside / "nope")])
    by = {p["name"]: p for p in got}
    assert set(by) == {"shop", "api"}
    assert by["shop"]["lockfiles"] == ["a/b/c/d/yarn.lock", "composer.lock"]
    assert by["shop"]["magento"] == "magento/product-community-edition 2.4.7"
    assert by["shop"]["path"] == str(shop) and by["shop"]["owner"]
    assert by["api"]["lockfiles"] == ["go.sum"]


def _secret_tree(tmp_path):
    secret = tmp_path / "secret"
    (secret / "shop").mkdir(parents=True)
    (secret / "shop" / "composer.lock").write_text("SECRET")
    (secret / "composer.lock").write_text("SECRET")
    return secret


@NOT_ROOT
def test_open_dir_refuses_a_symlink_at_any_component(probe, tmp_path):
    secret = _secret_tree(tmp_path)
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "link").symlink_to(secret)            # user-owned symlink in the middle
    assert probe.safe_read(str(secret), "composer.lock") == b"SECRET"
    assert probe.safe_read(str(tmp_path / "home" / "link"), "composer.lock") is None
    assert probe.safe_read(str(tmp_path / "home" / "link" / "shop"), "composer.lock") is None
    with pytest.raises(OSError):
        probe.open_dir(str(tmp_path / "home" / "link" / "shop"))
    with pytest.raises(OSError):
        probe.open_dir(str(tmp_path / "home" / ".." / "home"))
    lib = Path("/lib")                                          # merged-usr: root-owned /lib -> usr/lib
    if lib.is_symlink() and lib.lstat().st_uid == 0:
        fd = probe.open_dir("/lib")
        try:
            assert os.path.samestat(os.fstat(fd), os.stat("/lib"))
        finally:
            os.close(fd)


@NOT_ROOT
def test_open_dir_through_a_search_only_parent(probe, tmp_path):
    """cPanel: /home is drwx--x--x, a plain user still reaches its own home (fernhill, maplewood: no projects)."""
    home = tmp_path / "home"
    shop = home / "shop" / "public_html"
    shop.mkdir(parents=True)
    (shop / "composer.lock").write_bytes(b"LOCK")
    home.chmod(0o111)
    try:
        fd = probe.open_dir(str(home / "shop"))
        os.close(fd)
        assert probe.safe_read(str(shop), "composer.lock") == b"LOCK"
        assert [p["name"] for p in probe.walk_projects([str(home / "shop")])] == ["public_html"]
        with pytest.raises(PermissionError):
            probe.open_dir(str(home))                            # the directory asked for still needs read
    finally:
        home.chmod(0o755)


@NOT_ROOT
def test_walk_projects_refuses_symlinked_roots_and_parents(probe, tmp_path):
    secret = _secret_tree(tmp_path)
    (tmp_path / "www").symlink_to(secret)                       # symlinked root
    (tmp_path / "parent").symlink_to(tmp_path)                  # symlinked parent of a real root
    real = tmp_path / "real"
    (real / "app").mkdir(parents=True)
    (real / "app" / "composer.lock").write_text("{}")
    assert probe.walk_projects([str(tmp_path / "www")]) == []
    assert probe.walk_projects([str(tmp_path / "parent" / "real")]) == []
    assert probe.walk_projects([], [str(tmp_path / "parent" / "secret" / "shop")]) == []
    assert [p["name"] for p in probe.walk_projects([str(real)])] == ["app"]


def test_a_root_that_is_a_project_is_one_project(probe, tmp_path):
    """oakdale: project_roots held the shop itself, so app/, vendor/, pub/ ... came out as projects."""
    shop = tmp_path / "www"
    for d in ("app", "vendor/x/y", "pub", "bin"):
        (shop / d).mkdir(parents=True)
    (shop / "composer.json").write_text("{}")
    (shop / "composer.lock").write_text("{}")
    (shop / "vendor" / "x" / "y" / "composer.lock").write_text("{}")
    got = probe.walk_projects([str(shop)])
    assert [(p["name"], p["path"], p["lockfiles"]) for p in got] == [("www", str(shop), ["composer.lock"])]
    magento = tmp_path / "m2"
    (magento / "bin").mkdir(parents=True)
    (magento / "app").mkdir()
    (magento / "bin" / "magento").write_text("#!/usr/bin/env php")
    assert [p["name"] for p in probe.walk_projects([str(magento)])] == ["m2"]
    wp = tmp_path / "html"
    (wp / "wp-content").mkdir(parents=True)
    (wp / "wp-config.php").write_text("<?php")
    assert [p["name"] for p in probe.walk_projects([str(wp)])] == ["html"]
    # a directory of projects stays one: a stray JS lockfile or a lone composer.lock at its top changes nothing
    many = tmp_path / "docker"
    (many / "a").mkdir(parents=True)
    (many / "b").mkdir()
    for f in ("package.json", "yarn.lock", "composer.lock"):
        (many / f).write_text("{}")
    assert [p["name"] for p in probe.walk_projects([str(many)])] == ["a", "b"]


def test_walk_projects_reads_through_the_walked_fd_when_a_dir_is_swapped(probe, tmp_path, monkeypatch):
    secret = _secret_tree(tmp_path)
    roots = tmp_path / "docker"
    (roots / "shop").mkdir(parents=True)
    (roots / "shop" / "composer.lock").write_text("{}")
    orig = probe.find_lockfiles

    def swap(fd):                    # the project dir is replaced by a symlink after it was listed
        found = orig(fd)
        (roots / "shop").rename(roots / "shop.old")
        (roots / "shop").symlink_to(secret)
        return found
    monkeypatch.setattr(probe, "find_lockfiles", swap)
    got = []
    projects = probe.walk_projects([str(roots)], None, lambda name, rel, data: got.append((name, rel, data)))
    assert got == [("shop", "composer.lock", b"{}")]
    assert projects[0]["lockfiles"] == ["composer.lock"]


def test_ssh_keys_never_follow_a_symlinked_ssh_dir(tmp_path):
    audit = _load(ROOT / "collector" / "sentinel-audit.py", "audit_for_keys")
    secret = tmp_path / "rootssh"
    secret.mkdir()
    (secret / "authorized_keys").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@x\n")
    ok, evil, nossh, filessh = tmp_path / "ok", tmp_path / "evil", tmp_path / "nossh", tmp_path / "filessh"
    filessh.mkdir()
    (filessh / ".ssh").write_text("not a dir")                  # as before: nothing, no false "bad key"
    (ok / ".ssh").mkdir(parents=True)
    shutil.copy(secret / "authorized_keys", ok / ".ssh" / "authorized_keys")
    evil.mkdir()
    (evil / ".ssh").symlink_to(secret)
    nossh.mkdir()
    keys = audit.ssh_keys([{"name": "ok", "home": str(ok)}, {"name": "evil", "home": str(evil)},
                           {"name": "nossh", "home": str(nossh)}, {"name": "filessh", "home": str(filessh)},
                           {"name": "gone", "home": str(tmp_path / "gone")}])
    by = {}
    for k in keys:
        by.setdefault(k["user"], []).append(k)
    assert set(by) == {"ok", "evil"}
    assert by["ok"][0]["file"] == str(ok / ".ssh" / "authorized_keys") and by["ok"][0]["line"] == 1
    assert by["ok"][0]["comment"] == "root@x" and "problem" not in by["ok"][0]
    assert by["evil"] == [{"user": "evil", "file": str(evil / ".ssh"), "mtime": by["evil"][0]["mtime"],
                           "problem": ".ssh is a symlink, not followed"}]


@NOT_ROOT
def test_trusted_link_needs_a_root_dir_nobody_else_can_write(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())         # tmp dirs stand in for root-owned ones
    secret = _secret_tree(tmp_path)
    admin = tmp_path / "admin"
    admin.mkdir(mode=0o755)
    (admin / "www").symlink_to(secret)
    assert probe.safe_read(str(admin / "www"), "composer.lock") == b"SECRET"     # 0755 parent: followed
    admin.chmod(0o775)                                                           # group-writable: refused
    assert probe.safe_read(str(admin / "www"), "composer.lock") is None
    admin.chmod(0o1777)                                                          # sticky: link can't be swapped
    assert probe.safe_read(str(admin / "www"), "composer.lock") == b"SECRET"
    admin.chmod(0o755)
    monkeypatch.setattr(probe, "ROOT_UID", 0)                                    # link not owned by root
    assert probe.safe_read(str(admin / "www"), "composer.lock") is None


def test_read_conf_reads_link_targets_without_following_user_symlinks(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    avail, enabled, user = tmp_path / "available", tmp_path / "enabled", tmp_path / "userdir"
    for d in (avail, enabled, user):
        d.mkdir(mode=0o755)
    (avail / "a.conf").write_text("server { server_name a.ro; }")
    (enabled / "a.conf").symlink_to(avail / "a.conf")
    assert probe._read_conf(str(enabled / "a.conf")) == "server { server_name a.ro; }"
    os.mkfifo(avail / "fifo.conf")
    (enabled / "fifo.conf").symlink_to(avail / "fifo.conf")
    assert probe._read_conf(str(enabled / "fifo.conf")) is None                   # no hang
    user.chmod(0o777)
    (user / "shop.conf").symlink_to(tmp_path / "available" / "a.conf")           # user swapped the target
    (enabled / "shop.conf").symlink_to(user / "shop.conf")
    assert probe._read_conf(str(enabled / "shop.conf")) is None
    (user / "sub").symlink_to(avail)                                             # user symlink mid-path
    (enabled / "sub.conf").symlink_to(user / "sub" / "a.conf")
    assert probe._read_conf(str(enabled / "sub.conf")) is None


def test_walk_projects_audit_reads_only_composer_and_lists_oversize(probe, tmp_path, monkeypatch):
    shop = tmp_path / "docker" / "shop"
    shop.mkdir(parents=True)
    (shop / "composer.lock").write_text(json.dumps(
        {"packages": [{"name": "magento/product-community-edition", "version": "2.4.7"}]}))
    (shop / "package-lock.json").write_text("{}")
    (shop / "yarn.lock").write_text("x" * 200)
    monkeypatch.setattr(probe, "LOCK_LIMIT", 150)
    reads, orig = [], probe.read_at
    monkeypatch.setattr(probe, "read_at", lambda fd, rel, limit=150: reads.append(rel) or orig(fd, rel, limit))
    p = probe.walk_projects([str(tmp_path / "docker")])[0]
    assert reads == ["composer.lock"]
    assert p["lockfiles"] == ["composer.lock", "package-lock.json", "yarn.lock"] and p["too_large"] == ["yarn.lock"]
    assert p["magento"] == "magento/product-community-edition 2.4.7"
    got = []
    p = probe.walk_projects([str(tmp_path / "docker")], None, lambda n, rel, d: got.append(rel))
    assert got == ["composer.lock", "package-lock.json"] and p[0]["too_large"] == ["yarn.lock"]


def _stub_collection(probe, monkeypatch, tmp_path):
    # a checkout under /tmp (CI runners) must not trip the probe's refusal of /tmp roots
    monkeypatch.setattr(probe, "ROOT_DENY", tuple(d for d in probe.ROOT_DENY if not str(FIX).startswith(d + "/")))
    monkeypatch.setattr(probe, "audit_data", lambda cfg, compose_files=None, days=90: {
        "schema": 1, "hostname": "h", "certs": [{"file": "/etc/letsencrypt/live/a/cert.pem", "cn": "a"}],
        "compose_files": compose_files or []})
    monkeypatch.setattr(probe, "host_facts", lambda: {"os_release": {"ID": "debian"}, "vhosts": []})
    monkeypatch.setattr(probe, "docker_facts", lambda cfg: {
        "available": True, "compose_files": [],
        "containers": [{"name": "shop-php", "image": "php:8.3", "image_id": "sha256:" + "a" * 64, "workdir": None}]})

    def pkgdb(image_id, dest, state):
        (dest / "var/lib/dpkg").mkdir(parents=True)
        (dest / "var/lib/dpkg/status").write_text("Package: libc6\n")
        return ["var/lib/dpkg/status"]
    monkeypatch.setattr(probe, "image_pkgdb", pkgdb)
    monkeypatch.setattr(probe, "HOST_ROOT", str(FIX / "host"))


def test_bundle_contents_and_manifest(probe, cfg, tmp_path, monkeypatch):
    import hashlib
    _stub_collection(probe, monkeypatch, tmp_path)
    path = probe.build_bundle("inventory", cfg, tmp_path / "out", state=tmp_path / "state")
    assert not list((tmp_path / "state" / "tmp").iterdir())           # staging cleaned up
    with tarfile.open(path, "r:gz") as t:
        members = t.getmembers()
        names = [m.name for m in members]
        for m in members:
            assert m.isreg() or m.isdir(), m.name
            assert m.uid == 0 and m.gid == 0
            assert m.mode == (0o755 if m.isdir() else 0o644)
            assert any(m.name.startswith(p) or m.name + "/" == p for p in probe.PREFIXES), m.name
            assert not m.name.endswith(".key") and "privkey" not in m.name
        manifest = json.loads(t.extractfile("manifest.json").read())
        files = {f["path"]: f for f in manifest["files"]}
        regular = {m.name for m in members if m.isreg()} - {"manifest.json"}
        assert set(files) == regular
        for name in regular:
            data = t.extractfile(name).read()
            assert files[name]["size"] == len(data) and files[name]["sha256"] == hashlib.sha256(data).hexdigest()
        facts = json.loads(t.extractfile("host/facts.json").read())
    assert manifest["schema"] == 1 and manifest["kind"] == "inventory" and manifest["server"] == "test-srv"
    assert manifest["identity"]["variant"] == "full" and manifest["identity"]["version"] == probe.PROBE_VERSION
    assert manifest["status"]["version"] == probe.PROBE_VERSION
    assert facts["server"] == "test-srv"
    assert {"audit.json", "host/facts.json", "host/etc/os-release", "host/var/lib/dpkg/status",
            "images/" + "a" * 64 + "/var/lib/dpkg/status", "projects/shop/composer.lock"} <= set(names)
    assert facts["projects"][0]["magento"] == "magento/product-community-edition 2.4.7"


def test_audit_bundle_has_no_inventory(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    path = probe.build_bundle("audit", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        names = {m.name for m in t.getmembers() if m.isreg()}
    assert {n for n in names if not n.startswith("meta/")} == {"manifest.json", "audit.json", "capabilities.json",
                                                              "host/facts.json"}
    assert "meta/probe.json" in names


def test_bundle_size_limit(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    cfg["max_upload_mb"] = 0
    with pytest.raises(probe.BundleTooBig):
        probe.build_bundle("inventory", cfg, tmp_path / "out", state=tmp_path / "state")
    assert not list((tmp_path / "out").glob("*.tar.gz"))


def test_bundle_has_capability_report(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    monkeypatch.setattr(probe, "host_facts", lambda: probe.note("ssh_ports", "denied", "x") or {
        "os_release": {"ID": "almalinux"}, "vhosts": [], "listeners": [], "ssh_ports": "unknown"})
    path = probe.build_bundle("audit", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        caps = json.loads(t.extractfile("capabilities.json").read())
        listed = {f["path"] for f in json.loads(t.extractfile("manifest.json").read())["files"]}
    assert "capabilities.json" in listed
    assert caps["schema"] == 1 and caps["probe_version"] == probe.PROBE_VERSION
    assert caps["collectors"]["ssh_ports"] == {"status": "denied", "reason": "x"}
    assert caps["collectors"]["os_release"]["status"] == "ok"
    assert sum(caps["counts"].values()) == len(caps["collectors"])
    assert set(caps["counts"]) == set(probe.CAP_STATUSES)


def test_empty_dpkg_status_is_not_shipped(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    host = tmp_path / "host"
    shutil.copytree(FIX / "host", host)
    (host / "var/lib/dpkg/status").write_bytes(b"")
    monkeypatch.setattr(probe, "HOST_ROOT", str(host))
    monkeypatch.setattr(probe, "rpm_packages", lambda: b"name\tepoch\nbash\t\n")
    path = probe.build_bundle("inventory", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        names = set(t.getnames())
        caps = json.loads(t.extractfile("capabilities.json").read())
        rpm = t.extractfile("host/rpm-packages.txt").read()
    assert "host/var/lib/dpkg/status" not in names
    assert caps["collectors"]["packages.dpkg"]["status"] == "empty"
    assert rpm == b"name\tepoch\nbash\t\n"


@NOT_ROOT
def test_walk_projects_in_a_cpanel_home(probe, tmp_path):
    home = tmp_path / "home"
    for d in ("public_html", "mail", "logs", "etc", "tmp", ".cpanel", "apps", "ssl"):
        (home / d).mkdir(parents=True)
    (home / "public_html" / "composer.lock").write_text("{}")
    probe.CAPS.clear()
    assert [p["name"] for p in probe.walk_projects([str(home)])] == ["public_html"]
    assert [p["name"] for p in probe.walk_projects([str(home)], home_dirs=["apps", "../x", ".cpanel"])] == \
        ["apps", "public_html"]
    www = tmp_path / "www"                         # a plain root: every subdir but dot-dirs
    for d in ("shop", "blog", ".trash"):
        (www / d).mkdir(parents=True)
    assert [p["name"] for p in probe.walk_projects([str(www)])] == ["blog", "shop"]
    probe.walk_projects([str(tmp_path / "missing")])
    assert probe.CAPS["projects"]["status"] == "error"
    (tmp_path / "locked").mkdir(mode=0)
    probe.walk_projects([str(tmp_path / "locked")])
    assert probe.CAPS["projects"]["status"] == "denied"


RPM_QA = ("openssl-libs\t1\t3.2.2\t6.el9_5\tx86_64\topenssl-3.2.2-6.el9_5.src.rpm\tAlmaLinux\n"
          "bash\t(none)\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tAlmaLinux\n"
          "gpg-pubkey\t(none)\t5b2a0f6d\t6111d3d1\t(none)\t(none)\t(none)\n")


def test_rpm_packages_as_tsv(probe, monkeypatch):
    probe.CAPS.clear()
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: "/usr/bin/" + t)
    calls = []
    monkeypatch.setattr(probe, "run", lambda cmd, timeout=60, ok=(0,): calls.append(cmd) or RPM_QA)
    lines = probe.rpm_packages().decode().splitlines()
    assert calls[0][:3] == ["rpm", "-qa", "--qf"]
    assert lines[0] == "name\tepoch\tversion\trelease\tarch\tsourcerpm\tvendor"
    assert lines[1] == "bash\t\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tAlmaLinux"
    assert lines[3].startswith("openssl-libs\t1\t3.2.2\t6.el9_5")
    assert probe.CAPS["packages.rpm"]["status"] == "ok"
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: None)
    assert probe.rpm_packages() is None and probe.CAPS["packages.rpm"]["status"] == "missing-tool"


def test_kernel_info_on_el(probe, monkeypatch):
    probe.CAPS.clear()
    rel = "5.14.0-570.el9.x86_64"
    monkeypatch.setattr(probe.platform, "uname", lambda: type("U", (), {"release": rel})())
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: None if t == "dpkg-query" else "/usr/bin/" + t)

    def run(cmd, timeout=60, ok=(0,)):
        if cmd[-1] == f"kernel-core-{rel}":
            return "5.14.0-570.el9"
        if cmd[-2:] == ["kernel", "kernel-core"]:
            return "kernel 5.14.0-570.el9.x86_64\nkernel-core 5.14.0-570.el9.x86_64\nkernel-core 5.14.0-503.el9.x86_64\n"
        return None
    monkeypatch.setattr(probe, "run", run)
    monkeypatch.setattr(probe, "run_out", lambda cmd, t, k: (1, "Core libraries or services have been updated since boot-up:\n\nReboot is required to fully utilize these updates."))
    k = probe.kernel_info()
    assert k["package"] == f"kernel-core-{rel}" and k["version"] == "5.14.0-570.el9"
    assert len(k["installed"]) == 3 and k["reboot_required"] is True
    monkeypatch.setattr(probe, "run_out", lambda cmd, t, k: (2, "Permission denied"))
    assert probe.kernel_info()["reboot_required"] is None and probe.CAPS["kernel.reboot"]["status"] == "error"


def test_ssh_ports_never_invented(probe, tmp_path, monkeypatch):
    conf = tmp_path / "sshd_config"
    monkeypatch.setattr(probe, "SSHD_CONFIG", str(conf))
    probe.CAPS.clear()
    assert probe.ssh_ports() == "unknown"                          # missing
    conf.write_text("Port 2222\n")
    assert probe.ssh_ports() == [2222] and probe.CAPS["ssh_ports"]["status"] == "ok"
    conf.write_text("PermitRootLogin no\n")
    assert probe.ssh_ports() == [22]                               # readable, sshd's own default
    if os.geteuid() != 0:
        conf.chmod(0)
        assert probe.ssh_ports() == "unknown" and probe.CAPS["ssh_ports"]["status"] == "denied"


def test_services_never_store_error_text(probe, monkeypatch):
    probe.CAPS.clear()
    outs = {"opensearch": (1, "/usr/share/opensearch/bin/opensearch-env: line 113: cd: /etc/opensearch: Permission denied"),
            "nginx": (0, "nginx version: nginx/1.24.0"), "php": (1, "Could not open input file")}
    monkeypatch.setattr(probe, "SERVICES", {k: ["/bin/true", k] for k in outs})
    monkeypatch.setattr(probe, "run_out", lambda cmd, t, k: outs[cmd[1]])
    assert probe.services() == {"nginx": "nginx version: nginx/1.24.0"}
    assert probe.CAPS["services.opensearch"]["status"] == "denied"
    assert probe.CAPS["services.php"]["status"] == "error"


def test_classify_explains_empty_results(probe, monkeypatch):
    probe.CAPS.clear()
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: None if t in ("fail2ban-client", "nft", "ufw") else "/x/" + t)
    audit = {"as_root": False, "sshd": {}, "logins": {"journal_lines": 0}, "fail2ban": None,
             "firewall": {}, "certs": [], "ssh_keys": [{"user": "me"}], "sudo": {"rules": []}}
    probe.classify({"listeners": [{"port": 80, "process": ""}], "vhosts": [], "os_release": {"ID": "x"}},
                   audit, {"available": False})
    st = {k: v["status"] for k, v in probe.CAPS.items()}
    assert st["sshd_config"] == "denied" and st["logins"] == "denied" and st["fail2ban"] == "missing-tool"
    assert st["firewall"] == "denied" and st["ssh_keys.others"] == "denied" and st["listeners.process"] == "denied"
    assert st["docker"] == "denied" and st["ssh_keys"] == "ok"


def test_load_config(probe, tmp_path):
    p = tmp_path / "config.json"
    p.write_text((FIX / "config.json").read_text())
    p.chmod(0o644)
    with pytest.raises(probe.ProbeError):               # not root-owned / readable by others
        probe.load_config(str(p))
    assert probe.load_config(str(p), dry_run=True)["server"] == "test-srv"
    p.write_text(json.dumps({"server": "x"}))
    with pytest.raises(probe.ProbeError, match="missing"):
        probe.load_config(str(p), dry_run=True)
    p.unlink()
    p.symlink_to(FIX / "config.json")
    with pytest.raises(probe.ProbeError):
        probe.load_config(str(p), dry_run=True)


def test_config_example_matches_probe_config():
    from sentinel import servers
    from sentinel.config import Settings
    example = json.loads((ROOT / "probe" / "config.example.json").read_text())
    srv = {"id": 2, "slug": "x", "address": "10.0.0.1", "project_roots": "[]", "actions": "[]", "ban": None,
           "update_policy": "manual", "expected_ports": "80,443", "ssh_port": 2222, "ind_enabled": 1,
           "ind_samples": 0, "ind_magento_db": 1}
    got = servers.probe_config(Settings(), srv, "t")
    assert set(example) == set(got)
    assert set(example["indicators"]) == set(got["indicators"])
    assert got["indicators"] == {"enabled": True, "send_samples": False, "magento_db": True,
                                 "expected_ports": [80, 443, 2222]}
    assert example["token"] == "sp_REPLACE"


def test_vhosts_parse(probe, tmp_path):
    ng = tmp_path / "nginx.conf"
    ng.write_text("""# comment server { nope }
server {
    listen 443 ssl;
    server_name a.ro b.ro;
    root /var/www/a;
    location / { proxy_pass http://127.0.0.1:8080; }
}
server { listen 80; server_name c.ro; return 301 https://$host$request_uri; }
""")
    ap = tmp_path / "apache.conf"
    ap.write_text("""<VirtualHost *:443>
    ServerName d.ro
    ServerAlias www.d.ro e.ro
    DocumentRoot /var/www/d
    ProxyPass /api http://127.0.0.1:9000/
</VirtualHost>
""")
    got = probe.vhosts([str(ng)], [str(ap)])
    assert got[0] == {"server": "nginx", "file": str(ng), "names": ["a.ro", "b.ro"], "listen": ["443 ssl"],
                      "root": "/var/www/a", "proxy_pass": ["http://127.0.0.1:8080"]}
    assert got[1]["names"] == ["c.ro"] and got[1]["listen"] == ["80"] and got[1]["root"] is None
    assert got[2] == {"server": "apache", "file": str(ap), "names": ["d.ro", "www.d.ro", "e.ro"],
                      "listen": ["*:443"], "root": "/var/www/d", "proxy_pass": ["http://127.0.0.1:9000/"]}


def test_resolve_kind(probe, tmp_path):
    import datetime as dt
    night = dt.datetime(2026, 11, 24, 3, 0)
    day = dt.datetime(2026, 11, 24, 14, 0)
    assert probe.resolve_kind("audit", tmp_path, night) == "audit"
    assert probe.resolve_kind("auto", tmp_path, night) == "inventory"          # never inventoried
    assert probe.resolve_kind("auto", tmp_path, day) == "audit"
    (tmp_path / "last-inventory").touch()
    os.utime(tmp_path / "last-inventory", (night.timestamp() - 3600, night.timestamp() - 3600))
    assert probe.resolve_kind("auto", tmp_path, night) == "audit"             # 1 h ago
    os.utime(tmp_path / "last-inventory", (night.timestamp() - 21 * 3600,) * 2)
    assert probe.resolve_kind("auto", tmp_path, night) == "inventory"


class _Handler(http.server.BaseHTTPRequestHandler):
    codes: list = []
    seen: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.path, self.headers["Authorization"], self.headers["Content-Type"], body))
        self.send_response(type(self).codes.pop(0))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("codes,result,tries", [([200], 200, 1), ([503, 502, 200], 200, 3),
                                                ([500, 500, 500], 500, 3), ([403], 403, 1), ([413], 413, 1)])
def test_upload_retries_only_5xx(probe, tmp_path, codes, result, tries):
    _Handler.codes, _Handler.seen = list(codes), []
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        b = tmp_path / "b.tar.gz"
        b.write_bytes(b"bundle")
        sleeps = []
        cfg = {"url": f"http://127.0.0.1:{srv.server_port}/", "token": "sp_x"}
        assert probe.upload(cfg, b, sleep=sleeps.append) == result
    finally:
        srv.shutdown()
    assert len(_Handler.seen) == tries
    assert _Handler.seen[0] == ("/api/probe/v1/upload", "Bearer sp_x", "application/gzip", b"bundle")
    assert sleeps == [30, 120][:tries - 1]


def test_upload_network_error_is_retried(probe, tmp_path):
    b = tmp_path / "b.tar.gz"
    b.write_bytes(b"x")
    sleeps = []
    assert probe.upload({"url": "http://127.0.0.1:9/", "token": "t"}, b, sleep=sleeps.append) == 0
    assert sleeps == [30, 120]


def test_upload_refuses_plain_http_to_remote(probe, tmp_path):
    b = tmp_path / "b.tar.gz"
    b.write_bytes(b"x")
    with pytest.raises(probe.ProbeError):
        probe.upload({"url": "http://sentinel.example.com", "token": "t"}, b, sleep=lambda s: None)


def test_dry_run_cli(tmp_path):
    r = subprocess.run([sys.executable, str(PROBE), "--config", str(FIX / "config.json"), "collect",
                        "--kind", "audit", "--dry-run", "--out", str(tmp_path)],
                       capture_output=True, text=True, timeout=600, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode == 0, r.stderr
    assert len(list(tmp_path.glob("test-srv-audit-*.tar.gz"))) == 1


@pytest.mark.skipif(not shutil.which("docker"), reason="docker not available")
def test_runs_on_python39():
    check = ("import tarfile,glob; t=tarfile.open(glob.glob('/tmp/b/*.tar.gz')[0]); print(len(t.getnames()))")
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT}:/src:ro", "-e", "PYTHONDONTWRITEBYTECODE=1",
                        "python:3.9-slim", "sh", "-c",
                        "python -c \"import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('/src/probe/sentinel-probe.py') else 1)\" && "
                        "python /src/probe/sentinel-probe.py --config /src/tests/fixtures/probe/config.json "
                        f"collect --kind inventory --dry-run --out /tmp/b && python -c \"{check}\""],
                       capture_output=True, text=True, timeout=900)
    if r.returncode == 125 or "Cannot connect to the Docker daemon" in r.stderr:
        pytest.skip(f"docker unusable: {r.stderr[-200:]}")
    assert r.returncode == 0, r.stdout + r.stderr
    assert int(r.stdout.strip().splitlines()[-1]) > 3


UNITS = ROOT / "probe" / "systemd"
INSTALL = ROOT / "probe" / "install.sh"


def _unit(name):
    import configparser
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string((UNITS / name).read_text())
    return cp


def test_units_and_installer():
    collect = _unit("sentinel-probe.service")["Service"]
    want = {"Type": "oneshot",
            "ExecStart": "/opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py collect --kind auto",
            "Nice": "19", "IOSchedulingClass": "idle", "CPUQuota": "25%", "MemoryMax": "256M",
            "TimeoutStartSec": "30min", "ProtectSystem": "full", "ProtectHome": "read-only",
            "ReadWritePaths": "/opt/sentinel-probe/state", "PrivateTmp": "yes", "NoNewPrivileges": "yes"}
    assert {k: collect.get(k) for k in want} == want
    timer = _unit("sentinel-probe.timer")
    assert dict(timer["Timer"]) == {"OnCalendar": "hourly", "RandomizedDelaySec": "10min", "Persistent": "true"}
    assert timer["Install"]["WantedBy"] == "timers.target"

    poll = _unit("sentinel-probe-poll.service")["Service"]
    want = {"Type": "oneshot", "ExecStart": "/opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py poll",
            "TimeoutStartSec": "45min", "Nice": "10", "ProtectSystem": "full", "PrivateTmp": "yes",
            "MemoryMax": "256M"}
    assert {k: poll.get(k) for k in want} == want
    assert "ProtectHome" not in poll          # removing a key writes the users' authorized_keys
    assert poll.get("NoNewPrivileges") == "yes"   # the user drop is setuid() from root, no setuid binary
    # the inventory unit (first inventory, by hand) runs under exactly the collect limits and sandbox
    inv = _unit("sentinel-probe-inventory.service")
    assert inv["Service"]["ExecStart"] == collect["ExecStart"].replace("--kind auto", "--kind inventory")
    assert {k: v for k, v in inv["Service"].items() if k != "ExecStart"} == \
        {k: v for k, v in collect.items() if k != "ExecStart"}
    assert "Install" not in inv               # never on a timer
    assert "ProtectSystem" in poll and poll["ProtectSystem"] != "strict"   # strict needs systemd 232, birch has 229
    ptimer = _unit("sentinel-probe-poll.timer")
    assert dict(ptimer["Timer"]) == {"OnBootSec": "2min", "OnUnitInactiveSec": "60s", "AccuracySec": "5s"}
    assert ptimer["Install"]["WantedBy"] == "timers.target"

    # the updater: written by install.sh only, started by the .path when the probe hands over a release,
    # and every 5 minutes for the 1 hour watchdog
    upd = _unit("sentinel-probe-update.service")["Service"]
    want = {"Type": "oneshot",
            "ExecStart": "/opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py tick",
            "TimeoutStartSec": "10min", "Nice": "10", "MemoryMax": "256M", "ProtectSystem": "full",
            "PrivateTmp": "yes", "NoNewPrivileges": "yes"}
    assert {k: upd.get(k) for k in want} == want
    assert "Install" not in _unit("sentinel-probe-update.service")
    path = _unit("sentinel-probe-update.path")
    assert dict(path["Path"]) == {"PathExists": "/opt/sentinel-probe/state/update/ready",
                                  "Unit": "sentinel-probe-update.service"}
    assert path["Install"]["WantedBy"] == "paths.target"
    utimer = _unit("sentinel-probe-update.timer")
    assert dict(utimer["Timer"]) == {"OnBootSec": "5min", "OnUnitInactiveSec": "5min"}
    assert utimer["Install"]["WantedBy"] == "timers.target"
    for f in UNITS.iterdir():
        assert "ProtectSystem=strict" not in f.read_text()

    text = INSTALL.read_text()
    assert text.startswith("#!/bin/sh\n")
    assert "enable" not in text               # timers are switched on by hand, after the first runs
    for sh in ("sh", "dash", "bash"):
        if shutil.which(sh):
            r = subprocess.run([sh, "-n", str(INSTALL)], capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
    readme = (ROOT / "probe" / "README.md").read_text()
    assert "uninstall-ban" in readme
    units = "sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path"
    assert f"systemctl enable --now {units}" in readme and f"systemctl disable --now {units}" in readme
    assert "include /opt/sentinel-probe/state/nginx-deny.conf;" in readme   # the meridian include line (T13)
    assert "--collect-now" in text and "systemctl start sentinel-probe-inventory.service" in text
    assert "--new-key" in text and "sentinel-probe-updater.py\" --base \"$SRC\" verify" in text
    # the probe key from the install screen: asked with echo off (always put back), never printed
    assert "--token-stdin" in text
    assert not re.search(r'echo[^\n]*\$\{?TOKEN', text) and 'say "$TOKEN' not in text
    assert "stty -echo" in text and "trap 'stty \"$STTY_SAVED\"" in text
    assert text.index("trap 'stty \"$STTY_SAVED\"") < text.index("stty -echo")
    assert "^sp_[A-Za-z0-9_-]{20,128}$" in text
    assert "Signing key fingerprint" in text


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd-analyze not available")
def test_units_verify(tmp_path):
    # systemd-analyze checks the ExecStart binary exists: point the units at a stand-in copy
    for f in UNITS.iterdir():
        (tmp_path / f.name).write_text(f.read_text().replace("/opt/sentinel-probe/python3", "/bin/true"))
    r = subprocess.run(["systemd-analyze", "verify", *sorted(str(p) for p in tmp_path.iterdir())],
                       capture_output=True, text=True, timeout=120)
    ours = [l for l in (r.stdout + r.stderr).splitlines() if "sentinel-probe" in l]
    assert r.returncode == 0 and not ours, r.stdout + r.stderr


@pytest.mark.skipif(not shutil.which("docker"), reason="docker not available")
def test_installer_in_container(tmp_path):
    """install.sh under dash (Debian /bin/sh) as root in a throwaway container, systemctl/nginx stubbed:
    refusals (unsigned/tampered, other key, lower seq), permissions, the signed layout, idempotent re-run,
    config kept, drop-ins, first inventory, the 1.1 layout migrated, uninstall. Throwaway keys only."""
    from tests.relsig_util import load_relsig, make_key
    from tests.test_probe_releases import make_files
    relsig = load_relsig()
    pem, n = make_key(tmp_path / "k")
    other, other_n = make_key(tmp_path / "o")
    payload = (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    keys = {"pem": pem}
    rel = tmp_path / "rel"
    releases = {"good": (make_files(keys, 5, "1.2.0", payload), n),
                "next": (make_files(keys, 6, "1.2.1", payload + b"# next\n"), n),
                "lower": (make_files(keys, 4, "1.1.9", payload), n),
                "tampered": (dict(make_files(keys, 5, "1.2.0", payload), **{"sentinel-probe.py": payload + b"#"}), n),
                "otherkey": (make_files(keys, 6, "1.2.1", payload + b"# next\n", sign_with=other), other_n)}
    for name, (files, key_n) in releases.items():
        d = rel / name
        d.mkdir(parents=True)
        for f, data in files.items():
            (d / f).write_bytes(data)
        (d / "release-key.json").write_text(relsig.key_json(key_n))
    rel.chmod(0o755)
    for p in rel.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT}:/src:ro", "-v", f"{rel}:/rel:ro",
                        "-e", "PYTHONDONTWRITEBYTECODE=1",
                        "python:3.9-slim", "dash", "/src/tests/fixtures/probe/install-scenario.sh"],
                       capture_output=True, text=True, timeout=300)
    if r.returncode == 125 or "Cannot connect to the Docker daemon" in r.stderr:
        pytest.skip(f"docker unusable: {r.stderr[-200:]}")
    assert r.returncode == 0 and r.stdout.rstrip().endswith("SCENARIO OK"), r.stdout + r.stderr


def test_public_html_rule_is_never_applied_as_root(probe, tmp_path, monkeypatch):
    www = tmp_path / "www"
    for d in ("public_html", "shop", "blog"):
        (www / d).mkdir(parents=True)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    assert [p["name"] for p in probe.walk_projects([str(www)])] == ["blog", "public_html", "shop"]


@NOT_ROOT
def test_ssh_ports_unknown_when_a_drop_in_is_unreadable(probe, tmp_path, monkeypatch):
    conf = tmp_path / "sshd_config"
    conf.write_text("Port 22\n")
    drop = tmp_path / "sshd_config.d"
    drop.mkdir()
    (drop / "10-port.conf").write_text("Port 2222  # moved\n")
    monkeypatch.setattr(probe, "SSHD_CONFIG", str(conf))
    probe.CAPS.clear()
    assert probe.ssh_ports() == [22, 2222]                         # trailing comment ignored
    (drop / "10-port.conf").chmod(0)
    assert probe.ssh_ports() == "unknown" and probe.CAPS["ssh_ports"]["status"] == "denied"
    (drop / "10-port.conf").chmod(0o644)
    drop.chmod(0)
    try:
        assert probe.ssh_ports() == "unknown" and probe.CAPS["ssh_ports"]["status"] == "denied"
    finally:
        drop.chmod(0o755)


def test_services_take_the_first_version_line(probe, monkeypatch):
    probe.CAPS.clear()
    outs = {"opensearch": (0, "OpenJDK 64-Bit Server VM warning: Options deprecated\nVersion: 2.11.1, Build: tar"),
            "php": (0, "PHP Warning:  Module 'x' already loaded in Unknown on line 0\nPHP 8.2.7 (cli) (built: Jun 1)"),
            "redis-server": (2, "Redis server v=7.0.11"), "nginx": (0, "no digits here")}
    monkeypatch.setattr(probe, "SERVICES", {k: ["/bin/true", k] for k in outs})
    monkeypatch.setattr(probe, "run_out", lambda cmd, t, k: outs[cmd[1]])
    assert probe.services() == {"opensearch": "Version: 2.11.1, Build: tar", "php": "PHP 8.2.7 (cli) (built: Jun 1)"}
    assert probe.CAPS["services.redis-server"]["status"] == "error"
    assert probe.CAPS["services.nginx"]["status"] == "error"


def test_updates_ok_only_when_the_check_ran(probe, monkeypatch):
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: "/usr/bin/" + t)
    for name in ("users", "ssh_keys", "sudoers", "sshd_config", "logins", "fail2ban", "listeners", "firewall", "certs"):
        monkeypatch.setattr(probe, name, lambda *a, **k: {})
    monkeypatch.setattr(probe, "updates", lambda: {"packages": [], "security": 0, "checked": False})
    probe.CAPS.clear()
    a = probe.audit_data({})
    assert a["updates"]["security"] is None and probe.CAPS["updates"]["status"] == "error"
    monkeypatch.setattr(probe, "updates", lambda: {"packages": [], "security": 0, "checked": True})
    probe.CAPS.clear()
    a = probe.audit_data({})
    assert a["updates"]["security"] == 0 and probe.CAPS["updates"]["status"] == "ok"


def test_changelog_has_current_version(probe):
    """probe-fleet B15: the changelog has a section for the built version and the 1.3.0 one (install keys, pause,
    decommission); tools/probe_release.py puts it into the signed manifest as is: plain sentences."""
    text = (ROOT / "probe" / "CHANGELOG.md").read_text()
    heads = re.findall(r"^## (\S+)$", text, re.M)
    assert probe.PROBE_VERSION in heads and heads[0] == probe.PROBE_VERSION   # "## Unreleased (...)" heads do not count
    section = text.split("## 1.3.0\n", 1)[1].split("\n## ", 1)[0]
    for word in ("set-token", "--token-stdin", "Pause", "Decommission", "DECOMMISSIONED.txt", "once an hour"):
        assert word in section
    assert "`" not in section and "**" not in section


def test_changelog_140_plain_sentences():
    text = (ROOT / "probe" / "CHANGELOG.md").read_text()
    section = text.split("## 1.4.0\n", 1)[1].split("\n## ", 1)[0]
    assert "--user" in section and "needs-root" in section
    assert "`" not in section and "**" not in section
