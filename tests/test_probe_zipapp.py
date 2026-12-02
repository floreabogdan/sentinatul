import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile

import pytest

from tests import probeload

ROOT, PROBE = probeload.ROOT, probeload.PROBE
FIX = ROOT / "tests" / "fixtures" / "probe"


def _build():
    spec = importlib.util.spec_from_file_location("probe_build_zip", ROOT / "probe" / "build.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


def test_payload_is_a_deterministic_zipapp():
    data = PROBE.read_bytes()
    assert data.startswith(b"#!/usr/bin/env python3\n") and zipfile.is_zipfile(PROBE)
    with zipfile.ZipFile(PROBE) as z:
        infos = z.infolist()
    names = [i.filename for i in infos]
    assert names == sorted(names)
    assert {"__main__.py", "sentinel_probe/__init__.py", "sentinel_probe/all.py",
            "sentinel_probe/legacy.py"} <= set(names)
    for i in infos:
        assert i.date_time == (1980, 1, 1, 0, 0, 0) and i.compress_type == zipfile.ZIP_STORED
        assert i.external_attr >> 16 == 0o100644 and i.create_system == 3 and i.extra == b""
    assert len(data) <= 1_500_000


def test_build_twice_is_identical():
    b = _build()
    assert b.build() == b.build() == PROBE.read_bytes()


def test_build_ignores_pycache_and_refuses_legacy_file(tmp_path, monkeypatch):
    b = _build()
    pkg = tmp_path / "sentinel_probe"
    shutil.copytree(b.PKG, pkg, ignore=shutil.ignore_patterns("__pycache__"))
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "kit.cpython-313.pyc").write_bytes(b"junk")
    (pkg / "stray.pyc").write_bytes(b"junk")
    monkeypatch.setattr(b, "PKG", pkg)
    files = b.package_files()
    assert not [n for n in files if "__pycache__" in n or n.endswith(".pyc")]
    assert "__main__.py" in files and "sentinel_probe/__main__.py" not in files
    (pkg / "legacy.py").write_text("# stale copy\n")
    with pytest.raises(SystemExit, match="legacy.py must not exist"):
        b.package_files()


def test_size_limit_is_enforced(monkeypatch):
    b = _build()
    monkeypatch.setattr(b, "MAX_ZIP", 1000)
    with pytest.raises(SystemExit, match="more than 1000"):
        b.build()


def test_legacy_never_imports_the_package(monkeypatch):
    b = _build()
    heads = [l for l in probeload.legacy_source().splitlines() if l.startswith(("import ", "from "))]
    assert not [l for l in heads if "sentinel_probe" in l or l.startswith("from .")]
    monkeypatch.setattr(b, "legacy_text", lambda: "from . import kit\n")
    with pytest.raises(SystemExit, match="must not import sentinel_probe"):
        b.build()


def test_payload_and_started_from():
    mod = probeload.load(name="zip_payload")
    assert mod.PAYLOAD == PROBE and mod.STARTED_FROM == PROBE.resolve()
    assert mod.identity()["sha256"] == hashlib.sha256(PROBE.read_bytes()).hexdigest()


def test_old_plain_payload_keeps_its_own_rule():
    old = ROOT / "probe" / "releases" / "8" / "sentinel-probe.py"
    assert probeload.load(old, "zip_old").STARTED_FROM == old.resolve()


def _installed(tmp_path, seq="9"):
    opt = tmp_path / "opt"
    (opt / "releases" / seq).mkdir(parents=True)
    shutil.copy(PROBE, opt / "releases" / seq / "sentinel-probe.py")
    os.symlink(f"releases/{seq}", opt / "current")
    return opt


def test_zipapp_from_current_symlink(tmp_path):
    opt = _installed(tmp_path)
    mod = probeload.load(opt / "current" / "sentinel-probe.py", "zip_current")
    assert mod.PAYLOAD == opt / "current" / "sentinel-probe.py"
    assert mod.STARTED_FROM == (opt / "releases" / "9" / "sentinel-probe.py").resolve()
    assert mod.running_seq() == 9
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, str(opt / "current" / "sentinel-probe.py"), "--config", str(FIX / "config.json"),
                        "collect", "--kind", "audit", "--dry-run", "--out", str(out)],
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout + r.stderr
    with tarfile.open(next(out.glob("*.tar.gz"))) as t:
        ident = json.loads(t.extractfile("manifest.json").read())["identity"]
    assert ident["sha256"] == hashlib.sha256(PROBE.read_bytes()).hexdigest()


@pytest.mark.skipif(os.geteuid() == 0, reason="plain-user layout")
def test_updater_style_selftest_runs_the_zip(tmp_path):
    """The updater starts <python3> <payload> --base B --config C selftest (user layout, probe/updater.py:368)."""
    opt = _installed(tmp_path)
    opt.chmod(0o700)
    (opt / "layout").write_text("user\n")         # the plain-user layout (probe.py layout())
    cfg = opt / "config.json"
    cfg.write_text((FIX / "config.json").read_text())
    cfg.chmod(0o600)
    r = subprocess.run([sys.executable, str(opt / "releases" / "9" / "sentinel-probe.py"), "--base", str(opt),
                        "--config", str(cfg), "selftest"], capture_output=True, text=True, timeout=300)
    # config, state and bundle pass from the zip; hello fails: the fixture url has no Sentinel behind it
    assert "selftest step: hello" in r.stdout, r.stdout + r.stderr
    assert "Traceback" not in r.stderr


def test_install_grep_still_matches_the_stored_zip():
    """install.sh:242 greps the payload for user mode; ZIP_STORED keeps the line readable (ruling P1, old path)."""
    assert b"\ndef user_mode_overrides" in PROBE.read_bytes()
