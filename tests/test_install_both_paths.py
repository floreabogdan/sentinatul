import json
import os
import shutil
import subprocess
import sys

import pytest

from .test_install_user import FAKE_CRONTAB, ROOT, TOKEN, make_key, relsig
from .test_probe_releases import make_files

MARK = "sentinel-probe install: config checked by sentinel-probe.py check-config"
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="the --user install refuses root")


def _src(tmp_path, payload: bytes, **cfg_extra):
    src = tmp_path / "src"
    src.mkdir()
    pem, n = make_key(tmp_path / "key")
    for name, data in make_files({"pem": pem}, 9, "1.4.0", payload).items():
        (src / name).write_bytes(data)
    (src / "release-key.json").write_text(relsig.key_json(n))
    shutil.copy(ROOT / "probe" / "sentinel-probe-updater.py", src / "sentinel-probe-updater.py")
    shutil.copy(ROOT / "probe" / "install.sh", src / "install.sh")
    cfg = json.loads((ROOT / "probe" / "config.example.json").read_text())
    cfg["token"] = ""
    (src / "config.json").write_text(json.dumps(dict(cfg, **cfg_extra)))
    return src


def _install(tmp_path, payload: bytes, **cfg_extra):
    src = _src(tmp_path, payload, **cfg_extra)
    (tmp_path / "home").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "crontab").write_text(FAKE_CRONTAB)
    (tmp_path / "bin" / "crontab").chmod(0o755)
    env = {"HOME": str(tmp_path / "home"), "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "LC_ALL": "C",
           "FAKE_CRONTAB_FILE": str(tmp_path / "crontab.txt"), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(["sh", str(src / "install.sh"), "--user", "--python", sys.executable, "--token-stdin"],
                          env=env, capture_output=True, text=True, input=TOKEN + "\n", timeout=180)


def test_head_install_with_the_zipapp_uses_check_config(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "sentinel-probe.py").read_bytes())
    assert r.returncode == 0, r.stdout + r.stderr
    assert MARK in r.stdout and "config ok: server " in r.stdout
    cfg = json.loads((tmp_path / "home" / ".sentinel-probe" / "config.json").read_text())
    assert cfg["protected_ips"]                                   # Sentinel's address added on this path too


def test_head_install_with_release_8_uses_the_import_fallback(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "releases" / "8" / "sentinel-probe.py").read_bytes())
    assert r.returncode == 0, r.stdout + r.stderr
    assert MARK not in r.stdout and "config ok: server " in r.stdout


def test_zipapp_bad_config_changes_nothing(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "sentinel-probe.py").read_bytes(), beat="yes")
    assert r.returncode != 0 and "beat must be true or false" in r.stderr
    assert not (tmp_path / "home" / ".sentinel-probe").exists()
