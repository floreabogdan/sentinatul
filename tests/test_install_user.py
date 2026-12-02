"""install.sh --user: a plain user without root installs the probe into ~/.sentinel-probe and runs it from cron.

The real `crontab` is replaced by a fake on PATH that keeps the crontab in a file; HOME is a temporary directory.
The release is signed at test time with a throwaway key (never committed)."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from .relsig_util import ROOT, load_relsig, make_key
from .test_probe_releases import make_files

relsig = load_relsig()
TOKEN = "sp_" + "Ab1_-" * 6
TAG = "# sentinel-probe"

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="--user refuses root; these tests run as a plain user")

FAKE_CRONTAB = """#!/bin/sh
# fake crontab: the table lives in $FAKE_CRONTAB_FILE
case "$1" in
    -l) if [ -f "$FAKE_CRONTAB_FILE" ]; then cat "$FAKE_CRONTAB_FILE"
        elif [ "$LC_ALL" = C ]; then echo "no crontab for $(id -un)" >&2; exit 1
        else echo "keine crontab fuer $(id -un)" >&2; exit 1; fi ;;      # a localized cron
    -) cat > "$FAKE_CRONTAB_FILE" ;;
    *) echo "fake crontab: unexpected $*" >&2; exit 2 ;;
esac
"""


@pytest.fixture(scope="module")
def release(tmp_path_factory):
    """A signed release directory as an admin copies it to the server: release files, key, install.sh, config."""
    d = tmp_path_factory.mktemp("rel")
    pem, n = make_key(d / "key")
    payload = (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    src = d / "src"
    src.mkdir()
    for name, data in make_files({"pem": pem}, 9, "1.4.0", payload).items():
        (src / name).write_bytes(data)
    (src / "release-key.json").write_text(relsig.key_json(n))
    shutil.copy(ROOT / "probe" / "sentinel-probe-updater.py", src / "sentinel-probe-updater.py")
    shutil.copy(ROOT / "probe" / "install.sh", src / "install.sh")
    cfg = json.loads((ROOT / "probe" / "config.example.json").read_text())
    cfg["token"] = ""                      # Sentinel shows the key apart; install asks for it
    (src / "config.json").write_text(json.dumps(cfg))
    return src


@pytest.fixture
def env(tmp_path, release):
    src = tmp_path / "src"
    shutil.copytree(release, src)
    home = tmp_path / "home"
    home.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "crontab"
    fake.write_text(FAKE_CRONTAB)
    fake.chmod(0o755)
    cronfile = tmp_path / "crontab.txt"
    e = {"HOME": str(home), "PATH": f"{bin_dir}:/usr/bin:/bin", "FAKE_CRONTAB_FILE": str(cronfile),
         "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
    return {"src": src, "home": home, "cron": cronfile, "env": e, "dest": home / ".sentinel-probe"}


def run(env, *args, token=TOKEN):
    return subprocess.run(["sh", str(env["src"] / "install.sh"), *args], env=env["env"], capture_output=True,
                          text=True, input=(token + "\n") if token is not None else "", timeout=120)


def install(env, *extra):
    r = run(env, "--user", "--python", sys.executable, "--token-stdin", *extra)
    assert r.returncode == 0, r.stdout + r.stderr
    return r


def cron_lines(env):
    return env["cron"].read_text().splitlines() if env["cron"].exists() else []


def test_install_user_adds_two_tagged_cron_lines(env):
    install(env)
    ours = [l for l in cron_lines(env) if l.endswith(" " + TAG)]
    assert len(ours) == 2
    dest = env["dest"]
    collect, tick = ours
    run_probe = f"{dest}/python3 {dest}/current/sentinel-probe.py --base {dest}"
    assert collect.startswith("17 * * * * nice -n 19 ")
    assert f"timeout 1800 {run_probe} collect {TAG}" in collect
    assert tick.startswith("*/5 * * * * nice -n 19 ")
    assert f"{run_probe} poll;" in tick
    assert f"{dest}/python3 {dest}/sentinel-probe-updater.py --base {dest} tick {TAG}" in tick
    if shutil.which("ionice"):
        assert "ionice -c3" in collect
    assert (dest / "layout").read_text() == "user\n"
    assert (dest / "current" / "sentinel-probe.py").is_file()
    # a second run (an update by hand) keeps exactly two lines
    install(env)
    assert [l for l in cron_lines(env) if l.endswith(" " + TAG)] == ours


def test_install_user_keeps_other_cron_lines(env):
    other = "MAILTO=\"\"\n# my jobs\n0 3 * * * /home/me/backup.sh >/dev/null 2>&1\n\n*/10 * * * * echo '% x'\n"
    env["cron"].write_text(other)
    install(env)
    text = env["cron"].read_text()
    assert text.startswith(other)
    assert len(text.splitlines()) == len(other.splitlines()) + 2


def test_install_user_config_0600_dirs_0700(env):
    install(env)
    dest = env["dest"]
    for d in (dest, dest / "state", dest / "releases"):
        st = d.stat()
        assert stat.S_IMODE(st.st_mode) == 0o700, d
        assert st.st_uid == os.getuid()
    st = (dest / "config.json").stat()
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid()
    assert json.loads((dest / "config.json").read_text())["token"] == TOKEN
    assert not (env["src"] / "config.json").exists()      # the token copy next to install.sh is gone
    # the probe itself accepts this layout and config
    r = subprocess.run([str(dest / "python3"), str(dest / "current" / "sentinel-probe.py"), "--base", str(dest),
                        "collect", "--dry-run", "--out", str(env["home"] / "b")],
                       env=env["env"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr


def test_install_user_never_echoes_token(env):
    r = install(env)
    assert TOKEN not in r.stdout and TOKEN not in r.stderr
    assert TOKEN not in env["cron"].read_text()


def test_install_user_refuses_root(env, monkeypatch):
    # `id -u` answers 0: the --user install stops before it changes anything
    fake_id = Path(env["env"]["PATH"].split(":")[0]) / "id"
    fake_id.write_text("#!/bin/sh\n[ \"$1\" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id \"$@\"\n")
    fake_id.chmod(0o755)
    r = run(env, "--user", "--python", sys.executable, "--token-stdin")
    assert r.returncode == 1
    assert "plain user" in r.stderr
    assert not env["dest"].exists() and not env["cron"].exists()


def test_install_user_refuses_release_without_user_mode(env):
    probe = env["src"] / "sentinel-probe.py"
    probe.write_bytes(probe.read_bytes().replace(b"\ndef user_mode_overrides", b"\ndef old_overrides"))
    r = run(env, "--user", "--python", sys.executable, "--token-stdin")
    assert r.returncode == 1 and "1.4.0" in r.stderr
    assert not env["dest"].exists()


def test_install_user_unreadable_crontab_changes_nothing(env):
    fake = Path(env["env"]["PATH"].split(":")[0]) / "crontab"
    fake.write_text("#!/bin/sh\necho 'crontab: cannot open your crontab: Permission denied' >&2\nexit 1\n")
    r = run(env, "--user", "--python", sys.executable, "--token-stdin")
    assert r.returncode == 1 and "crontab -l failed" in r.stderr
    assert not env["dest"].exists()


def test_uninstall_user_removes_only_tagged_lines(env):
    other = "0 3 * * * /home/me/backup.sh\n"
    env["cron"].write_text(other)
    install(env)
    r = subprocess.run(["sh", str(env["dest"] / "install.sh"), "--uninstall", "--user"], env=env["env"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert env["cron"].read_text() == other
    assert not env["dest"].exists()
    # nothing left to remove: still fine, the other lines untouched
    r = run(env, "--uninstall", "--user", token=None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert env["cron"].read_text() == other


def test_install_user_refuses_updater_without_user_mode(env):
    upd = env["src"] / "sentinel-probe-updater.py"
    upd.write_text(upd.read_text().replace('self.root / "layout"', 'self.root / "nolayout"'))
    r = run(env, "--user", "--python", sys.executable, "--token-stdin")
    assert r.returncode == 1 and "updater" in r.stderr
    assert not env["dest"].exists()


def test_install_user_works_in_another_locale(env):
    """Review M11b: "no crontab" is matched in the C locale whatever the user's locale is."""
    env["env"]["LC_ALL"] = "de_DE.UTF-8"
    install(env)
    assert len([l for l in cron_lines(env) if l.endswith(" " + TAG)]) == 2
