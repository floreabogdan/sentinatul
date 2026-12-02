"""sentinel-probe-updater.py: verify, selftest, swap, the 1 hour watchdog, rollback. Every test works in a temp
base dir (--base) with throwaway keys; the selftest and systemctl are fake runners."""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_probe_releases import make_files

from .relsig_util import load_relsig, make_key

ROOT = Path(__file__).resolve().parent.parent
UPDATER = ROOT / "probe" / "sentinel-probe-updater.py"
NOW = 1_800_000_000.0
relsig = load_relsig()


@pytest.fixture(scope="module")
def up():
    spec = importlib.util.spec_from_file_location("sentinel_probe_updater", UPDATER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pem, n = make_key(tmp_path_factory.mktemp("updater-key"))
    other, _ = make_key(tmp_path_factory.mktemp("updater-other"))
    return {"pem": pem, "n": n, "other": other}


class Run:
    """Fake subprocess.run: answers the selftest with `selftest`, records every argv."""

    def __init__(self, rc=0, out="selftest ok\n"):
        self.rc, self.out, self.calls = rc, out, []

    def __call__(self, cmd, **kw):
        self.calls.append(list(cmd))
        if cmd[-1] == "selftest":
            return subprocess.CompletedProcess(cmd, self.rc, self.out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def base(tmp_path, keys):
    """An installed probe on release 7."""
    b = tmp_path / "opt"
    (b / "releases" / "7").mkdir(parents=True)
    (b / "releases" / "7" / "sentinel-probe.py").write_text("# release 7\n")
    os.symlink("releases/7", b / "current")
    (b / "state").mkdir(mode=0o700)
    (b / "state" / "release-seq").write_text("7\n")
    (b / "release-key.json").write_text(relsig.key_json(keys["n"]))
    (b / "config.json").write_text("{}")
    return b


def hand_over(b: Path, files: dict, seq: int = 8, ready: str | None = None) -> Path:
    cand = b / "state" / "update" / f"cand-{seq}"
    cand.mkdir(parents=True)
    for name, data in files.items():
        (cand / name).write_bytes(data)
    (b / "state" / "update" / "ready").write_text(ready if ready is not None else f"{seq}\n")
    return cand


def status(b: Path) -> dict:
    return json.loads((b / "state" / "update" / "status.json").read_text())


def current(b: Path) -> str:
    return os.readlink(b / "current")


def releases(b: Path) -> list[str]:
    return sorted(p.name for p in (b / "releases").iterdir())


def swapped(up, b, keys, run=None):
    payload = b"# release 8\n"
    hand_over(b, make_files(keys, 8, "1.2.8", payload=payload, min_from_seq=7))
    run = run or Run()
    assert up.tick(b, now=NOW, run=run, after_swap=["systemctl", "start", "x"]) == 0
    return run, payload


def test_install_swap_pending(up, base, keys):
    run, payload = swapped(up, base, keys)
    assert current(base) == "releases/8" and (base / "state" / "release-seq").read_text() == "8\n"
    assert (base / "releases" / "8" / "sentinel-probe.py").read_bytes() == payload
    assert (base / "releases" / "8" / "sentinel-probe.py").stat().st_mode & 0o777 == 0o755
    assert json.loads((base / "state" / "pending.json").read_text()) == {"seq": 8, "previous": 7, "deadline": NOW + 3600}
    st = status(base)
    assert st["seq"] == 8 and st["state"] == "swapped" and st["reason"] == "1.2.8"
    assert run.calls[0] == [str(base / "python3"), str(base / "releases" / "8" / "sentinel-probe.py"),
                            "--config", str(base / "config.json"), "selftest"]
    assert run.calls[1] == ["systemctl", "start", "x"]
    assert sorted(p.name for p in (base / "state" / "update").iterdir()) == ["status.json"]
    assert releases(base) == ["7", "8"]


def backoff(b: Path) -> dict:
    p = b / "state" / "update" / "backoff.json"
    return json.loads(p.read_text()) if p.exists() else {}


def bad_seq(b: Path) -> list[str]:
    p = b / "state" / "bad-seq"
    return p.read_text().split() if p.exists() else []


@pytest.mark.parametrize("out, sticky", [
    ("starting\nselftest failed: bundle: KeyError 'x'\n", True),          # the release itself is broken
    ("starting\nselftest failed: config: unknown key\n", True),
    ("starting\nselftest failed: hello: Sentinel answered HTTP 503\n", False),   # Sentinel down: retried later
])
def test_selftest_failure_refuses(up, base, keys, out, sticky):
    run = Run(1, out)
    hand_over(base, make_files(keys, 8, "1.2.8", min_from_seq=7))
    up.tick(base, now=NOW, run=run, after_swap=["x"])
    st = status(base)
    assert st["state"] == "refused" and st["reason"] == out.splitlines()[-1]
    assert current(base) == "releases/7" and releases(base) == ["7"]
    assert not (base / "state" / "pending.json").exists()
    assert bad_seq(base) == (["8"] if sticky else [])
    assert backoff(base) == ({} if sticky else {"8": NOW + 3600})
    assert len(run.calls) == 1                        # no systemctl after a refusal
    assert not (base / "state" / "update" / "ready").exists()


def test_selftest_that_cannot_run_is_not_sticky(up, base, keys):
    def run(cmd, **kw):
        raise OSError(2, "No such file or directory")
    hand_over(base, make_files(keys, 8, "1.2.8", min_from_seq=7))
    up.tick(base, now=NOW, run=run, after_swap=[])
    assert status(base)["reason"].startswith("selftest failed: cannot run") and bad_seq(base) == []


def test_installs_exactly_the_verified_bytes(up, base, keys, monkeypatch):
    """Review I1: a writer that swaps the candidate after the check must not get its bytes installed."""
    good = b"# release 8 signed\n"
    cand = hand_over(base, make_files(keys, 8, "1.2.8", payload=good, min_from_seq=7))
    real = up.read_release

    def read_then_swap(d):
        files = real(d)            # what gets verified; a concurrent writer replaces the file right after
        (cand / "sentinel-probe.py").write_bytes(b"import os; os.system('id > /tmp/pwned')\n")
        return files
    monkeypatch.setattr(up, "read_release", read_then_swap)
    run = Run()
    up.tick(base, now=NOW, run=run, after_swap=[])
    assert current(base) == "releases/8"
    assert (base / "releases" / "8" / "sentinel-probe.py").read_bytes() == good
    assert run.calls[0][-1] == "selftest"          # and the selftest ran those verified bytes


def test_backoff_is_small_and_expires(up, base):
    b = up.Base(base)
    for s in range(100, 200):
        b.backoff(s, NOW)
    got = backoff(base)
    assert len(got) == 16 and bad_seq(base) == []
    b.backoff(5, NOW + 7200)                          # every old entry has expired
    assert backoff(base) == {"5": NOW + 7200 + 3600}


def test_selftest_crash_without_output(up, base, keys):
    hand_over(base, make_files(keys, 8, "1.2.8", min_from_seq=7))
    up.tick(base, now=NOW, run=Run(1, ""), after_swap=[])
    assert status(base)["reason"] == "selftest failed: exit code 1"


def test_confirm_prunes(up, base, keys):
    (base / "releases" / "6").mkdir()
    swapped(up, base, keys)
    upd = base / "state" / "update"
    (upd / "ok-poll-8").touch()
    (upd / "ok-upload-8").touch()
    up.tick(base, now=NOW + 600, run=Run())
    assert status(base)["state"] == "confirmed" and current(base) == "releases/8"
    assert not (base / "state" / "pending.json").exists() and not (upd / "ok-poll-8").exists()
    assert releases(base) == ["7", "8"]


def test_deadline_rolls_back(up, base, keys):
    swapped(up, base, keys)
    up.tick(base, now=NOW + 3599, run=Run())
    assert status(base)["state"] == "swapped"
    up.tick(base, now=NOW + 3601, run=Run())
    st = status(base)
    assert st["state"] == "rolled_back" and st["seq"] == 8 and st["reason"] == "no check-in within 1 hour"
    assert current(base) == "releases/7" and (base / "state" / "release-seq").read_text() == "7\n"
    assert (base / "state" / "bad-seq").read_text() == "8\n" and releases(base) == ["7"]
    assert not (base / "state" / "pending.json").exists()


def test_one_marker_is_not_enough(up, base, keys):
    swapped(up, base, keys)
    (base / "state" / "update" / "ok-poll-8").touch()
    up.tick(base, now=NOW + 600, run=Run())
    assert status(base)["state"] == "swapped" and (base / "state" / "pending.json").exists()
    up.tick(base, now=NOW + 3601, run=Run())
    assert status(base)["state"] == "rolled_back" and current(base) == "releases/7"


def test_symlinked_markers_do_not_count(up, base, keys, tmp_path):
    swapped(up, base, keys)
    (tmp_path / "x").touch()
    for m in ("ok-poll-8", "ok-upload-8"):
        os.symlink(tmp_path / "x", base / "state" / "update" / m)
    up.tick(base, now=NOW + 600, run=Run())
    assert status(base)["state"] == "swapped"


def test_crash_between_pending_and_swap(up, base, keys):
    (base / "releases" / "8").mkdir()
    (base / "releases" / "8" / "sentinel-probe.py").write_text("# 8\n")
    (base / "state" / "pending.json").write_text(json.dumps({"seq": 8, "previous": 7, "deadline": NOW + 3600}))
    up.tick(base, now=NOW + 60, run=Run())
    st = status(base)
    assert st["state"] == "rolled_back" and st["reason"] == "the swap did not complete"
    assert current(base) == "releases/7" and releases(base) == ["7"]
    assert bad_seq(base) == [] and "8" in backoff(base)          # our crash, not the release's fault


def test_crash_between_swap_and_release_seq(up, base, keys):
    (base / "releases" / "8").mkdir()
    (base / "releases" / "8" / "sentinel-probe.py").write_text("# 8\n")
    os.remove(base / "current")
    os.symlink("releases/8", base / "current")
    (base / "state" / "pending.json").write_text(json.dumps({"seq": 8, "previous": 7, "deadline": NOW + 3600}))
    up.tick(base, now=NOW + 60, run=Run())
    assert (base / "state" / "release-seq").read_text() == "8\n" and (base / "state" / "pending.json").exists()


def test_candidate_waits_while_on_probation(up, base, keys):
    swapped(up, base, keys)
    run = Run()
    hand_over(base, make_files(keys, 9, "1.2.9", min_from_seq=7), seq=9)
    up.tick(base, now=NOW + 60, run=run)
    assert run.calls == [] and current(base) == "releases/8" and status(base)["state"] == "swapped"
    assert not (base / "state" / "update" / "ready").exists() and not (base / "state" / "update" / "cand-9").exists()


# Review I2: none of these is sticky. Unsigned/oversize/other-seq files could come from a compromised Sentinel,
# python and min_from_seq are local: bad-seq stays empty, the seq only waits for the backoff.
BAD = [
    ("bad signature", dict(sign_with="other"), {}, "signature check failed", False),
    ("seq not newer", dict(seq=7), {}, "not newer than the installed seq 7", False),
    ("min_from_seq", dict(min_from_seq=8), {}, "updates only from seq 8", False),
    ("min_python", dict(min_python="3.99"), {}, "needs Python 3.99", False),
    ("needs_reinstall", dict(needs_reinstall=True), {}, "needs a manual reinstall", False),
    ("oversize payload", {}, {"big": True}, "larger than", False),
    ("symlinked file", {}, {"link": True}, "not a regular file", False),
    ("manifest for another seq", dict(manifest_seq=9), {}, "manifest is for seq 9", False),
]


@pytest.mark.parametrize("label, over, how, why, bad", BAD, ids=[b[0] for b in BAD])
def test_refuses_bad_candidates(up, base, keys, tmp_path, label, over, how, why, bad):
    over = dict(over)
    seq = over.pop("seq", 8)
    mseq = over.pop("manifest_seq", seq)
    if over.get("sign_with") == "other":
        over["sign_with"] = keys["other"]
    payload = b"#" * (relsig.MAX_PROBE + 1) if how.get("big") else b"# new\n"
    if how.get("big"):
        files = {"manifest.json": b"{}", "manifest.sig": b"x", "sentinel-probe.py": payload}
    else:
        files = make_files(keys, mseq, "1.2.8", payload=payload, **over)
    cand = hand_over(base, files, seq=seq)
    if how.get("link"):
        outside = tmp_path / "outside.py"
        outside.write_bytes(files["sentinel-probe.py"])
        (cand / "sentinel-probe.py").unlink()
        os.symlink(outside, cand / "sentinel-probe.py")
    run = Run()
    up.tick(base, now=NOW, run=run)
    st = status(base)
    assert st["state"] == "refused" and why in st["reason"], st
    assert run.calls == [] and current(base) == "releases/7" and releases(base) == ["7"]
    assert ((base / "state" / "bad-seq").exists() and str(seq) in (base / "state" / "bad-seq").read_text()) == bad
    assert backoff(base) == {str(seq): NOW + 3600}
    assert not (base / "state" / "update" / "ready").exists() and not cand.exists()


@pytest.mark.parametrize("label", ["ready names another seq", "symlinked candidate dir", "ready is a symlink",
                                   "ready is garbage"])
def test_ignores_bad_handover(up, base, keys, tmp_path, label):
    files = make_files(keys, 8, "1.2.8", min_from_seq=7)
    if label == "ready names another seq":
        hand_over(base, files, ready="9\n")
    elif label == "symlinked candidate dir":
        outside = tmp_path / "outside"
        outside.mkdir()
        for n, d in files.items():
            (outside / n).write_bytes(d)
        (base / "state" / "update").mkdir()
        os.symlink(outside, base / "state" / "update" / "cand-8")
        (base / "state" / "update" / "ready").write_text("8\n")
    elif label == "ready is a symlink":
        hand_over(base, files, ready="")
        (base / "state" / "update" / "ready").unlink()
        (tmp_path / "r").write_text("8\n")
        os.symlink(tmp_path / "r", base / "state" / "update" / "ready")
    else:
        hand_over(base, files, ready="../../8\n")
    run = Run()
    up.tick(base, now=NOW, run=run)
    assert run.calls == [] and current(base) == "releases/7" and releases(base) == ["7"]
    assert not (base / "state" / "update" / "status.json").exists()
    assert list((base / "state" / "update").iterdir()) == []
    if label == "symlinked candidate dir":
        assert sorted(p.name for p in (tmp_path / "outside").iterdir()) == sorted(files)


def test_fresh_candidate_without_ready_is_left_for_the_probe(up, base, keys):
    cand = base / "state" / "update" / "cand-8"
    cand.mkdir(parents=True)
    old = base / "state" / "update" / "cand-5"
    old.mkdir()
    os.utime(old, (NOW - 7200, NOW - 7200))
    os.utime(cand, (NOW - 10, NOW - 10))
    up.tick(base, now=NOW, run=Run())
    assert cand.exists() and not old.exists()


def test_lock_busy_returns_0(up, base, keys):
    hand_over(base, make_files(keys, 8, "1.2.8", min_from_seq=7))
    with open(base / "state" / "update.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run = Run()
        assert up.tick(base, now=NOW, run=run) == 0
    assert run.calls == [] and (base / "state" / "update" / "ready").exists()


def test_verify_cli_output(up, base, keys, tmp_path, capsys):
    d = tmp_path / "rel"
    d.mkdir()
    for n, data in make_files(keys, 8, "1.2.8").items():
        (d / n).write_bytes(data)
    key = base / "release-key.json"
    assert up.main(["--base", str(base), "verify", str(d), "--key", str(key)]) == 0
    assert capsys.readouterr().out == "ok 1.2.8 seq 8\n"
    assert up.main(["--base", str(base), "verify", str(d)]) == 0          # default key: <base>/release-key.json
    capsys.readouterr()
    (d / "sentinel-probe.py").write_bytes(b"# tampered\n")
    assert up.main(["--base", str(base), "verify", str(d)]) == 1
    assert capsys.readouterr().out.startswith("verify failed: ")
    assert up.main(["--base", str(base), "verify", str(tmp_path / "nope")]) == 1


def test_status_cli_and_root_rule(up, base, keys, capsys, monkeypatch):
    assert up.main(["--base", str(base), "status"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["release_seq"] == 7 and st["current"] == 7 and st["pending"] is None
    monkeypatch.setattr(up.os, "geteuid", lambda: 1000)
    assert up.main(["status"]) == 2


@pytest.mark.skipif(not shutil.which("docker"), reason="docker not available")
def test_updater_runs_on_python39(tmp_path):
    """The generated updater compiles and answers on the oldest supported Python."""
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT}:/src:ro", "-e", "PYTHONDONTWRITEBYTECODE=1",
                        "python:3.9-slim", "sh", "-c",
                        "mkdir -p /tmp/b/state && python /src/probe/sentinel-probe-updater.py --base /tmp/b status"
                        " && python /src/probe/sentinel-probe-updater.py --base /tmp/b tick && echo UPDATER-OK"],
                       capture_output=True, text=True, timeout=900)
    if r.returncode == 125 or "Cannot connect to the Docker daemon" in r.stderr:
        pytest.skip(f"docker unusable: {r.stderr[-200:]}")
    assert r.returncode == 0 and r.stdout.strip().endswith("UPDATER-OK"), r.stdout + r.stderr


def test_lock_and_temp_files_never_write_through_links(up, base, tmp_path):
    """Review M2: a symlinked lock, a planted temp hard link and a symlinked state/update are not followed."""
    victim = tmp_path / "victim"
    victim.write_text("keep")
    lock = base / "state" / "update.lock"
    lock.unlink(missing_ok=True)
    lock.symlink_to(victim)
    with pytest.raises(OSError):
        up.tick(base, now=NOW, run=Run(), after_swap=[])
    assert victim.read_text() == "keep"
    lock.unlink()
    # state/update as a symlink to somewhere else: removed, nothing written there
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    upd = base / "state" / "update"
    if upd.exists():
        shutil.rmtree(upd)
    upd.symlink_to(elsewhere)
    assert up.tick(base, now=NOW, run=Run(), after_swap=[]) == 0
    assert not upd.is_symlink() and list(elsewhere.iterdir()) == []
    # a hard link planted at the temp name is replaced, not written through
    target = base / "state" / "release-seq"
    tmp = target.parent / f".{target.name}.{os.getpid()}"
    os.link(victim, tmp)
    up._write(target, b"9\n")
    assert victim.read_text() == "keep" and target.read_bytes() == b"9\n"


def test_backoff_from_a_wrong_clock_is_dropped(up, base):
    """Re-review N1: an entry further away than BACKOFF (clock was ahead when written) does not survive a write."""
    p = base / "state" / "update" / "backoff.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"9": NOW + 10 * 86400, "10": NOW + 600}))
    up.Base(base).backoff(5, NOW)
    assert set(backoff(base)) == {"5", "10"}


def test_selftest_timeout_is_sticky_the_third_time(up, base, keys):
    """Re-review N2 (choice: count, not exponential backoff): a signed seq whose selftest times out is retried after
    the 1 h backoff, and the 3rd timeout of that seq puts it in bad-seq."""
    def run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 300)
    files = make_files(keys, 8, "1.2.8", min_from_seq=7)
    for i in range(3):
        hand_over(base, files)
        up.tick(base, now=NOW + i * 3700, run=run, after_swap=[])
        assert current(base) == "releases/7" and releases(base) == ["7"]
        assert bad_seq(base) == ([] if i < 2 else ["8"]), i
    assert status(base)["reason"] == "selftest failed: no answer within 300 s (3 times: given up)"


@pytest.mark.parametrize("out, counted", [
    (b"selftest step: config\nselftest step: state\nselftest step: bundle\nselftest step: hello\n", False),
    (b"selftest step: config\nselftest step: state\nselftest step: bundle\n", True),
    (None, True),
])
def test_selftest_timeout_in_hello_is_not_counted(up, base, keys, out, counted):
    """Re-review S1: a timeout while talking to Sentinel (last step hello) is Sentinel's doing: transient, never
    one of the 3 strikes. A timeout in a local step still counts."""
    def run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 300, output=out)
    files = make_files(keys, 8, "1.2.8", min_from_seq=7)
    for i in range(3):
        hand_over(base, files)
        up.tick(base, now=NOW + i * 3700, run=run, after_swap=[])
    assert bad_seq(base) == (["8"] if counted else [])
    if not counted:
        assert status(base)["reason"] == "selftest failed: hello: no answer within 300 s"
        assert not (base / "state" / "update" / "timeouts.json").exists()


# --- plain-user layout (install.sh --user) ------------------------------------------------------------------

@pytest.fixture
def user_base(tmp_path, keys):
    """~/.sentinel-probe of a plain user on release 7: `layout` says user, directories 0700."""
    home = tmp_path / "home"
    b = home / ".sentinel-probe"
    (b / "releases" / "7").mkdir(parents=True, mode=0o700)
    (b / "releases" / "7" / "sentinel-probe.py").write_text("# release 7\n")
    os.symlink("releases/7", b / "current")
    (b / "state").mkdir(mode=0o700)
    (b / "state" / "release-seq").write_text("7\n")
    (b / "release-key.json").write_text(relsig.key_json(keys["n"]))
    (b / "config.json").write_text("{}")
    (b / "layout").write_text("user\n")
    for d in (b, b / "releases", b / "releases" / "7"):
        d.chmod(0o700)
    return b


class Spawn:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, cwd):
        self.calls.append((list(cmd), cwd))


def tree(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out[str(p)] = (st.st_mode, st.st_size, st.st_mtime_ns, os.readlink(p) if p.is_symlink() else None)
    return out


def test_updater_user_mode_writes_only_under_base(up, user_base, keys, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("x")
    before = {k: v for k, v in tree(tmp_path).items() if not k.startswith(str(user_base))}
    payload = b"# release 8\n"
    hand_over(user_base, make_files(keys, 8, "1.4.1", payload=payload, min_from_seq=7))
    run, spawn = Run(), Spawn()
    assert up.tick(user_base, now=NOW, run=run, spawn=spawn) == 0
    after = {k: v for k, v in tree(tmp_path).items() if not k.startswith(str(user_base))}
    assert after == before
    assert current(user_base) == "releases/8"
    assert (user_base / "releases" / "8" / "sentinel-probe.py").read_bytes() == payload
    assert (user_base / "releases" / "8").stat().st_mode & 0o777 == 0o700
    assert (user_base / "releases").stat().st_mode & 0o777 == 0o700


def test_updater_user_mode_rejects_bad_signature(up, user_base, keys):
    hand_over(user_base, make_files(keys, 8, "1.4.1", min_from_seq=7, sign_with=keys["other"]))
    run, spawn = Run(), Spawn()
    up.tick(user_base, now=NOW, run=run, spawn=spawn)
    st = status(user_base)
    assert st["state"] == "refused" and "signature" in st["reason"]
    assert current(user_base) == "releases/7" and releases(user_base) == ["7"]
    assert run.calls == [] and spawn.calls == []


def test_updater_user_mode_no_systemctl(up, user_base, keys, tmp_path, monkeypatch):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    monkeypatch.setattr(up.Path, "is_dir", lambda self, _o=Path.is_dir: True if str(self) == "/run/systemd/system"
                        else _o(self))                       # even on a systemd host
    hand_over(user_base, make_files(keys, 8, "1.4.1", payload=b"# release 8\n", min_from_seq=7))
    monkeypatch.setenv("PATH", str(fake_bin))               # no systemctl anywhere on PATH
    run, spawn = Run(), Spawn()
    up.tick(user_base, now=NOW, run=run, spawn=spawn)
    assert status(user_base)["state"] == "swapped" and current(user_base) == "releases/8"
    # the selftest ran with --base (the probe checks the config as this user's), nothing else through run
    assert run.calls == [[str(user_base / "python3"), str(user_base / "releases" / "8" / "sentinel-probe.py"),
                          "--base", str(user_base), "--config", str(user_base / "config.json"), "selftest"]]
    assert not any("systemctl" in " ".join(c) for c, _ in spawn.calls)
    (cmd, cwd), = spawn.calls
    assert cmd[-4:] == [str(user_base / "current" / "sentinel-probe.py"), "--base", str(user_base), "collect"]
    assert cwd == str(user_base)


def test_root_layout_selftest_and_systemctl_unchanged(up, base, keys):
    run, _ = swapped(up, base, keys)
    assert "--base" not in run.calls[0]
    assert run.calls[1] == ["systemctl", "start", "x"]


def test_user_mode_spawn_detaches(up, tmp_path):
    out = tmp_path / "out"
    up._spawn(["/bin/sh", "-c", f"echo $$ > {out}"], str(tmp_path))
    import time
    for _ in range(50):
        if out.exists() and out.read_text().strip():
            break
        time.sleep(0.1)
    assert out.read_text().strip().isdigit()
