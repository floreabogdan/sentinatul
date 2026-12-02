"""Plain-user layout (probe 1.4): ~/.sentinel-probe with file `layout` = user, cron instead of systemd, no root.
The probe never acts there (no actions, no ban, manual updates) and says `needs-root` for what root alone sees."""
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from tests import probeload
ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "probe"
PROBE = ROOT / "probe" / "sentinel-probe.py"
NOT_ROOT = pytest.mark.skipif(os.geteuid() == 0, reason="plain-user mode is tested as a non-root user")


@pytest.fixture
def probe():
    """A fresh module per test: --base rewrites module globals (BASE, STATE, ...)."""
    mod = probeload.load(PROBE, "sentinel_probe_user")
    return mod


def _user_base(tmp_path: Path, cfg_extra: dict | None = None) -> Path:
    base = tmp_path / ".sentinel-probe"
    base.mkdir(mode=0o700)
    os.chmod(base, 0o700)
    (base / "layout").write_text("user\n")
    cfg = json.loads((FIX / "config.json").read_text())
    cfg["project_roots"] = []
    cfg["docker"] = False
    cfg.update(cfg_extra or {})
    path = base / "config.json"
    path.write_text(json.dumps(cfg))
    os.chmod(path, 0o600)
    return base


def test_layout_reads_marker(probe, tmp_path):
    assert probe.layout(tmp_path) == "root"
    (tmp_path / "layout").write_text("user\n")
    assert probe.layout(tmp_path) == "user"
    (tmp_path / "layout").write_text("something else\n")
    assert probe.layout(tmp_path) == "root"


@NOT_ROOT
def test_user_config_must_be_own_uid_0600(probe, tmp_path):
    base = _user_base(tmp_path)
    cfg = probe.load_config(str(base / "config.json"), user_mode=True)
    assert cfg["server"] == "test-srv"
    os.chmod(base / "config.json", 0o640)
    with pytest.raises(probe.ProbeError, match="0600"):
        probe.load_config(str(base / "config.json"), user_mode=True)
    # the root rule still holds outside user mode: a user-owned config is refused
    os.chmod(base / "config.json", 0o600)
    with pytest.raises(probe.ProbeError, match="owned by root"):
        probe.load_config(str(base / "config.json"))


@NOT_ROOT
def test_user_config_refused_in_world_readable_dir(probe, tmp_path):
    base = _user_base(tmp_path)
    os.chmod(base, 0o755)
    with pytest.raises(probe.ProbeError, match="0700"):
        probe.load_config(str(base / "config.json"), user_mode=True)
    os.chmod(base, 0o700)
    # a symlinked config is never read
    (base / "link.json").symlink_to(base / "config.json")
    with pytest.raises(probe.ProbeError):
        probe.load_config(str(base / "link.json"), user_mode=True)


@NOT_ROOT
def test_user_mode_forces_no_actions_no_ban(probe, tmp_path):
    base = _user_base(tmp_path, {"actions": ["ban_ip", "remove_key"], "ban": "firewall", "updates": "auto"})
    cfg = probe.load_config(str(base / "config.json"), user_mode=True)
    assert cfg["actions"] == [] and cfg["ban"] == "none" and cfg["updates"] == "manual"
    assert probe.user_mode_overrides({"actions": ["x"], "ban": "nginx", "updates": "off"}) == \
        {"actions": [], "ban": "none", "updates": "manual"}


@NOT_ROOT
def test_collect_as_user_reports_needs_root_for_root_collectors(probe, tmp_path, monkeypatch):
    base = _user_base(tmp_path)
    out = tmp_path / "out"
    seen = {}

    def fake_upload(cfg, path):
        import tarfile
        with tarfile.open(path) as t:
            seen["caps"] = json.load(t.extractfile("capabilities.json"))
        return 200

    monkeypatch.setattr(probe, "upload", fake_upload)
    monkeypatch.setattr(probe, "audit_data", lambda cfg, compose_files=None: (
        probe.note("sshd_config", "denied", "sshd -T needs root"),
        probe.note("sudoers", "denied", "/etc/sudoers not readable"),
        probe.note("ssh_keys", "ok"), probe.note("ssh_keys.others", "denied", "only this user's ~/.ssh"),
        {"as_root": False})[-1])
    monkeypatch.setattr(probe, "classify", lambda host, audit, dock=None: None)
    monkeypatch.setattr(probe, "host_facts", lambda: {})
    rc = probe.main(["--base", str(base), "collect", "--kind", "audit"])
    assert rc == 0, rc
    cols = seen["caps"]["collectors"]
    assert cols["sshd_config"]["status"] == "needs-root"
    assert cols["sudoers"]["status"] == "needs-root"
    assert cols["ssh_keys.others"]["status"] == "needs-root"
    assert cols["ssh_keys"]["status"] == "ok"
    assert cols["protections"]["status"] == "needs-root"           # probe 1.7: cscli and the ruleset need root
    errors_root = cols.get("errors", {}).get("status") == "needs-root"   # plan 04: container logs need root
    assert seen["caps"]["counts"]["needs-root"] == 4 + errors_root and seen["caps"]["counts"]["denied"] == 0
    assert (base / "state").is_dir() and not out.exists()


@NOT_ROOT
def test_root_layout_still_refuses_non_root(probe, tmp_path, capsys):
    base = _user_base(tmp_path)
    (base / "layout").unlink()
    rc = probe.main(["--base", str(base), "collect"])
    assert rc == 2
    err = capsys.readouterr().err
    # a user-owned config in a root layout is refused before anything else; without --base the message is the old one
    assert "owned by root" in err or "run as root" in err
    shutil.copy(base / "config.json", tmp_path / "c.json")
    rc = probe.main(["--config", str(tmp_path / "c.json"), "collect"])
    assert rc == 2


@NOT_ROOT
def test_root_layout_message_unchanged(probe, tmp_path, capsys, monkeypatch):
    base = _user_base(tmp_path)
    (base / "layout").unlink()
    monkeypatch.setattr(probe, "load_config", lambda path, dry_run=False, user_mode=False: {"server": "x"})
    assert probe.main(["--base", str(base), "collect"]) == 2
    assert "sentinel-probe: run as root (or use --dry-run --out DIR)" in capsys.readouterr().err


@NOT_ROOT
def test_user_mode_poll_and_selftest_allowed(probe, tmp_path, monkeypatch):
    base = _user_base(tmp_path)
    calls = []
    monkeypatch.setattr(probe, "poll", lambda cfg, state, cfg_path=None: calls.append((cfg["actions"], str(state))) or 0)
    assert probe.main(["--base", str(base), "poll"]) == 0
    assert calls == [([], str(base / "state"))]
    got = {}
    monkeypatch.setattr(probe, "selftest", lambda path, root=True: got.setdefault("path", path) and 0)
    assert probe.main(["--base", str(base), "selftest"]) == 0
    assert got["path"] == str(base / "config.json")


@NOT_ROOT
def test_user_mode_decommission_never_calls_systemctl(probe, tmp_path, monkeypatch):
    base = _user_base(tmp_path)
    probe.set_base(base)
    runs = []
    import datetime as dt
    rc = probe.decommission({"server": "test-srv", "ban": "none"}, base / "state", lambda cmd, t: runs.append(cmd) or (0, ""),
                            lambda *a: (200, b"{}"), dt.datetime.now(dt.timezone.utc), "alix", str(base / "config.json"))
    assert rc == 0
    assert not [c for c in runs if c and c[0] == "systemctl"]
    text = (base / probe.DECOMMISSIONED).read_text()
    assert "--uninstall --user" in text and "systemctl" not in text
    assert json.loads((base / "config.json").read_text())["token"] == ""



@NOT_ROOT
def test_indicator_memory_committed_only_after_200(probe, tmp_path, monkeypatch):
    """Review I1: a bundle that never reached Sentinel must not become the memory of what was reported."""
    base = _user_base(tmp_path, {"indicators": {"enabled": True}})
    codes = [(500, {}), (200, {"ok": True, "indicators": "dropped"}), (200, {"ok": True, "indicators": "stored"})]
    sent = []

    def fake_upload(cfg, path):
        import tarfile
        with tarfile.open(path) as t:
            sent.append(json.load(t.extractfile("indicators.json")))
        code, reply = codes.pop(0)
        probe.UPLOAD_REPLY.clear()
        probe.UPLOAD_REPLY.update(reply)
        return code

    def area(run):
        run.find("crontab", "crontab-new-line", "medium", "crontab:u", "a" * 64, "x")
        return probe.area_result("ok")

    monkeypatch.setattr(probe, "upload", fake_upload)
    monkeypatch.setattr(probe, "audit_data", lambda cfg, compose_files=None: {"as_root": False})
    monkeypatch.setattr(probe, "classify", lambda host, audit, dock=None: None)
    monkeypatch.setattr(probe, "host_facts", lambda: {})
    monkeypatch.setattr(probe, "AREAS", {a: (lambda run: probe.area_result("ok")) for a in probe.IND_AREAS})
    probe.AREAS["crontab"] = area
    known = base / "state" / "indicators" / "known.json"
    assert probe.main(["--base", str(base), "collect", "--kind", "audit"]) == 1          # HTTP 500
    assert not known.exists() and (base / "state" / "indicators" / "known.json.next").exists()
    # review round 2 M3: 200, but Sentinel dropped the indicators (switched off there): not remembered either
    assert probe.main(["--base", str(base), "collect", "--kind", "audit"]) == 0
    assert not known.exists() and not (base / "state" / "indicators" / "known.json.next").exists()
    assert probe.main(["--base", str(base), "collect", "--kind", "audit"]) == 0          # HTTP 200, stored
    assert known.exists() and not (base / "state" / "indicators" / "known.json.next").exists()
    assert json.loads(known.read_text())["v"] == 1
    assert [f["rule"] for s in sent for f in s["findings"]] == ["crontab-new-line"] * 3   # reported until stored


def test_switched_off_indicators_leave_no_staged_memory(probe, tmp_path, monkeypatch):
    """Review round 2 M3: memory staged by a bundle that never got through is thrown away when indicators are
    off, so switching them on later cannot commit it with another bundle."""
    state = tmp_path / "state"
    probe.IndState(state).stage("known.json", {"v": 1})
    probe.IndState(state).stage("samples-sent.json", {"sent": {}})
    staging = tmp_path / "staging"
    staging.mkdir()
    assert probe.indicator_bundle({"indicators": {"enabled": False}}, staging, state, []) is None
    assert sorted(os.listdir(state / "indicators")) == []
    probe.commit_indicator_state(state, {"indicators": "stored"})                   # nothing left to commit
    assert not (state / "indicators" / "known.json").exists()


def test_upload_keeps_sentinels_answer(probe, monkeypatch):
    class R:
        status = 200

        def __init__(self, body):
            self.body = body

        def read(self, n):
            return self.body[:n]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def __init__(self, body):
            self.body = body

        def open(self, req, timeout=0):
            return R(self.body)

    for body, want in ((b'{"ok": true, "indicators": "stored"}', {"ok": True, "indicators": "stored"}),
                       (b"not json", {}), (b"[1]", {}), (b"", {})):
        monkeypatch.setattr(probe.urllib.request, "build_opener", lambda *a, b=body: Opener(b))
        assert probe.upload({"url": "https://s.example", "token": "t"}, probe.Path(__file__)) == 200
        assert probe.UPLOAD_REPLY == want


def test_user_layout_refuses_root(probe, tmp_path, monkeypatch):
    """Review M11c: root running a plain user's copy is refused before anything is read."""
    base = _user_base(tmp_path)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    called = []
    monkeypatch.setattr(probe, "collect", lambda a: called.append(a) or 0)
    assert probe.main(["--base", str(base), "collect"]) == 2
    assert called == []
