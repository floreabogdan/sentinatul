"""probe-install-keys B5-B9: the probe side of pause / decommission / set-token, the hourly poll without
actions, the nginx-proxy ban removal and Lynis.

Everything runs against fakes (http, runner, STATE in tmp_path): no real systemctl, nginx or docker."""
import datetime as dt
import importlib.util
import json
import os
import types
from pathlib import Path

import pytest

from tests import probeload
from tests.test_probe_actions import FakeBan, Runner, agent_for, cfg_for, item

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probe" / "sentinel-probe.py"
NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(scope="module")
def probe():
    mod = probeload.load(PROBE, "sentinel_probe_commands")
    return mod


class Web:
    """Fake Sentinel: the poll answer (items + response headers); records every request."""

    def __init__(self, items=None, headers=None, code=200, post_code=200):
        self.items, self.headers, self.code, self.post_code = items or [], headers or {}, code, post_code
        self.gets, self.posts = [], []

    def __call__(self, method, path, body=None, headers=None):
        if method == "GET":
            self.gets.append((path, dict(headers or {})))
            return self.code, json.dumps({"items": self.items}).encode(), dict(self.headers)
        self.posts.append((path, body))
        return self.post_code, b'{"ok": true}', {}


def state_of(tmp_path):
    s = tmp_path / "state"
    s.mkdir(exist_ok=True)
    return s


def do_poll(probe, tmp_path, web, cfg=None, ban=None, now=NOW, fetch=None):
    st = state_of(tmp_path)
    agent = agent_for(probe, tmp_path, Runner(), ban=ban)
    return probe.poll(cfg or cfg_for(), st, agent, web, now, fetch=fetch or (lambda *a, **k: None))


def sent_status(web):
    return json.loads(web.gets[-1][1]["X-Probe-Status"])


# ---------------------------------------------------------------- B5: hourly poll, pause, resume

@pytest.fixture
def main_env(probe, tmp_path, monkeypatch):
    """main() with STATE in tmp_path, running as root, a config from cfg_for and poll() recorded."""
    st = state_of(tmp_path)
    cfg = {"value": cfg_for()}
    polls = []
    monkeypatch.setattr(probe, "STATE", st)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    # plan 04: a root probe with `beat` on polls every minute; these are the 1.x pacing tests
    monkeypatch.setattr(probe, "load_config", lambda path, dry_run=False: {"beat": False, **cfg["value"]})
    monkeypatch.setattr(probe, "poll", lambda c, state=None, *a, **k: polls.append(c) or 0)
    return types.SimpleNamespace(state=st, cfg=cfg, polls=polls)


def test_main_polls_hourly_without_actions(probe, main_env):
    main_env.cfg["value"] = cfg_for(actions=[], updates="off")
    assert probe.main(["poll"]) == 0
    assert len(main_env.polls) == 1                      # 1.2 returned here without asking Sentinel at all
    assert (main_env.state / "hourly-poll").exists()


def test_main_skips_poll_within_hour(probe, main_env):
    main_env.cfg["value"] = cfg_for(actions=[], updates="off")
    probe.main(["poll"])
    probe.main(["poll"])
    assert len(main_env.polls) == 1
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=61)).timestamp()
    os.utime(main_env.state / "hourly-poll", (old, old))
    probe.main(["poll"])
    assert len(main_env.polls) == 2


def test_main_polls_every_minute_with_actions(probe, main_env):
    for _ in range(3):
        probe.main(["poll"])
    assert len(main_env.polls) == 3
    main_env.cfg["value"] = cfg_for(actions=[], updates="manual")      # updates on: every minute too
    probe.main(["poll"])
    assert len(main_env.polls) == 4


def test_poll_due(probe, tmp_path):
    st = state_of(tmp_path)
    assert probe.poll_due(st, "x-poll", 3600, NOW)
    assert not probe.poll_due(st, "x-poll", 3600, NOW + dt.timedelta(minutes=59))
    assert probe.poll_due(st, "x-poll", 3600, NOW + dt.timedelta(minutes=61))
    assert oct((st / "x-poll").stat().st_mode & 0o777) == "0o600"


def test_pause_header_writes_marker(probe, tmp_path, capsys):
    web = Web(headers={"x-probe-command": "pause"})
    assert do_poll(probe, tmp_path, web) == 0
    marker = tmp_path / "state" / "paused"
    assert marker.exists() and oct(marker.stat().st_mode & 0o777) == "0o600"
    assert "paused by Sentinel" in capsys.readouterr().out


def test_paused_collect_exits_zero_without_bundle(probe, main_env, monkeypatch, capsys):
    (main_env.state / "paused").write_text("x")

    def no_bundle(*a, **k):
        raise AssertionError("no bundle while paused")
    monkeypatch.setattr(probe, "build_bundle", no_bundle)
    monkeypatch.setattr(probe, "upload", no_bundle)
    assert probe.main(["collect"]) == 0
    assert "paused" in capsys.readouterr().out


def test_paused_poll_runs_no_items(probe, tmp_path):
    ban = FakeBan()
    web = Web(items=[item()], headers={"x-probe-command": "pause"})
    fetched = []
    assert do_poll(probe, tmp_path, web, ban=ban, fetch=lambda *a, **k: fetched.append(a)) == 0
    assert ban.published == [] and web.posts == []       # nothing ran, nothing reported
    web.headers["x-probe-release"] = "8; kind=update"
    do_poll(probe, tmp_path, web, ban=ban, fetch=lambda *a, **k: fetched.append(a))
    assert fetched == []                                  # no self-update while paused


def test_paused_poll_throttled_hourly(probe, main_env):
    (main_env.state / "paused").write_text("x")
    probe.main(["poll"])
    probe.main(["poll"])
    assert len(main_env.polls) == 1
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=61)).timestamp()
    os.utime(main_env.state / "paused-poll", (old, old))
    probe.main(["poll"])
    assert len(main_env.polls) == 2


def test_resume_removes_marker(probe, tmp_path, capsys):
    do_poll(probe, tmp_path, Web(headers={"x-probe-command": "pause"}))
    assert sent_status_state(probe, tmp_path) == "paused"
    ban = FakeBan(tmp_path / "state")
    web = Web(items=[item()])
    assert do_poll(probe, tmp_path, web, ban=ban) == 0
    assert not (tmp_path / "state" / "paused").exists()
    assert "resumed" in capsys.readouterr().out
    assert len(web.posts) == 1                            # the item runs again in the same poll


def sent_status_state(probe, tmp_path):
    web = Web(headers={"x-probe-command": "pause"})
    do_poll(probe, tmp_path, web)
    return sent_status(web)["state"]


def test_unknown_command_ignored(probe, tmp_path, capsys):
    web = Web(items=[item()], headers={"x-probe-command": "reboot\nnow"})
    ban = FakeBan(tmp_path / "state")
    assert do_poll(probe, tmp_path, web, ban=ban) == 0
    assert not (tmp_path / "state" / "paused").exists()
    out = capsys.readouterr().out
    assert "unknown command" in out and "reboot now" in out
    assert len(web.posts) == 1                            # the poll goes on as usual
    do_poll(probe, tmp_path, Web(headers={"x-probe-command": "reboot\nnow"}))
    assert "unknown command" not in capsys.readouterr().out     # logged once a day


def test_status_reports_state_and_commands(probe, tmp_path):
    st = state_of(tmp_path)
    s = probe.status(cfg_for(actions=[], beat=False), None, st)     # beat is on by default only as root (CI)
    words = [w for w in s["commands"] if w not in ("reads", "again", "actions2", "dict")]  # plans 05, 06, 09
    assert s["state"] == "running" and words == ["pause", "decommission", "set-token", "rescan", "meta"]
    assert "reads" in s["commands"] and s["commands"][-1] == "meta"
    (st / "paused").write_text("x")
    assert probe.status(cfg_for(actions=[], beat=False), None, st)["state"] == "paused"


def test_status_still_fits_status_max(probe, tmp_path):
    from sentinel import servers
    st = state_of(tmp_path)
    (st / "release-seq").write_text("12345\n")
    agent = agent_for(probe, tmp_path, Runner())
    big = probe.status(cfg_for(actions=list(probe.KINDS), beat=False), agent, st)
    raw = json.dumps(big, separators=(",", ":"), sort_keys=True)
    assert len(raw) < servers.STATUS_MAX
    cleaned = servers.parse_status(raw)
    words = [w for w in cleaned["commands"] if w not in ("reads", "again", "actions2", "dict")]  # plans 05, 06, 09
    assert cleaned["state"] == "running" and words == ["pause", "decommission", "set-token", "rescan", "meta"]


# ---------------------------------------------------------------- B6: uninstall-ban for nginx-proxy

def proxy_dir(probe, tmp_path, blocks=None):
    conf = tmp_path / "proxy" / "conf"
    conf.mkdir(parents=True)
    (conf / probe.BLOCK_FILE).write_text(probe.NginxProxyBan.render(blocks or {"45.148.10.7": {"id": "r1"}}))
    return conf


def test_uninstall_ban_nginx_proxy_empties_map(probe, tmp_path):
    conf = proxy_dir(probe, tmp_path)
    runner = Runner()
    cfg = cfg_for(ban="nginx-proxy", proxy_conf=str(conf), proxy_container="px")
    assert probe.uninstall_ban(cfg, state_of(tmp_path), runner) == 0
    text = (conf / probe.BLOCK_FILE).read_text()
    assert "45.148.10.7" not in text and "default 0;" in text           # the map stays, empty (vhost uses it)
    assert runner.calls == [["docker", "exec", "px", "nginx", "-t"], ["docker", "exec", "px", "nginx", "-s", "reload"]]


def test_uninstall_ban_nginx_proxy_reload_failure_restores(probe, tmp_path, capsys):
    conf = proxy_dir(probe, tmp_path)
    before = (conf / probe.BLOCK_FILE).read_text()
    runner = Runner([(["docker", "exec", "px", "nginx", "-s"], (1, "reload: no such container"))])
    cfg = cfg_for(ban="nginx-proxy", proxy_conf=str(conf), proxy_container="px")
    assert probe.uninstall_ban(cfg, state_of(tmp_path), runner) == 1
    assert (conf / probe.BLOCK_FILE).read_text() == before
    assert "reload" in capsys.readouterr().out
    ok, detail = probe.NginxProxyBan(str(conf), "px", runner).clear()
    assert not ok and "no such container" in detail


def test_uninstall_ban_nginx_proxy_without_map(probe, tmp_path):
    conf = tmp_path / "proxy" / "conf"
    conf.mkdir(parents=True)
    runner = Runner()
    ok, detail = probe.NginxProxyBan(str(conf), "px", runner).clear()
    assert ok and runner.calls == [] and not (conf / probe.BLOCK_FILE).exists()


def test_uninstall_ban_firewall_unchanged(probe, tmp_path):
    runner = Runner()
    assert probe.uninstall_ban(cfg_for(ban="firewall"), state_of(tmp_path), runner) == 0
    assert runner.calls and all(c[0] in ("iptables", "ip6tables", "iptables-save", "ip6tables-save")
                                or c[:2] == ["docker", "info"] or "iptables" in " ".join(c) for c in runner.calls)


# ---------------------------------------------------------------- B7: decommission

@pytest.fixture
def dec(probe, tmp_path, monkeypatch):
    """A probe home in tmp_path: BASE with config.json (token set), state/; a runner and Sentinel that record
    the order of the steps."""
    base = tmp_path / "opt"
    st = base / "state"
    st.mkdir(parents=True)
    cfg = cfg_for(ban="none", actions=[])
    cfg_path = base / "config.json"
    cfg_path.write_text(json.dumps(cfg))
    os.chmod(cfg_path, 0o600)
    monkeypatch.setattr(probe, "BASE", base)
    monkeypatch.setattr(probe, "STATE", st)
    steps = []

    def token():
        return json.loads(cfg_path.read_text())["token"]

    class Sys(Runner):
        def __call__(self, cmd, timeout=120, keep=1500, user=None):
            if cmd[0] == "systemctl":
                steps.append(("systemctl", cmd[1], token()))
            return super().__call__(cmd, timeout, keep, user)

    class Report(Web):
        def __call__(self, method, path, body=None, headers=None):
            if method == "POST":
                steps.append(("report", (base / "DECOMMISSIONED.txt").exists(), token()))
            return super().__call__(method, path, body, headers)

    return types.SimpleNamespace(base=base, state=st, cfg=cfg, cfg_path=cfg_path, steps=steps, Sys=Sys,
                                 Report=Report, token=token)


def run_dec(probe, d, runner=None, web=None, by="alix"):
    runner = runner or d.Sys()
    web = web or d.Report()
    rc = probe.decommission(d.cfg, d.state, runner, web, NOW, by, str(d.cfg_path))
    return rc, runner, web


def text_of(d):
    return (d.base / "DECOMMISSIONED.txt").read_text()


def test_decommission_order(probe, dec):
    rc, runner, web = run_dec(probe, dec)
    assert rc == 0
    # the text exists before the report, the report goes with the old token, the token is blank before systemctl
    assert dec.steps == [("report", True, "sp_TEST"), ("systemctl", "disable", "")]
    assert web.posts == [("/api/probe/v1/decommissioned", {"ban_removed": True, "detail": "nothing to remove "
                                                           "for ban method none", "timers": "pending"})]
    assert runner.calls[-1] == ["systemctl", "disable", "--now", "sentinel-probe.timer", "sentinel-probe-poll.timer",
                                "sentinel-probe-update.timer", "sentinel-probe-update.path"]


def test_decommission_text_has_uninstall_command(probe, dec):
    run_dec(probe, dec)
    t = text_of(dec)
    assert "sh /opt/sentinel-probe/install.sh --uninstall" in t
    assert "server birch, requested by alix" in t and "2026-11-25 12:00 UTC" in t
    assert "rm -rf /opt/sentinel-probe && systemctl daemon-reload" in t
    assert "Ban rules: removed" in t
    assert oct((dec.base / "DECOMMISSIONED.txt").stat().st_mode & 0o777) == "0o644"


def test_decommission_text_reports_ban_not_removed(probe, dec, tmp_path):
    conf = tmp_path / "proxy" / "conf"
    conf.mkdir(parents=True)
    (conf / probe.BLOCK_FILE).write_text(probe.NginxProxyBan.render({"45.148.10.7": {"id": "r1"}}))
    dec.cfg.update(ban="nginx-proxy", proxy_conf=str(conf), proxy_container="px")
    runner = dec.Sys([(["docker", "exec", "px", "nginx", "-s"], (1, "container gone"))])
    rc, _, web = run_dec(probe, dec, runner=runner)
    assert "Ban rules: NOT removed" in text_of(dec) and "container gone" in text_of(dec)
    assert web.posts[0][1]["ban_removed"] is False and "container gone" in web.posts[0][1]["detail"]
    assert dec.token() == ""                       # the rest still happens


def test_decommission_report_failure_still_finishes(probe, dec, capsys):
    rc, runner, _ = run_dec(probe, dec, web=dec.Report(post_code=0))
    assert rc == 1 and dec.token() == ""
    assert ["systemctl", "disable"] == runner.calls[-1][:2]
    assert "report not accepted" in capsys.readouterr().out


def test_decommission_blanks_token_0600(probe, dec):
    run_dec(probe, dec)
    data = json.loads(dec.cfg_path.read_text())
    assert data["token"] == "" and data["server"] == "birch" and data["url"] == dec.cfg["url"]
    assert oct(dec.cfg_path.stat().st_mode & 0o777) == "0o600"


def test_decommission_systemctl_fallback_mask_runtime(probe, dec):
    runner = dec.Sys([(["systemctl", "disable"], (1, "Read-only file system"))])
    rc, runner, _ = run_dec(probe, dec, runner=runner)
    assert runner.calls[-1][:4] == ["systemctl", "mask", "--runtime", "--now"]
    assert "after a reboot" in text_of(dec)
    assert rc == 0


def test_decommission_from_poll_header(probe, dec, monkeypatch):
    web = dec.Report(items=[item()], headers={"x-probe-command": "decommission", "x-probe-command-by": "alix\x07"})
    agent = agent_for(probe, dec.base, dec.Sys())
    assert probe.poll(dec.cfg, dec.state, agent, web, NOW, fetch=lambda *a, **k: None,
                      cfg_path=str(dec.cfg_path)) == 0
    assert "requested by Sentinel" in text_of(dec)            # a name with a control character is not used
    assert [p[0] for p in web.posts] == ["/api/probe/v1/decommissioned"]      # no item ran


def test_main_noop_after_decommission(probe, dec, monkeypatch, capsys):
    run_dec(probe, dec)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)

    def never(*a, **k):
        raise AssertionError("must not run after decommission")
    for name in ("poll", "collect", "selftest", "load_config"):
        monkeypatch.setattr(probe, name, never)
    for argv in (["poll"], ["collect"], ["selftest"], ["collect", "--dry-run", "--out", "/tmp/x"]):
        assert probe.main(argv) == 0
    assert "decommissioned" in capsys.readouterr().out


def test_uninstall_ban_still_runs_after_decommission(probe, dec, monkeypatch):
    run_dec(probe, dec)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe, "load_config", lambda path, dry_run=False: dict(dec.cfg))
    ran = []
    monkeypatch.setattr(probe, "uninstall_ban", lambda cfg, state=None, runner=None: ran.append(cfg) or 0)
    assert probe.main(["uninstall-ban"]) == 0 and ran


def test_decommission_deletes_no_files(probe, dec):
    (dec.state / "blocklist.json").write_text("{}")
    (dec.base / "current").mkdir()
    (dec.base / "current" / "sentinel-probe.py").write_text("x")
    before = {p for p in dec.base.rglob("*")}
    run_dec(probe, dec)
    after = {p for p in dec.base.rglob("*")}
    assert before <= after and after - before == {dec.base / "DECOMMISSIONED.txt"}


# ---------------------------------------------------------------- B8: Lynis when configured

@pytest.fixture
def quiet_audit(probe, monkeypatch, tmp_path):
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: None)
    for name in ("users", "ssh_keys", "sudoers", "sshd_config", "logins", "fail2ban", "listeners", "firewall", "certs"):
        monkeypatch.setattr(probe, name, lambda *a, **k: {})
    monkeypatch.setattr(probe, "STATE", tmp_path / "state")
    probe.CAPS.clear()
    ran = []
    monkeypatch.setattr(probe, "lynis", lambda tool, state, *a: ran.append((tool, state)) or
                        {"ran": "x", "version": "3.0.9", "hardening_index": 71, "tests": 250,
                         "warnings": [], "suggestions": []})
    return ran


def fake_lynis_dir(tmp_path):
    d = tmp_path / "lynis"
    d.mkdir()
    exe = d / "lynis"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    return d


def test_audit_data_runs_lynis_when_configured(probe, quiet_audit, monkeypatch, tmp_path):
    d = fake_lynis_dir(tmp_path)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe, "trusted_tool", lambda path: path)
    a = probe.audit_data({"lynis": str(d)})
    assert a["lynis"]["hardening_index"] == 71
    assert quiet_audit == [(str(d), tmp_path / "state" / "lynis")]
    assert probe.CAPS["lynis"]["status"] == "ok"


def test_audit_data_lynis_none_without_config(probe, quiet_audit, monkeypatch, tmp_path):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    assert probe.audit_data({})["lynis"] is None and quiet_audit == []
    d = fake_lynis_dir(tmp_path)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 1000)              # not root: never
    assert probe.audit_data({"lynis": str(d)})["lynis"] is None and quiet_audit == []


def test_audit_data_lynis_refuses_untrusted_tool(probe, quiet_audit, monkeypatch, tmp_path):
    d = fake_lynis_dir(tmp_path)          # owned by the test user, not root: root must not run it
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    assert probe.audit_data({"lynis": str(d)})["lynis"] is None and quiet_audit == []
    assert probe.CAPS["lynis"]["status"] == "denied"


def test_capability_report_lists_lynis_gap(probe, quiet_audit, monkeypatch):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    probe.audit_data({})
    rep = probe.capability_report()
    assert rep["collectors"]["lynis"]["status"] == "missing-tool"
    assert rep["collectors"]["lynis"]["reason"] == "Lynis is not configured"


def test_trusted_tool(probe, tmp_path):
    d = fake_lynis_dir(tmp_path)
    assert not probe.trusted_tool(str(d))                 # not root's
    assert not probe.trusted_tool(str(tmp_path / "missing"))
    sh = os.path.realpath("/bin/sh")
    ok = all(os.lstat(p).st_uid == 0 and not os.lstat(p).st_mode & 0o022 for p in ("/", os.path.dirname(sh), sh))
    assert probe.trusted_tool(sh) == (sh if ok else None)


def test_trusted_tool_reviewer_repro(probe, tmp_path):
    """review I-2 (/tmp/rvik/lynis_repro.py): a user's directory with lynis -> /usr/bin/true passed before."""
    d = tmp_path / "userdir"
    d.mkdir()
    (d / "lynis").symlink_to("/usr/bin/true")
    assert probe.trusted_tool(str(d)) is None and probe.trusted_tool(str(d / "lynis")) is None


class FakeStat:
    def __init__(self, mode, uid):
        self.st_mode, self.st_uid = mode, uid


@pytest.fixture
def as_root(tmp_path):
    """lstat as if the test user were root: outside tmp_path everything is root-only; under it the test user's
    files are root's, those in `foreign` belong to uid 1000; modes (and symlinks) are the real ones."""
    foreign = set()

    def lstat(p):
        st = os.lstat(p)
        if not str(p).startswith(str(tmp_path)):
            return FakeStat(st.st_mode & ~0o022, 0)
        return FakeStat(st.st_mode, 1000 if str(p) in foreign else 0)
    lstat.foreign = foreign
    return lstat


def lynis_tree(tmp_path):
    d = fake_lynis_dir(tmp_path)
    (d / "include").mkdir()
    (d / "include" / "functions").write_text("x\n")
    (d / "plugins").mkdir()
    for p in (d, d / "include", d / "plugins"):
        p.chmod(0o755)
    (d / "include" / "functions").chmod(0o644)
    tmp_path.chmod(0o755)
    return d


def test_trusted_tool_whole_tree(probe, tmp_path, as_root):
    d = lynis_tree(tmp_path)
    assert probe.trusted_tool(str(d), lstat=as_root) == str(d)
    assert probe.trusted_tool(str(d / "lynis"), lstat=as_root) == str(d / "lynis")
    as_root.foreign.add(str(d / "include" / "functions"))          # a user's file lynis would source
    assert probe.trusted_tool(str(d), lstat=as_root) is None
    as_root.foreign.clear()
    (d / "plugins").chmod(0o777)                                   # writable by others
    assert probe.trusted_tool(str(d), lstat=as_root) is None
    (d / "plugins").chmod(0o755)
    (d / "plugins" / "x").symlink_to("/etc/passwd")                # no symlink inside the tree
    assert probe.trusted_tool(str(d), lstat=as_root) is None


def test_trusted_tool_symlinks_and_owners(probe, tmp_path, as_root):
    d = lynis_tree(tmp_path)
    (tmp_path / "link").symlink_to(d)                              # a symlink on the way
    assert probe.trusted_tool(str(tmp_path / "link"), lstat=as_root) is None
    assert probe.trusted_tool(str(tmp_path / "link" / "lynis"), lstat=as_root) is None
    as_root.foreign.add(str(d))                                    # the directory is a user's
    assert probe.trusted_tool(str(d), lstat=as_root) is None
    assert probe.trusted_tool(str(d / "lynis"), lstat=as_root) is None    # the file is root's, its directory not
    as_root.foreign.clear()
    (d / "lynis").unlink()
    (d / "lynis").symlink_to("/usr/bin/true")                      # the reviewer's case, root-owned directory
    assert probe.trusted_tool(str(d), lstat=as_root) is None
    for bad in ("relative/lynis", str(d) + "/../lynis", str(d) + "/", ""):
        assert probe.trusted_tool(bad, lstat=as_root) is None, bad


def test_trusted_tool_tree_bounded(probe, tmp_path, as_root, monkeypatch):
    d = lynis_tree(tmp_path)
    monkeypatch.setattr(probe, "TOOL_TREE_MAX", 3)
    assert probe.trusted_tool(str(d), lstat=as_root) is None


@pytest.mark.parametrize("form", ["dir", "exe"])
def test_lynis_runs_in_its_own_directory(probe, monkeypatch, tmp_path, form):
    """review R2-1: Lynis loads ./include and ./db from its working directory: the tarball's own directory, or /
    for a single executable, never the caller's cwd; stdin /dev/null."""
    d = fake_lynis_dir(tmp_path)
    tool = str(d) if form == "dir" else str(d / "lynis")
    seen = []
    monkeypatch.setattr(probe, "run", lambda cmd, **kw: seen.append((cmd, kw)) or "")
    monkeypatch.chdir(tmp_path)
    probe.lynis(tool, tmp_path / "state")
    assert seen and seen[0][0][0] == str(d / "lynis") and seen[0][0][1:3] == ["audit", "system"]
    assert seen[0][1]["cwd"] == (str(d) if form == "dir" else "/")


def test_run_has_no_stdin_and_takes_cwd(probe, tmp_path):
    out = probe.run(["sh", "-c", "pwd; cat"], cwd=str(tmp_path))
    assert out == f"{os.path.realpath(tmp_path)}\n"           # cat got /dev/null: no wait, no input


def test_lynis_runs_the_checked_path(probe, quiet_audit, monkeypatch, tmp_path):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe, "trusted_tool", lambda path: "/opt/lynis")
    probe.audit_data({"lynis": "/opt/lynis"})
    assert quiet_audit == [("/opt/lynis", tmp_path / "state" / "lynis")]


# ---------------------------------------------------------------- B9: set-token

GOOD = "sp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0_-x"


@pytest.fixture
def cfg_file(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg_for(token="sp_OLDOLDOLDOLDOLDOLDOLDOLD"), indent=2))
    os.chmod(p, 0o600)
    return p


class Hello:
    def __init__(self, code):
        self.code, self.calls = code, []

    def __call__(self, method, path, token):
        self.calls.append((method, path, token))
        return self.code, b"{}", {}


def test_set_token_accepted_rewrites_config_0600(probe, cfg_file, capsys):
    hello = Hello(200)
    assert probe.set_token(str(cfg_file), GOOD, hello, root=False) == 0
    assert hello.calls == [("GET", "/api/probe/v1/hello", GOOD)]
    data = json.loads(cfg_file.read_text())
    assert data["token"] == GOOD and data["server"] == "birch"
    assert oct(cfg_file.stat().st_mode & 0o777) == "0o600"
    assert [p.name for p in cfg_file.parent.iterdir() if p.name.startswith(".")] == []    # no temp file left


def test_set_token_refused_keeps_old_config(probe, cfg_file, capsys):
    before = cfg_file.read_bytes()
    for code in (401, 0, 500):
        assert probe.set_token(str(cfg_file), GOOD, Hello(code), root=False) == 1
    assert cfg_file.read_bytes() == before
    assert "Sentinel did not accept the key" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["", "sp_short", "xx_" + "a" * 30, "sp_" + "a" * 129, "sp_" + "a" * 30 + " ",
                                 "sp_" + "a" * 20 + "\n" + "b"])
def test_set_token_bad_shape_exit_2(probe, cfg_file, bad):
    hello = Hello(200)
    assert probe.set_token(str(cfg_file), bad, hello, root=False) == 2
    assert hello.calls == []


def test_set_token_never_prints_token(probe, cfg_file, capsys, monkeypatch):
    for code in (200, 401):
        probe.set_token(str(cfg_file), GOOD, Hello(code), root=False)
    probe.set_token(str(cfg_file), GOOD + "!", Hello(200), root=False)
    out = capsys.readouterr()
    assert GOOD not in out.out + out.err and "A1b2C3" not in out.out + out.err


def test_set_token_requires_root(probe, cfg_file, monkeypatch, capsys):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(probe, "set_token", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    assert probe.main(["--config", str(cfg_file), "set-token"]) == 2
    assert "root" in capsys.readouterr().err


def test_set_token_main_reads_stdin(probe, cfg_file, monkeypatch):
    import io
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    got = []
    monkeypatch.setattr(probe, "set_token", lambda path, token, http=None, root=True: got.append((path, token)) or 0)
    monkeypatch.setattr(probe.sys, "stdin", io.StringIO(GOOD + "\n"))
    assert probe.main(["--config", str(cfg_file), "set-token"]) == 0
    assert got == [(str(cfg_file), GOOD)]


def test_read_secret_pipe_one_line(probe, capsys):
    import io
    assert probe.read_secret("Cheia: ", io.StringIO("  " + GOOD + "\nsecond line\n")) == GOOD
    assert GOOD not in capsys.readouterr().err


def test_read_secret_tty_echo_off_and_restored(probe):
    import termios
    master, slave = os.openpty()
    try:
        before = termios.tcgetattr(slave)
        assert before[3] & termios.ECHO
        import threading
        import time

        def typing():                     # typed after the prompt: earlier input is flushed, like getpass
            deadline = time.time() + 5
            while termios.tcgetattr(slave)[3] & termios.ECHO and time.time() < deadline:
                time.sleep(0.01)
            os.write(master, (GOOD + "\n").encode())
        threading.Thread(target=typing, daemon=True).start()
        with os.fdopen(os.dup(slave), "r") as stream:
            assert probe.read_secret("Cheia: ", stream) == GOOD
        assert termios.tcgetattr(slave)[3] & termios.ECHO          # restored
    finally:
        os.close(master)
        os.close(slave)
