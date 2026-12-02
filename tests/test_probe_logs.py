"""Probe 1.5 log shipping (probe/logs.py, built into probe/sentinel-probe.py)."""
import datetime as dt
import fcntl
import gzip
import json
import os
from pathlib import Path

import pytest

from sentinel import remotelogs
from tests.test_probe import PROBE, ROOT, _load

NOW = dt.datetime(2026, 11, 26, 12, 0, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(scope="module")
def probe():
    return _load(PROBE, "sentinel_probe_logs")


@pytest.fixture
def host(probe, tmp_path, monkeypatch):
    root = tmp_path / "host"
    (root / "var/log/nginx").mkdir(parents=True)
    monkeypatch.setattr(probe, "HOST_ROOT", str(root))
    state = tmp_path / "state"
    state.mkdir()
    return root, state


def clf(t: dt.datetime, path="/") -> str:
    return f'1.2.3.4 - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" 200 5 "-" "x"\n'


SRC = {"id": "nginx", "type": "nginx", "reader": "file", "path": "/var/log/nginx/access.log"}


def write(root, rel, text, mode="a"):
    with open(root / rel.lstrip("/"), mode) as f:
        f.write(text)


def lines_of(records):
    return [l for r in records if "lines" in r for l in r["lines"]]


def gaps_of(records):
    return [r["gap"]["reason"] for r in records if "gap" in r]


def fresh(probe):
    return probe.load_log_state(Path("/nonexistent"))


# ---- config ----------------------------------------------------------------------------------------------

def test_logs_default_empty(probe):
    assert probe.check_log_sources(None) == []
    assert probe.log_sources({}) == []
    assert json.loads((ROOT / "probe/config.example.json").read_text())["logs"] == []


def test_log_path_outside_var_log_refused(probe):
    for p in ("/etc/shadow", "/var/log/../../etc/shadow", "var/log/x", "/var/logx/a", "/root/.bash_history"):
        with pytest.raises(probe.ProbeError):
            probe.check_log_sources([{"id": "a", "type": "nginx", "path": p}])
    with pytest.raises(probe.ProbeError, match="outside /var/log"):
        probe.check_log_sources([{"id": "a", "type": "nginx", "path": "/home/x/access.log"}])
    ok = probe.check_log_sources([{"id": "a", "type": "nginx", "path": "/var/log/nginx/*access.log"}])
    assert ok == [{"id": "a", "type": "nginx", "reader": "file", "path": "/var/log/nginx/*access.log"}]


def test_symlink_out_of_var_log_not_read(probe, host):
    root, _ = host
    (root / "etc").mkdir()
    write(root, "/etc/secret", "root:x\n")
    os.symlink(root / "etc/secret", root / "var/log/nginx/access.log")
    assert probe.resolve_log_files(SRC) == []


def test_duplicate_log_id_refused(probe):
    with pytest.raises(probe.ProbeError, match="duplicate"):
        probe.check_log_sources([{"id": "a", "type": "nginx", "path": "/var/log/a"},
                                 {"id": "a", "type": "syslog", "path": "/var/log/b"}])


def test_bad_type_or_reader_refused(probe):
    for s in ({"id": "a", "type": "iis", "path": "/var/log/a"}, {"id": "a", "type": "nginx", "reader": "tcp"},
              {"id": "A b", "type": "nginx", "path": "/var/log/a"}, "x"):
        with pytest.raises(probe.ProbeError):
            probe.check_log_sources([s])


def test_docker_reader_needs_container(probe):
    with pytest.raises(probe.ProbeError, match="container"):
        probe.check_log_sources([{"id": "p", "type": "nginx", "reader": "docker"}])
    with pytest.raises(probe.ProbeError, match="unit"):
        probe.check_log_sources([{"id": "s", "type": "syslog", "reader": "journal", "unit": "ssh;rm"}])


def test_load_config_checks_logs(probe, tmp_path):
    p = tmp_path / "config.json"
    cfg = json.loads((ROOT / "probe/config.example.json").read_text())
    cfg["logs"] = [{"id": "a", "type": "nginx", "path": "/etc/passwd"}]
    p.write_text(json.dumps(cfg))
    with pytest.raises(probe.ProbeError, match="logs\\[0\\]"):
        probe.load_config(str(p), dry_run=True)


# ---- reading ---------------------------------------------------------------------------------------------

def test_offsets_resume(probe, host):
    root, _ = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    st = fresh(probe)
    recs, gaps = probe.read_new([SRC], st, NOW)
    assert len(lines_of(recs)) == 1 and not gaps
    write(root, "/var/log/nginx/access.log", clf(NOW, "/b"))
    recs, _ = probe.read_new([SRC], st, NOW)
    assert lines_of(recs) == [clf(NOW, "/b").rstrip("\n")]
    assert probe.read_new([SRC], st, NOW)[0] == []


def test_partial_line_waits(probe, host):
    root, _ = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    st = fresh(probe)
    probe.read_new([SRC], st, NOW)
    write(root, "/var/log/nginx/access.log", clf(NOW, "/half").rstrip("\n"))
    assert probe.read_new([SRC], st, NOW)[0] == []
    write(root, "/var/log/nginx/access.log", "\n")
    assert len(lines_of(probe.read_new([SRC], st, NOW)[0])) == 1


def test_rotation_finishes_old_file_first(probe, host):
    root, _ = host
    log = root / "var/log/nginx/access.log"
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    st = fresh(probe)
    probe.read_new([SRC], st, NOW)
    write(root, "/var/log/nginx/access.log", clf(NOW, "/old-tail"))
    os.rename(log, str(log) + ".1")
    write(root, "/var/log/nginx/access.log", clf(NOW, "/new"))
    recs, gaps = probe.read_new([SRC], st, NOW)
    assert [l.split()[6] for l in lines_of(recs)] == ["/old-tail", "/new"]
    assert recs[0]["file"].endswith("access.log.1") and not gaps


def test_rotated_away_gap(probe, host):
    root, _ = host
    log = root / "var/log/nginx/access.log"
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    st = fresh(probe)
    probe.read_new([SRC], st, NOW)
    # the new file is made while the old one still exists, so it never reuses the old inode (CI overlayfs did)
    write(root, "/var/log/nginx/access.log.new", clf(NOW, "/new"))
    os.unlink(log)
    os.rename(str(log) + ".new", log)
    recs, gaps = probe.read_new([SRC], st, NOW)
    assert [g["gap"]["reason"] for g in gaps] == ["rotated-away"]
    assert len(lines_of(recs)) == 1


def test_truncation_gap(probe, host):
    root, _ = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a") * 3)
    st = fresh(probe)
    probe.read_new([SRC], st, NOW)
    write(root, "/var/log/nginx/access.log", clf(NOW, "/b"), "w")
    recs, gaps = probe.read_new([SRC], st, NOW)
    assert [g["gap"]["reason"] for g in gaps] == ["truncated"]
    assert lines_of(recs) == [clf(NOW, "/b").rstrip("\n")]


def test_first_run_last_24h_only(probe, host):
    root, _ = host
    old = NOW - dt.timedelta(days=2)
    write(root, "/var/log/nginx/access.log", clf(old, "/old") * 5 + clf(NOW - dt.timedelta(hours=1), "/new"))
    recs, _ = probe.read_new([SRC], fresh(probe), NOW)
    assert [l.split()[6] for l in lines_of(recs)] == ["/new"]


def test_first_run_without_times_starts_at_end(probe, host):
    root, _ = host
    write(root, "/var/log/nginx/access.log", "no time here\n" * 5)
    st = fresh(probe)
    assert probe.read_new([SRC], st, NOW)[0] == []
    write(root, "/var/log/nginx/access.log", "next\n")
    assert lines_of(probe.read_new([SRC], st, NOW)[0]) == ["next"]


def test_run_budget_skips_ahead_with_gap(probe, host, monkeypatch):
    root, _ = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    st = fresh(probe)
    probe.read_new([SRC], st, NOW)
    write(root, "/var/log/nginx/access.log", clf(NOW, "/b") * 10)
    monkeypatch.setattr(probe, "RUN_LINES", 3)
    recs, gaps = probe.read_new([SRC], st, NOW)
    assert len(lines_of(recs)) == 3 and [g["gap"]["reason"] for g in gaps] == ["run-budget"]
    assert gaps[0]["gap"]["bytes"] == 7 * len(clf(NOW, "/b"))
    assert st["files"]["/var/log/nginx/access.log"]["offset"] == (root / "var/log/nginx/access.log").stat().st_size


def test_day_limit_2x_skips_ahead_with_gap(probe, host):
    root, state = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    cfg = {"logs": [SRC], "url": "https://s", "token": "t"}
    sent = []
    http = lambda c, p, d: (sent.append(d), (200, {"x-probe-logs-budget": "1"}, b"{}"))[1]
    probe.run_logs(cfg, state, http=http, now=NOW)
    st = probe.load_log_state(state)
    st["sent_gz_today"] = 2 << 20                    # twice the 1 MB budget
    probe.save_log_state(state, st)
    write(root, "/var/log/nginx/access.log", clf(NOW, "/b") * 4)
    probe.run_logs(cfg, state, http=http, now=NOW)
    recs = [json.loads(l) for l in gzip.decompress(sent[-1]).splitlines()]
    assert lines_of(recs) == [] and gaps_of(recs) == ["day-budget"]


def test_day_limit_factor_matches_sentinel(probe):
    assert probe.DAY_LIMIT_FACTOR == remotelogs.DAY_LIMIT_FACTOR
    assert probe.SEND_MAX <= remotelogs.MAX_GZ and probe.SEND_RAW <= remotelogs.MAX_RAW
    assert probe.SEND_RECORDS <= remotelogs.MAX_RECORDS and probe.LOG_LINE_MAX == remotelogs.MAX_LINE


def test_docker_json_unwrapped_and_forego_prefix_stripped(probe, host):
    root, _ = host
    cdir = root / "var/lib/docker/containers/abc"
    cdir.mkdir(parents=True)
    line = clf(NOW, "/d").rstrip("\n")
    (cdir / "abc-json.log").write_text(
        json.dumps({"log": f"nginx.1    | \x1b[32m{line}\x1b[0m\n", "stream": "stdout", "time": NOW.isoformat()})
        + "\n")
    runner = lambda cmd: (0, b"/var/lib/docker/containers/abc/abc-json.log\n")
    src = {"id": "proxy", "type": "nginx", "reader": "docker", "container": "nginx-proxy"}
    recs, _ = probe.read_new([src], fresh(probe), NOW, runner=runner)
    assert lines_of(recs) == [line]


def test_docker_data_root_moved_elsewhere(probe, host):
    """birch keeps docker in /storage2/docker: the LogPath is read when docker info reports that root."""
    root, _ = host
    cid = "4edb53c7f784"
    cdir = root / f"storage2/docker/containers/{cid}"
    cdir.mkdir(parents=True)
    line = clf(NOW, "/moved").rstrip("\n")
    (cdir / f"{cid}-json.log").write_text(json.dumps({"log": line + "\n", "stream": "stdout",
                                                      "time": NOW.isoformat()}) + "\n")

    def runner(cmd, info=b"/storage2/docker\n"):
        if cmd[1] == "info":
            return (0, info)
        return (0, f"/storage2/docker/containers/{cid}/{cid}-json.log\n".encode())
    src = {"id": "proxy", "type": "nginx", "reader": "docker", "container": "nginx-proxy"}
    recs, _ = probe.read_new([src], fresh(probe), NOW, runner=runner)
    assert lines_of(recs) == [line]
    # docker reports another root, or the path is not the json-file shape: refused
    assert probe.resolve_log_files(src, lambda c: runner(c, b"/var/lib/docker\n")) == []
    assert probe.resolve_log_files(src, lambda c: (0, b"/info\n") if c[1] == "info"
                                   else (0, b"/etc/containers/abc/abc-json.log\n")) == []


def test_docker_logpath_outside_roots_refused(probe, host):
    runner = lambda cmd: (0, b"/etc/shadow\n")
    src = {"id": "proxy", "type": "nginx", "reader": "docker", "container": "x"}
    assert probe.resolve_log_files(src, runner) == []


def test_journal_cursor_kept(probe, host):
    calls = []

    def runner(cmd):
        calls.append(cmd)
        return 0, b"2026-11-26T11:00:00+0000 h sshd[1]: Failed password for root from 1.2.3.4\n-- cursor: s=abc\n"

    src = {"id": "ssh", "type": "syslog", "reader": "journal", "unit": "ssh.service"}
    st = fresh(probe)
    recs, _ = probe.read_new([src], st, NOW, runner=runner)
    assert len(lines_of(recs)) == 1 and st["journal"]["ssh.service"] == "s=abc"
    assert "--since" in calls[0]
    probe.read_new([src], st, NOW, runner=runner)
    assert calls[1][-2:] == ["--after-cursor", "s=abc"]


def test_masking_matches_sentinel(probe):
    for line in ('1.2.3.4 "GET /a?token=abc&x=1&password=p HTTP/1.1"', "Cookie: s=1", "authorization: Bearer x",
                 "a\x1bb\x7fc", "x" * 9000, "   "):
        assert probe.clean_log_line(line) == remotelogs.clean_line(line)
    assert probe.RE_LOG_SECRET.pattern == remotelogs.RE_SECRET.pattern
    assert probe.RE_LOG_CTRL.pattern == remotelogs.RE_CTRL.pattern


# ---- spool and send --------------------------------------------------------------------------------------

def test_spool_then_offsets_crash_safe(probe, host, monkeypatch):
    root, state = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    cfg = {"logs": [SRC], "url": "https://s", "token": "t"}

    def boom(*a, **k):
        raise RuntimeError("crash")

    monkeypatch.setattr(probe, "save_log_state", boom)
    with pytest.raises(RuntimeError):
        probe.run_logs(cfg, state, http=lambda *a: (500, {}, b""), now=NOW)
    monkeypatch.undo()
    assert len(probe.spool_files(state)) == 1             # spooled
    assert probe.load_log_state(state)["files"] == {}     # offsets not saved: the next run reads the line again
    assert oct(probe.spool_files(state)[0][0].stat().st_mode & 0o777) == "0o600"


def test_send_concatenates_up_to_10mb(probe, host, monkeypatch):
    _, state = host
    for i in range(3):
        probe.spool_batch(state, [{"source_id": "a", "type": "nginx", "file": "f", "lines": [f"l{i}"]}],
                          NOW + dt.timedelta(seconds=i))
    sent = []
    probe.send_spool({}, state, fresh(probe), http=lambda c, p, d: (sent.append(d), (200, {}, b"{}"))[1], now=NOW)
    assert len(sent) == 1 and probe.spool_files(state) == []
    assert [json.loads(l)["lines"][0] for l in gzip.decompress(sent[0]).splitlines()] == ["l0", "l1", "l2"]
    for i in range(3):
        probe.spool_batch(state, [{"source_id": "a", "type": "nginx", "file": "f", "lines": [f"m{i}"]}],
                          NOW + dt.timedelta(seconds=i))
    size = probe.spool_files(state)[0][0].stat().st_size
    monkeypatch.setattr(probe, "SEND_MAX", size * 2)
    probe.send_spool({}, state, fresh(probe), http=lambda c, p, d: (sent.append(d), (200, {}, b"{}"))[1], now=NOW)
    assert len(probe.spool_files(state)) == 1


def test_spool_cap_drops_oldest_with_gap(probe, host, monkeypatch):
    _, state = host
    for i in range(3):
        probe.spool_batch(state, [{"source_id": "a", "type": "nginx", "file": "f", "lines": [f"l{i}" * 50]}],
                          NOW + dt.timedelta(seconds=i))
    files = probe.spool_files(state)
    monkeypatch.setattr(probe, "SPOOL_MAX", sum(p.stat().st_size for p, _, _ in files[1:]))
    st = fresh(probe)
    assert probe.trim_spool(state, st, [SRC]) > 0
    assert [p.name for p, _, _ in probe.spool_files(state)] == [p.name for p, _, _ in files[1:]]
    assert [g["gap"]["reason"] for g in st["gaps"]] == ["spool-full"]


def test_429_day_budget_stops_for_today(probe, host):
    root, state = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    cfg = {"logs": [SRC], "url": "https://s", "token": "t"}
    probe.run_logs(cfg, state, http=lambda *a: (429, {}, b'{"error":"day-budget"}'), now=NOW)
    st = probe.load_log_state(state)
    assert st["day_full"] == "2026-11-26" and len(probe.spool_files(state)) == 1
    write(root, "/var/log/nginx/access.log", clf(NOW, "/b"))
    sent = []
    probe.run_logs(cfg, state, http=lambda c, p, d: (sent.append(d), (200, {}, b"{}"))[1], now=NOW)
    recs = [json.loads(l) for l in gzip.decompress(sent[0]).splitlines()]
    assert lines_of(recs) == [clf(NOW, "/a").rstrip("\n")]    # the waiting batch went; the new line did not
    assert gaps_of(recs) == ["day-budget"]
    probe.run_logs(cfg, state, http=lambda *a: (200, {}, b"{}"), now=NOW + dt.timedelta(days=1))
    assert probe.load_log_state(state)["day_full"] == ""


def test_5xx_keeps_spool(probe, host):
    root, state = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    cfg = {"logs": [SRC], "url": "https://s", "token": "t"}
    for code in (500, 0, 429):
        assert probe.run_logs(cfg, state, http=lambda *a: (code, {}, b'{"error":"too-soon"}'), now=NOW) == 0
    assert len(probe.spool_files(state)) == 1
    assert "kept for later" in probe.load_log_state(state)["error"]


def test_413_splits_once_then_drops_with_gap(probe, host):
    _, state = host
    for i in range(2):
        probe.spool_batch(state, [{"source_id": "nginx", "type": "nginx", "file": "f", "lines": ["x"]}],
                          NOW + dt.timedelta(seconds=i))
    calls = []
    st = fresh(probe)
    probe.send_spool({}, state, st, http=lambda c, p, d: (calls.append(d), (413, {}, b""))[1], now=NOW,
                     sources=[SRC])
    assert len(calls) == 2 and len(probe.spool_files(state)) == 1
    assert [g["gap"]["reason"] for g in st["gaps"]] == ["spool-full"]


def test_401_stops(probe, host):
    _, state = host
    probe.spool_batch(state, [{"source_id": "a", "type": "nginx", "file": "f", "lines": ["x"]}], NOW)
    st = fresh(probe)
    assert probe.send_spool({}, state, st, http=lambda *a: (401, {}, b""), now=NOW) == 1
    assert len(probe.spool_files(state)) == 1 and "refused the probe key" in st["error"]


def test_budget_header_stored(probe, host):
    _, state = host
    probe.spool_batch(state, [{"source_id": "a", "type": "nginx", "file": "f", "lines": ["x"]}], NOW)
    st = fresh(probe)
    probe.send_spool({}, state, st, http=lambda *a: (200, {"x-probe-logs-budget": "250"}, b"{}"), now=NOW)
    assert st["budget_mb"] == 250 and st["sent_gz_today"] > 0


def test_logs_lock_prevents_overlap(probe, host, monkeypatch):
    _, state = host
    ran = []
    monkeypatch.setattr(probe, "run_logs", lambda *a, **k: ran.append(1) or 0)
    with open(state / probe.LOGS_LOCK, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert probe.run_logs_locked({}, state) == 0
    assert ran == []
    probe.run_logs_locked({}, state)
    assert ran == [1]


def test_paused_sends_nothing(probe, host):
    root, state = host
    write(root, "/var/log/nginx/access.log", clf(NOW, "/a"))
    (state / probe.PAUSED).write_text("")
    calls = []
    probe.run_logs({"logs": [SRC]}, state, http=lambda *a: calls.append(a), now=NOW)
    assert calls == [] and probe.spool_files(state) == []


def test_propose_finds_sources(probe, host):
    root, _ = host
    write(root, "/var/log/nginx/access.log", "x\n")
    write(root, "/var/log/auth.log", "x\n")
    got = probe.propose_logs(runner=lambda cmd: (0, b"web\nnginx-proxy\n"))
    ids = {s["id"]: s for s in got["logs"]}
    assert ids["nginx"]["path"] == "/var/log/nginx/*access.log" and ids["auth"]["type"] == "syslog"
    assert ids["nginx-proxy"]["reader"] == "docker"
    assert probe.check_log_sources(got["logs"]) == got["logs"]


def test_status_has_logs_key(probe, host):
    _, state = host
    cfg = {"logs": [SRC], "actions": [], "ban": "none"}
    out = probe.status(cfg, state=state)
    assert out["logs"] == {"sources": 1, "spool_kb": 0, "sent_kb_today": 0, "error": ""}
    from sentinel import servers
    assert servers.clean_logs_status(out["logs"]) == out["logs"]


def test_poll_unchanged_without_logs(probe, host):
    _, state = host
    assert "logs" not in probe.status({"actions": [], "ban": "none"}, state=state)


def test_logs_units_listed_in_install():
    text = (ROOT / "probe/install.sh").read_text()
    assert "sentinel-probe-logs.timer" in text and "sentinel-probe-logs.service" in text
    unit = (ROOT / "probe/systemd/sentinel-probe-logs.service").read_text()
    assert "sentinel-probe.py logs" in unit and "MemoryMax=256M" in unit and "NoNewPrivileges=yes" in unit
    timer = (ROOT / "probe/systemd/sentinel-probe-logs.timer").read_text()
    assert "OnUnitInactiveSec=60s" in timer


def test_logs_needs_root_in_user_mode(probe, monkeypatch, capsys):
    monkeypatch.setattr(probe, "USER_MODE", True)
    monkeypatch.setattr(probe, "set_base", lambda b: None)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 1000)
    assert probe.main(["--base", "/x", "logs"]) == 2
    assert "needs root" in capsys.readouterr().err


def test_changelog_has_150_section():
    text = (ROOT / "probe/CHANGELOG.md").read_text()
    section = text.split("## 1.5.0\n", 1)[1].split("\n## ", 1)[0]
    assert "sentinel-probe-logs.timer" in section and "--propose" in section
    assert "`" not in section and "**" not in section
