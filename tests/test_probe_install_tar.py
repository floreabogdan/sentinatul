"""probe-fleet B11: the install tar (GET /probe/install-<seq>.tar, no login, no key in it), the install screen
that keeps the probe key out of config.json, and "Generate new key" with set-token for probes that know it."""
from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import shutil
import tarfile

import pyotp
import pytest
from fastapi.testclient import TestClient

from sentinel import probereleases, servers
from sentinel.routes.servers import tar_commands

from tests.roles_fixture import as_user, roles_app
from tests.test_probe_updates import add_release
from tests.test_sentinel import csrf

RELEASE = ("manifest.json", "manifest.sig", "sentinel-probe.py")
HTTPS = "https://sentinel.example"
SHA = "ab" * 32


@pytest.fixture(autouse=True)
def _no_real_releases(tmp_path, monkeypatch):
    """The app imports the signed releases of probe/releases/ at startup; these tests pick seqs 7-9 themselves
    and need them to be the newest, so the real ones stay out (seq 9, 2.0.0, broke test_install_tar_newest_only)."""
    empty = tmp_path / "no-real-releases"
    empty.mkdir()
    monkeypatch.setattr(probereleases, "SOURCE_DIR", empty)


def https_app(tmp_path, **kw):
    """roles_app with an https base URL: the install bundle flow is offered only then (review I-1)."""
    return roles_app(tmp_path, base_url=HTTPS, **kw)


def with_release(s, c, seq, **over):
    add_release(c, seq, **over)
    d = probereleases.releases_dir(s) / str(seq)
    shutil.rmtree(d, ignore_errors=True)       # a real release with this seq was imported from probe/releases
    d.mkdir(parents=True)
    for name in RELEASE:
        (d / name).write_bytes(f"{name} of seq {seq}\n".encode())


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def code(c, tc):
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def members(data: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
        return {m.name: (m, t.extractfile(m).read() if m.isfile() else None) for m in t.getmembers()}


def test_install_tar_newest_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    with_release(s, c, 7)
    with_release(s, c, 8)
    tc = TestClient(app)                                   # no login
    r = tc.get("/probe/install-8.tar")
    assert r.status_code == 200 and r.headers["content-type"] == "application/x-tar"
    assert r.headers["cache-control"] == "no-store"            # review I-1 / M-8: no shared cache keeps it
    files = members(r.content)
    assert files["sentinel-probe.py"][1] == b"sentinel-probe.py of seq 8\n"
    for seq in ("7", "9", "0", "08"):
        assert tc.get(f"/probe/install-{seq}.tar").status_code == 404, seq
    bad = tc.get("/probe/install-x.tar")
    assert bad.status_code == 404 and bad.headers["cache-control"] == "no-store"


def test_install_tar_yanked_404(tmp_path):
    app, s, c = roles_app(tmp_path)
    with_release(s, c, 7)
    with_release(s, c, 8, yanked_at="2026-11-25T10:00:00+00:00", yanked_by="own")
    tc = TestClient(app)
    assert tc.get("/probe/install-8.tar").status_code == 404
    assert members(tc.get("/probe/install-7.tar").content)["sentinel-probe.py"][1] == b"sentinel-probe.py of seq 7\n"


def test_install_tar_without_release_404(tmp_path):
    app, s, c = roles_app(tmp_path)
    add_release(c, 93)                                     # the row without its files (seq above the real ones)
    assert TestClient(app).get("/probe/install-93.tar").status_code == 404


def test_install_tar_contains_no_token(tmp_path):
    app, s, c = roles_app(tmp_path)
    with_release(s, c, 8)
    files = members(TestClient(app).get("/probe/install-8.tar").content)
    units = {f"systemd/{p.name}" for p in (probereleases.PROBE_DIR / "systemd").iterdir()}
    assert set(files) == {*RELEASE, "sentinel-probe-updater.py", "release-key.json", "install.sh", "systemd"} | units
    assert files["install.sh"][1] == (probereleases.PROBE_DIR / "install.sh").read_bytes()
    assert files["release-key.json"][1] == probereleases.KEY_FILE.read_bytes()
    for name, (m, data) in files.items():
        assert (m.uid, m.gid, m.uname, m.gname, m.mtime) == (0, 0, "root", "root", 0), name
        if m.isdir():
            assert m.mode == 0o755
        else:
            assert m.isfile() and m.mode == (0o755 if name == "install.sh" else 0o644), name
            assert not re.search(rb"sp_[A-Za-z0-9_-]{20,}", data), name      # no probe key in any file
    assert not any(n.startswith(("/", "..")) or "/../" in n for n in files)


def test_install_tar_deterministic(tmp_path):
    app, s, c = roles_app(tmp_path)
    with_release(s, c, 8)
    tc = TestClient(app)
    assert tc.get("/probe/install-8.tar").content == tc.get("/probe/install-8.tar").content
    assert probereleases.install_tar(s, 8) == probereleases.install_tar(s, 8)


def test_tar_commands_quoted():
    row = {"ssh_port": 38501, "ssh_user": "alix", "address": "2001:db8::1"}
    lines = tar_commands(row, "https://sentinel.example", 8, SHA, '{\n  "token": ""\n}').splitlines()
    assert lines[0] == "ssh -p 38501 alix@2001:db8::1"
    steps = [x.strip() for x in lines[1].split("&&")]
    assert shlex.split(steps[1]) == ["curl", "--proto", "=https", "--tlsv1.2", "-fsS", "-o", "$SP/install.tar",
                                     "https://sentinel.example/probe/install-8.tar"]
    assert steps[2] == f'echo "{SHA}  $SP/install.tar" | sha256sum -c -'          # checked before extracting
    assert steps[3] == 'tar -x -C "$SP" -f "$SP/install.tar"' and "|" not in steps[1]
    assert lines[2] == """[ -n "$SP" ] && cat > "$SP/config.json" <<'EOF'""" and lines[-2] == "EOF"
    assert lines[-1] == '[ -n "$SP" ] && cd "$SP" && sudo sh install.sh --python /usr/bin/python3 --collect-now'
    evil = tar_commands({"ssh_port": "22;id", "ssh_user": "a b", "address": "x"}, "https://s/$(id)", 8, SHA, "{}")
    assert shlex.split(evil.splitlines()[0]) == ["ssh", "-p", "22;id", "a b@x"]
    assert "'https://s/$(id)/probe/install-8.tar'" in evil
    with pytest.raises(ValueError):
        tar_commands(row, HTTPS, 8, "$(id)", "{}")


def test_tar_commands_stop_when_mktemp_fails(tmp_path):
    """review R2-3: mktemp failing leaves SP empty; nothing is written and install.sh in the operator's cwd is
    never run (bash's `cd ""` succeeds and stays put)."""
    import subprocess
    stub = tmp_path / "stub"
    stub.mkdir()
    log = tmp_path / "calls"
    for name, code in (("mktemp", 1), ("ssh", 0), ("curl", 0), ("sudo", 0), ("sha256sum", 0), ("tar", 0)):
        (stub / name).write_text(f'#!/bin/sh\necho "{name} $*" >> {log}\nexit {code}\n')
        (stub / name).chmod(0o755)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "install.sh").write_text("echo PLANTED\n")
    text = tar_commands({"ssh_port": 22, "ssh_user": "a", "address": "x"}, HTTPS, 8, SHA, '{"token": ""}')
    for shell in ("sh", "bash"):
        log.write_text("")
        p = subprocess.run([shell, "-c", text], cwd=cwd, capture_output=True, text=True,
                           env={"PATH": f"{stub}:/usr/bin:/bin"})
        calls = log.read_text()
        assert "mktemp" in calls and "sudo" not in calls and "curl" not in calls, (shell, calls)
        assert "PLANTED" not in p.stdout and not (tmp_path / "config.json").exists()


def _token(text):
    found = re.findall(r"sp_[A-Za-z0-9_-]{20,}", text)
    assert len(found) == 1, found                         # the key is on the page exactly once
    return found[0]


def test_install_screen_config_without_token(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", name="Redwood Birch", address="66.77.77.14",
             ssh_user="alix", ssh_port="35722", variant="full", ban="none")
    assert r.status_code == 200
    token = _token(r.text)
    assert "&#34;token&#34;: &#34;&#34;" in r.text or '"token": ""' in r.text
    assert "It will not be shown again" in r.text and "--collect-now" in r.text
    assert f"{s.base_url}/probe/install-8.tar" in r.text and "probe-bundle" not in r.text
    sha = hashlib.sha256(probereleases.install_tar(s, 8)).hexdigest()
    assert f'<code id="bundle-sha256">{sha}</code>' in r.text and f'echo &#34;{sha}  $SP/install.tar&#34;' in r.text
    assert sha == hashlib.sha256(TestClient(app).get("/probe/install-8.tar").content).hexdigest()
    assert "ssh -p 35722 alix@66.77.77.14" in r.text
    # review M-9: --token-stdin from a no-echo read, never `echo sp_...`
    assert "stty -echo; IFS= read -r K; stty echo; printf" in r.text and "--token-stdin; K=; }" in r.text
    assert 'cd "$SP" &amp;&amp; { stty -echo' in r.text                                             # R2-5
    assert "echo sp_" not in r.text and "echo $K" not in r.text and "echo &#34;$K" not in r.text
    sid = servers.by_slug(c, "birch2")["id"]
    assert servers.by_token(c, token)["id"] == sid      # the key shown is the one that works
    assert "sp_" not in own.get(f"/admin/servers/{sid}").text


def test_install_screen_no_store(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", address="66.77.77.14", ssh_port="22")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"


def test_install_screen_without_release_keeps_old_flow(tmp_path, monkeypatch):
    empty = tmp_path / "no-releases"
    empty.mkdir()
    monkeypatch.setattr(probereleases, "SOURCE_DIR", empty)
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", address="66.77.77.14", ssh_port="35722")
    assert "scp -P 35722 -r probe-bundle/" in r.text and "/probe/install-" not in r.text
    _token(r.text)


def test_regenerate_key_shows_set_token_for_new_probe(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    servers.record_status(c, servers.get(c, 2), status={"version": "1.3.0", "actions": [], "updates": "manual",
                                                        "commands": ["pause", "decommission", "set-token"]})
    own = as_user(app, "own")
    r = post(own, "/admin/servers/2/key", code=code(c, own))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    token = _token(r.text)
    assert servers.by_token(c, token)["id"] == 2
    assert "sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py set-token" in r.text
    assert "--replace-config" not in r.text and "It will not be shown again" in r.text
    assert "&#34;token&#34;" not in r.text and '"token"' not in r.text    # no config.json at all


def test_regenerate_key_replace_config_for_old_probe(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    servers.record_status(c, servers.get(c, 2), status={"version": "1.2.0", "actions": [], "updates": "manual"})
    own = as_user(app, "own")
    r = post(own, "/admin/servers/2/key", code=code(c, own))
    token = _token(r.text)
    assert "--replace-config" in r.text and "set-token" not in r.text
    assert json.dumps(token) in r.text.replace("&#34;", '"')       # an old probe takes it in config.json


def test_install_screen_http_base_url_keeps_scp_flow(tmp_path):
    """review I-1: root runs the bundle, so never over plain http: the scp flow (key in config.json) instead."""
    app, s, c = roles_app(tmp_path)                    # base_url http://127.0.0.1:8090
    with_release(s, c, 8)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", address="66.77.77.14", ssh_port="35722")
    assert "/probe/install-" not in r.text and "scp -P 35722 -r probe-bundle/" in r.text
    assert "bundle-sha256" not in r.text
    _token(r.text)
