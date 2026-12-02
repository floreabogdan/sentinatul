"""tools/probe_release.py (Alix's laptop): keygen, fingerprint, prepare, sign — on a temp git repo, throwaway keys.

Never touches ~/.ssh: KEY_DIR is pointed at a temp dir in every test.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from .relsig_util import RELSIG, ROOT, load_relsig, make_key, need_openssl

relsig = load_relsig()
PAYLOAD = b"#!/usr/bin/env python3\n# Sentinel probe 1.2.0\nprint('probe')\n"
NOW = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc)
SUBJECT = "probe: release 1.2.0 (seq 7)"


def _load_tool():
    spec = importlib.util.spec_from_file_location("probe_release", ROOT / "tools" / "probe_release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def tool():
    return _load_tool()


@pytest.fixture(scope="module")
def keypair(tmp_path_factory):
    """A throwaway unencrypted key laid out like ~/.ssh/sentinel (0700 dir, 0600 key) + its public half."""
    d = tmp_path_factory.mktemp("keys") / "sentinel"
    pem, n = make_key(d, name="release-key")
    os.chmod(d, 0o700)
    os.chmod(pem, 0o600)
    subprocess.run(["openssl", "rsa", "-in", str(pem), "-pubout", "-out", str(d / "release-key.pub.pem")],
                   check=True, capture_output=True)
    return d, n


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path, keypair, tool, monkeypatch):
    key_dir, n = keypair
    monkeypatch.setattr(tool, "KEY_DIR", key_dir)
    root = tmp_path / "repo"
    (root / "probe").mkdir(parents=True)
    shutil.copy(RELSIG, root / "probe" / "relsig.py")
    (root / "probe" / "probe.py").write_text('"""fake probe"""\nPROBE_VERSION = "1.1.0"\n')
    (root / "probe" / "sentinel-probe.py").write_bytes(b"# old 1.1.0\n")
    (root / "probe" / "CHANGELOG.md").write_text("# Sentinel probe changelog\n\nIntro.\n\n## 1.1.0\n\n- Old things.\n")
    (root / "probe" / "releases.txt").write_text(f"# seq version sha256\n6 1.1.0 {'b' * 64}\n")
    (root / "probe" / "release-key.json").write_text(relsig.key_json(n))
    (root / ".gitignore").write_text("dist/\n__pycache__/\n")   # as the real .gitignore
    git(root, "init", "-q", "-b", "main")
    for k, v in (("user.name", "Test"), ("user.email", "t@example.com"), ("commit.gpgsign", "false"),
                 ("tag.gpgsign", "false")):
        git(root, "config", k, v)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "probe: 1.1.0")
    git(root, "tag", "probe-v1.1.0")
    (root / "probe" / "probe.py").write_text('"""fake probe"""\nPROBE_VERSION = "1.2.0"\n')
    (root / "probe" / "sentinel-probe.py").write_bytes(PAYLOAD)
    git(root, "commit", "-q", "-am", "probe: fix a thing")
    return root


def with_changelog(root: Path) -> None:
    p = root / "probe" / "CHANGELOG.md"
    p.write_text(p.read_text().replace("## 1.1.0", "## 1.2.0\n\n- Fixed a thing.\n\n## 1.1.0"))
    git(root, "commit", "-q", "-am", "probe: changelog 1.2.0")


def stub(payload: bytes = PAYLOAD):
    return lambda root: payload


def snapshot(root: Path) -> tuple:
    return (git(root, "status", "--porcelain"), git(root, "rev-parse", "HEAD"), (root / "dist").exists(),
            git(root, "tag"))


# --- prepare ----------------------------------------------------------------------------------

def test_prepare_refuses_dirty_tree(tool, repo):
    with_changelog(repo)
    (repo / "probe" / "probe.py").write_text((repo / "probe" / "probe.py").read_text() + "# wip\n")
    before = snapshot(repo)
    with pytest.raises(tool.Stop, match="not clean"):
        tool.prepare(repo, "1.2.0", run_tests=False, build=stub(), now=NOW)
    assert snapshot(repo) == before


def test_prepare_refuses_untracked_file(tool, repo):
    with_changelog(repo)
    (repo / "probe" / "notes.txt").write_text("x")
    with pytest.raises(tool.Stop, match="not clean"):
        tool.prepare(repo, "1.2.0", run_tests=False, build=stub(), now=NOW)
    assert not (repo / "dist").exists()


def test_prepare_refuses_version_mismatch(tool, repo):
    with_changelog(repo)
    before = snapshot(repo)
    with pytest.raises(tool.Stop, match="PROBE_VERSION"):
        tool.prepare(repo, "1.3.0", run_tests=False, build=stub(), now=NOW)
    assert snapshot(repo) == before


@pytest.mark.parametrize("version", ["1.1.0", "1.0.9", "0.9.0"])
def test_prepare_refuses_not_newer(tool, repo, version):
    with_changelog(repo)
    before = snapshot(repo)
    with pytest.raises(tool.Stop, match="newer"):
        tool.prepare(repo, version, run_tests=False, build=stub(), now=NOW)
    assert snapshot(repo) == before


def test_prepare_compares_versions_as_numbers(tool, repo):
    """1.10.0 is newer than 1.9.0 (string order would say otherwise)."""
    (repo / "probe" / "releases.txt").write_text(f"6 1.9.0 {'b' * 64}\n")
    (repo / "probe" / "probe.py").write_text('PROBE_VERSION = "1.10.0"\n')
    p = repo / "probe" / "CHANGELOG.md"
    p.write_text(p.read_text().replace("## 1.1.0", "## 1.10.0\n\n- Ten.\n\n## 1.1.0"))
    git(repo, "commit", "-q", "-am", "probe: 1.10.0")
    out = tool.prepare(repo, "1.10.0", run_tests=False, build=stub(), now=NOW)
    assert out.name == "probe-release-7"


def test_prepare_refuses_bad_version(tool, repo):
    with pytest.raises(tool.Stop):
        tool.prepare(repo, "1.2", run_tests=False, build=stub(), now=NOW)


def test_prepare_refuses_stale_build(tool, repo):
    """The committed probe/sentinel-probe.py is not what the sources build (probe/build.py --check)."""
    with_changelog(repo)
    before = snapshot(repo)
    with pytest.raises(tool.Stop, match="build"):
        tool.prepare(repo, "1.2.0", run_tests=False, build=stub(PAYLOAD + b"# newer\n"), now=NOW)
    assert snapshot(repo) == before


def test_prepare_refuses_failing_tests(tool, repo):
    with_changelog(repo)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_fail.py").write_text("def test_x():\n    assert False\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "a failing test")
    before = snapshot(repo)
    with pytest.raises(tool.Stop, match="tests failed"):
        tool.prepare(repo, "1.2.0", run_tests=True, build=stub(), now=NOW)
    assert snapshot(repo) == before


def test_prepare_drafts_changelog_then_stops(tool, repo, capsys):
    head = git(repo, "rev-parse", "HEAD")
    with pytest.raises(tool.Stop) as e:
        tool.prepare(repo, "1.2.0", run_tests=False, build=stub(), now=NOW)
    assert e.value.code == 1
    assert "edit probe/CHANGELOG.md" in str(e.value)
    text = (repo / "probe" / "CHANGELOG.md").read_text()
    assert "## 1.2.0\n\n- probe: fix a thing\n\n## 1.1.0" in text
    assert text.startswith("# Sentinel probe changelog\n\nIntro.\n\n## 1.2.0")
    assert "probe: 1.1.0" not in text                     # only the commits since probe-v1.1.0
    assert git(repo, "rev-parse", "HEAD") == head and not (repo / "dist").exists()
    assert tool.changelog_section(repo, "1.2.0") == "- probe: fix a thing"


def test_draft_changelog_without_previous_tag(tool, repo):
    text = tool.draft_changelog(repo, None)
    assert text.splitlines() == ["- probe: fix a thing", "- probe: 1.1.0"]


def test_changelog_section(tool, repo):
    with_changelog(repo)
    assert tool.changelog_section(repo, "1.2.0") == "- Fixed a thing."
    assert tool.changelog_section(repo, "1.1.0") == "- Old things."
    assert tool.changelog_section(repo, "1.3.0") is None


def test_read_releases(tool, repo):
    assert tool.read_releases(repo) == [(6, "1.1.0", "b" * 64)]
    (repo / "probe" / "releases.txt").write_text("6 1.1.0 xyz\n")
    with pytest.raises(tool.Stop):
        tool.read_releases(repo)


def test_prepare_writes_manifest(tool, repo):
    with_changelog(repo)
    out = tool.prepare(repo, "1.2.0", min_from_seq=5, run_tests=False, build=stub(), now=NOW)
    assert out == repo / "dist" / "probe-release-7"
    assert (out / "sentinel-probe.py").read_bytes() == PAYLOAD
    raw = (out / "manifest.json").read_bytes()
    m = relsig.parse_manifest(raw)
    sha = hashlib.sha256(PAYLOAD).hexdigest()
    assert m == {"format": 1, "version": "1.2.0", "seq": 7, "sha256": sha, "size": len(PAYLOAD),
                 "min_python": "3.9", "min_from_seq": 5, "needs_reinstall": False,
                 "released_at": "2026-12-01T10:00:00Z", "changelog": "- Fixed a thing."}
    assert raw == (json.dumps(m, indent=1, sort_keys=True) + "\n").encode()
    assert (repo / "probe" / "releases.txt").read_text().splitlines()[-1] == f"7 1.2.0 {sha}"
    assert git(repo, "log", "-1", "--format=%s").strip() == SUBJECT
    assert git(repo, "show", "--name-only", "--format=", "HEAD").split() == ["probe/releases.txt"]
    assert git(repo, "status", "--porcelain") == ""
    assert not (out / "manifest.sig").exists()


def test_prepare_refuses_min_from_seq_above_seq(tool, repo):
    with_changelog(repo)
    before = snapshot(repo)
    with pytest.raises(tool.Stop):
        tool.prepare(repo, "1.2.0", min_from_seq=8, run_tests=False, build=stub(), now=NOW)
    assert snapshot(repo) == before


def test_make_manifest(tool):
    raw = tool.make_manifest("1.2.0", 7, PAYLOAD, "- x", 1, True, NOW)
    m = relsig.parse_manifest(raw)
    assert m["needs_reinstall"] is True and m["size"] == len(PAYLOAD) and m["min_from_seq"] == 1


# --- sign -------------------------------------------------------------------------------------

@pytest.fixture
def prepared(tool, repo):
    with_changelog(repo)
    tool.prepare(repo, "1.2.0", min_from_seq=5, run_tests=False, build=stub(), now=NOW)
    return repo


class Ask:
    def __init__(self, answer: str):
        self.answer, self.prompts = answer, []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.answer


def test_sign_refuses_wrong_confirmation(tool, prepared, capsys):
    ask = Ask("yes")
    before = snapshot(prepared)
    with pytest.raises(tool.Stop, match="nothing"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == ["Sign probe 1.2.0 (seq 7)? Type the version to confirm: "]
    d = prepared / "dist"
    assert not (d / "probe-release-7" / "manifest.sig").exists() and not (prepared / "probe" / "releases").exists()
    assert sorted(p.name for p in (d / "probe-release-7").iterdir()) == ["manifest.json", "sentinel-probe.py"]
    assert snapshot(prepared) == before and "probe-v1.2.0" not in git(prepared, "tag")
    out = capsys.readouterr().out          # the summary was shown before the question
    for s in ("1.2.0", "seq", hashlib.sha256(PAYLOAD).hexdigest(), "- Fixed a thing.", "probe: fix a thing",
              "min_from_seq", "needs_reinstall"):
        assert s in out


def test_sign_refuses_changed_code(tool, prepared):
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="changed after prepare"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub(PAYLOAD + b"# later\n"))
    assert ask.prompts == []
    assert not (prepared / "dist" / "probe-release-7" / "manifest.sig").exists()


def test_sign_refuses_edited_manifest(tool, prepared):
    """The prepared manifest no longer matches the releases.txt line (someone edited dist/)."""
    p = prepared / "dist" / "probe-release-7" / "manifest.json"
    m = json.loads(p.read_text())
    m["sha256"] = "c" * 64
    p.write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="changed after prepare"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


def test_sign_refuses_commit_after_prepare(tool, prepared):
    (prepared / "README").write_text("x")
    git(prepared, "add", "README")
    git(prepared, "commit", "-q", "-m", "later")
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="run prepare"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


def test_sign_refuses_dirty_tree(tool, prepared):
    (prepared / "probe" / "probe.py").write_text("# edited\n")
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="not clean"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


def test_sign_refuses_other_key(tool, prepared, tmp_path, monkeypatch):
    """The laptop key is not the one committed in probe/release-key.json."""
    d = tmp_path / "otherkey"
    pem, _ = make_key(d, name="release-key")
    os.chmod(d, 0o700)
    os.chmod(pem, 0o600)
    subprocess.run(["openssl", "rsa", "-in", str(pem), "-pubout", "-out", str(d / "release-key.pub.pem")],
                   check=True, capture_output=True)
    monkeypatch.setattr(tool, "KEY_DIR", d)
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="release-key.json"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


def test_sign_refuses_open_key_permissions(tool, prepared, keypair):
    key_dir, _ = keypair
    pem = key_dir / "release-key.pem"
    os.chmod(pem, 0o644)
    try:
        ask = Ask("1.2.0")
        with pytest.raises(tool.Stop, match="0600"):
            tool.sign(prepared, "1.2.0", ask=ask, build=stub())
        assert ask.prompts == []
    finally:
        os.chmod(pem, 0o600)


def test_sign_eof_at_confirmation(tool, prepared):
    """Ctrl-D at the question: "not confirmed", nothing written, no traceback."""
    def eof(prompt):
        raise EOFError
    with pytest.raises(tool.Stop, match="not confirmed"):
        tool.sign(prepared, "1.2.0", ask=eof, build=stub())
    assert not (prepared / "dist" / "probe-release-7" / "manifest.sig").exists()


def test_sign_refuses_key_of_other_owner(tool, prepared, monkeypatch):
    real = os.getuid()
    monkeypatch.setattr(tool.os, "getuid", lambda: real + 1)
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="owned by"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


EVIL = "fix\x1b[2K\x1b[1Ahidden \u202eevil\u202c \x07 \x9b2J"


def test_sign_escapes_commit_subjects_and_lists_all_paths(tool, repo, capsys):
    """Text from git is shown with non-printables escaped; commits outside probe/ (tools/) are listed too."""
    (repo / "tools").mkdir(exist_ok=True)
    (repo / "tools" / "x.py").write_text("x = 1\n")
    git(repo, "add", "tools/x.py")
    git(repo, "commit", "-q", "-m", "tools: change the signer")
    (repo / "README").write_text("y")
    git(repo, "add", "README")
    git(repo, "commit", "-q", "-m", EVIL)
    with_changelog(repo)
    tool.prepare(repo, "1.2.0", min_from_seq=5, run_tests=False, build=stub(), now=NOW)
    with pytest.raises(tool.Stop):
        tool.sign(repo, "1.2.0", ask=Ask("no"), build=stub())
    out = capsys.readouterr().out
    assert "tools: change the signer" in out
    for c in ("\x1b", "\x07", "\x9b", "\u202e", "\u202c"):
        assert c not in out
    assert "fix\\x1b[2K\\x1b[1Ahidden \\u202eevil\\u202c \\x07 \\x9b2J" in out


def test_summary_escapes_text(tool):
    m = relsig.parse_manifest(tool.make_manifest("1.2.0", 7, PAYLOAD, "- Fixed.", 5, False, NOW))
    m["changelog"] = "- a\x1b[2Kb\n- c\u202ed"          # parse_manifest refuses these; summary escapes anyway
    text = tool.summary(m, "abc1234 " + EVIL + "\n")
    assert "\x1b" not in text and "\u202e" not in text and "\x07" not in text
    assert "- a\\x1b[2Kb" in text and "- c\\u202ed" in text


def test_prepare_refuses_control_text_in_changelog(tool, repo):
    p = repo / "probe" / "CHANGELOG.md"
    p.write_text(p.read_text().replace("## 1.1.0", "## 1.2.0\n\n- Fixed\x1b[1A a thing.\n\n## 1.1.0"))
    git(repo, "commit", "-q", "-am", "probe: changelog 1.2.0")
    with pytest.raises(tool.Stop, match="control character"):
        tool.prepare(repo, "1.2.0", run_tests=False, build=stub(), now=NOW)
    assert "1.2.0" not in (repo / "probe" / "releases.txt").read_text()


def test_sign_writes_release_into_repo(tool, prepared, capsys):
    ask = Ask("1.2.0")
    out = tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert out == prepared / "probe" / "releases" / "7"
    assert len(ask.prompts) == 1
    assert sorted(p.name for p in out.iterdir()) == ["manifest.json", "manifest.sig", "sentinel-probe.py"]
    assert sorted(p.name for p in out.parent.iterdir()) == ["7"]                # no temp dir left
    for p in out.iterdir():
        assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode) == 0o644
    files = {p.name: p.read_bytes() for p in out.iterdir()}
    assert files["sentinel-probe.py"] == PAYLOAD
    assert files["manifest.json"] == (prepared / "dist" / "probe-release-7" / "manifest.json").read_bytes()
    key = relsig.load_key((prepared / "probe" / "release-key.json").read_bytes())
    m = relsig.check_release(key, files["manifest.json"], files["manifest.sig"], files["sentinel-probe.py"])
    assert (m["version"], m["seq"]) == ("1.2.0", 7)
    assert "probe-v1.2.0" in git(prepared, "tag").split()
    assert git(prepared, "rev-parse", "probe-v1.2.0^{commit}") == git(prepared, "rev-parse", "HEAD")
    assert git(prepared, "status", "--porcelain").strip() == "?? probe/releases/"   # the controller commits it
    text = capsys.readouterr().out
    assert "git add probe/releases/7" in text and "git push origin probe-v1.2.0" in text


def test_sign_refuses_existing_release_dir(tool, prepared):
    (prepared / "probe" / "releases" / "7").mkdir(parents=True)
    (prepared / "probe" / "releases" / "7" / "x").write_text("x")
    git(prepared, "add", "probe/releases")
    git(prepared, "commit", "--amend", "-q", "--no-edit")             # still the release commit, tree clean
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="already signed"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == [] and "probe-v1.2.0" not in git(prepared, "tag")


def test_sign_twice_refused(tool, prepared):
    tool.sign(prepared, "1.2.0", ask=Ask("1.2.0"), build=stub())
    ask = Ask("1.2.0")
    with pytest.raises(tool.Stop, match="not clean"):                 # release files not committed yet
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    git(prepared, "add", "probe/releases")
    git(prepared, "commit", "-q", "-m", "probe: signed release 1.2.0 (seq 7)")
    with pytest.raises(tool.Stop):                                    # committed: HEAD is no longer prepare's
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    git(prepared, "reset", "-q", "--soft", "HEAD~1")
    git(prepared, "commit", "-q", "--amend", "--no-edit")             # even folded into the release commit
    with pytest.raises(tool.Stop, match="already signed"):
        tool.sign(prepared, "1.2.0", ask=ask, build=stub())
    assert ask.prompts == []


def test_summary(tool):
    m = relsig.parse_manifest(tool.make_manifest("1.2.0", 7, PAYLOAD, "- Fixed.", 5, False, NOW))
    text = tool.summary(m, "abc1234 probe: fix a thing\n")
    for s in ("1.2.0", "7", m["sha256"], str(len(PAYLOAD)), "- Fixed.", "abc1234 probe: fix a thing"):
        assert s in text


# --- keygen / fingerprint ---------------------------------------------------------------------

def test_keygen_refuses_existing_key(tool, repo, keypair):
    key_dir, _ = keypair
    before = (key_dir / "release-key.pem").read_bytes(), (repo / "probe" / "release-key.json").read_bytes()
    with pytest.raises(tool.Stop, match="exists"):
        tool.keygen(repo)
    assert ((key_dir / "release-key.pem").read_bytes(), (repo / "probe" / "release-key.json").read_bytes()) == before


@pytest.fixture
def pass_openssl(tmp_path):
    """An `openssl` wrapper that answers the passphrase prompts (the real tool lets OpenSSL ask on the tty)."""
    exe = need_openssl()
    w = tmp_path / "openssl-wrapper"
    w.write_text(f"""#!/bin/sh
cmd="$1"; shift
case "$cmd" in
  genpkey) exec {exe} genpkey -pass pass:throwaway "$@" ;;
  dgst|rsa|pkey) exec {exe} "$cmd" -passin pass:throwaway "$@" ;;
  *) exec {exe} "$cmd" "$@" ;;
esac
""")
    w.chmod(0o755)
    return str(w)


def test_keygen_makes_encrypted_key_and_repo_key(tool, repo, tmp_path, monkeypatch, pass_openssl, capsys):
    key_dir = tmp_path / "home" / ".ssh" / "sentinel"
    monkeypatch.setattr(tool, "KEY_DIR", key_dir)
    (repo / "probe" / "release-key.json").unlink()
    tool.keygen(repo, openssl=pass_openssl)
    pem = key_dir / "release-key.pem"
    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600
    assert pem.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert (key_dir / "release-key.pub.pem").read_text().startswith("-----BEGIN PUBLIC KEY-----")
    key = relsig.load_key((repo / "probe" / "release-key.json").read_bytes())
    out = capsys.readouterr().out
    assert " ".join(key["id"][i:i + 4] for i in range(0, 64, 4)) in out
    assert "USB" in out
    # the new key signs a release that relsig accepts (passphrase through the wrapper)
    with_changelog(repo)
    tool.prepare(repo, "1.2.0", run_tests=False, build=stub(), now=NOW)
    out = tool.sign(repo, "1.2.0", ask=Ask("1.2.0"), openssl=pass_openssl, build=stub())
    files = {p.name: p.read_bytes() for p in out.iterdir()}
    relsig.check_release(key, files["manifest.json"], files["manifest.sig"], files["sentinel-probe.py"])


def test_keygen_refuses_existing_repo_key(tool, repo, tmp_path, monkeypatch, pass_openssl):
    """A new key pair replaces the trust anchor: the committed key must be removed by hand first."""
    monkeypatch.setattr(tool, "KEY_DIR", tmp_path / "fresh")
    with pytest.raises(tool.Stop, match="release-key.json"):
        tool.keygen(repo, openssl=pass_openssl)
    assert not (tmp_path / "fresh").exists()


def test_fingerprint(tool, repo, keypair, capsys):
    _, n = keypair
    assert tool.fingerprint(repo) == 0
    out = capsys.readouterr().out
    assert relsig.key_id(n)[:4] in out and "match" in out and "MISMATCH" not in out


def test_fingerprint_mismatch(tool, repo, tmp_path, monkeypatch, capsys):
    d = tmp_path / "otherkey"
    pem, _ = make_key(d, name="release-key")
    subprocess.run(["openssl", "rsa", "-in", str(pem), "-pubout", "-out", str(d / "release-key.pub.pem")],
                   check=True, capture_output=True)
    monkeypatch.setattr(tool, "KEY_DIR", d)
    assert tool.fingerprint(repo) == 1
    assert "MISMATCH" in capsys.readouterr().out


def test_cli_parses(tool, monkeypatch):
    seen = {}
    monkeypatch.setattr(tool, "prepare", lambda root, version, **kw: seen.update(version=version, **kw))
    assert tool.main(["prepare", "1.2.0", "--min-from-seq", "3", "--needs-reinstall"]) == 0
    assert seen == {"version": "1.2.0", "min_from_seq": 3, "needs_reinstall": True}


def test_cli_stop_exits_1(tool, monkeypatch, capsys):
    def boom(root, version, **kw):
        raise tool.Stop("no way")
    monkeypatch.setattr(tool, "sign", boom)
    assert tool.main(["sign", "1.2.0"]) == 1
    assert "no way" in capsys.readouterr().err


def test_tool_is_stdlib_only_and_never_uses_shell():
    src = (ROOT / "tools" / "probe_release.py").read_text()
    assert "shell=True" not in src
    for s in ("pass:", "-passin", "-passout", "-pass ", "getpass"):   # OpenSSL alone asks for the passphrase
        assert s not in src
