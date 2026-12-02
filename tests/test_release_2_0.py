import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata

import pytest

from tests import probeload
from tests.relsig_util import load_relsig
from tests.test_probe_release_tool import NOW, Ask, _load_tool, git, keypair  # noqa: F401 (keypair is a fixture)

ROOT = probeload.ROOT
tool = _load_tool()                               # tools/probe_release.py, loaded the way its own tests load it
CUR = probeload.load(name="sp_cur_rel").PROBE_VERSION   # the version this checkout prepares (2.0.0 was seq 9)
SEQ = next((r[0] for r in tool.read_releases(ROOT) if r[1] == CUR), None) or tool.read_releases(ROOT)[-1][0] + 1
WORDS = ("zipapp", "heartbeat", "tail", "datastore", "recipe", "deploy_commit", "run_recipe",
         "explain", "doctor", "plain user", "outbox", "dictionary")


def test_probe_is_2_0_or_newer():
    assert tuple(map(int, CUR.split("."))) >= (2, 0, 0)
    r = subprocess.run([sys.executable, str(probeload.PROBE), "version", "--json"],
                       capture_output=True, text=True, timeout=60)
    v = json.loads(r.stdout)
    assert r.returncode == 0 and v["version"] == CUR
    # "beat" and "again" are root-only words (a plain user sends no beat without "beat": true; reads.status_extra)
    want = {"meta", "reads", "dict"} | ({"beat", "again"} if os.geteuid() == 0 else set())
    assert want <= set(v["features"])


def test_changelog_of_this_version_is_first():
    heads = re.findall(r"^## (\S+)", (ROOT / "probe" / "CHANGELOG.md").read_text(), re.M)
    assert heads[0] == CUR and "2.0.0" in heads and heads.index("1.9.0") == heads.index("2.0.0") + 1


def test_changelog_2_0_0_fits_the_manifest():
    text = tool.changelog_section(ROOT, "2.0.0")
    assert text and len(text) <= 16384
    assert not [ch for ch in text if ch != "\n" and unicodedata.category(ch) in ("Cc", "Cf")]
    assert "|" not in text and "```" not in text and "**" not in text      # plain sentences, no markup
    rs = tool._relsig(ROOT)
    raw = tool.make_manifest("2.0.0", 9, probeload.PROBE.read_bytes(), text, 1, False, dt.datetime(2026, 12, 1))
    m = rs.parse_manifest(raw)
    assert (m["version"], m["seq"], m["changelog"], m["needs_reinstall"]) == ("2.0.0", 9, text, False)
    assert [w for w in WORDS if w not in text] == []


relsig = load_relsig()
COPY = ("probe/probe.py", "probe/sentinel-probe.py", "probe/CHANGELOG.md", "probe/relsig.py")


def _payload(root):
    return (ROOT / "probe" / "sentinel-probe.py").read_bytes()


@pytest.fixture
def real_repo(tmp_path, keypair, monkeypatch):
    """The real probe files, releases.txt cut after seq 8, a throwaway release key."""
    key_dir, n = keypair
    monkeypatch.setattr(tool, "KEY_DIR", key_dir)
    root = tmp_path / "repo"
    (root / "probe").mkdir(parents=True)
    for rel in COPY:
        shutil.copy(ROOT / rel, root / rel)
    rows = [ln for ln in (ROOT / "probe" / "releases.txt").read_text().splitlines()
            if ln.startswith("#") or int(ln.split()[0]) < SEQ]
    (root / "probe" / "releases.txt").write_text("\n".join(rows) + "\n")
    (root / "probe" / "release-key.json").write_text(relsig.key_json(n))
    (root / ".gitignore").write_text("dist/\n__pycache__/\n")
    git(root, "init", "-q", "-b", "main")
    for k, v in (("user.name", "Test"), ("user.email", "t@example.com"), ("commit.gpgsign", "false"),
                 ("tag.gpgsign", "false")):
        git(root, "config", k, v)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", f"probe: {CUR} sources")
    return root


def test_release_8_is_1_9_0_and_9_is_next():
    rows = [r[:2] for r in tool.read_releases(ROOT)]
    assert rows[7] == (8, "1.9.0")
    assert rows[8] == (9, "2.0.0")                        # signed 2026-11-30
    assert rows[9] == (10, "2.0.1")                       # signed 2026-11-30
    assert rows[10] == (11, "2.0.2")                      # signed 2026-12-02
    assert rows[11] == (12, "2.0.3")                      # signed 2026-12-02
    assert rows[12:] in ([], [(13, CUR)])                 # the next one: before and after the prepare commit


def test_prepare_this_version(real_repo):
    payload = _payload(real_repo)
    out = tool.prepare(real_repo, CUR, run_tests=False, build=_payload, now=NOW)
    assert out == real_repo / "dist" / f"probe-release-{SEQ}"
    m = json.loads((out / "manifest.json").read_bytes())
    assert (m["version"], m["seq"], m["min_from_seq"], m["needs_reinstall"]) == (CUR, SEQ, 1, False)
    assert m["size"] == len(payload) <= 1_500_000 and m["sha256"] == hashlib.sha256(payload).hexdigest()
    assert m["changelog"] == tool.changelog_section(ROOT, CUR)
    assert (real_repo / "probe" / "releases.txt").read_text().splitlines()[-1] == f"{SEQ} {CUR} {m['sha256']}"
    assert git(real_repo, "log", "-1", "--format=%s").strip() == f"probe: release {CUR} (seq {SEQ})"


def test_sign_this_version_with_a_throwaway_key(real_repo):
    tool.prepare(real_repo, CUR, run_tests=False, build=_payload, now=NOW)
    out = tool.sign(real_repo, CUR, ask=Ask(CUR), build=_payload)
    assert out == real_repo / "probe" / "releases" / str(SEQ)
    files = {p.name: p.read_bytes() for p in out.iterdir()}
    key = relsig.load_key((real_repo / "probe" / "release-key.json").read_bytes())
    m = relsig.check_release(key, files["manifest.json"], files["manifest.sig"], files["sentinel-probe.py"])
    assert (m["version"], m["seq"]) == (CUR, SEQ) and files["sentinel-probe.py"] == _payload(real_repo)
    assert f"probe-v{CUR}" in git(real_repo, "tag").split()
