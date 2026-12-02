# tests/test_probe_gitfacts.py
import os, stat
from tests.probeload import load

probe = load()
gf = probe.v2["gitfacts"]
H = "a" * 40


def _repo(tmp_path, head=f"ref: refs/heads/main\n"):
    g = tmp_path / "shop" / ".git"
    (g / "refs" / "heads").mkdir(parents=True)
    (g / "HEAD").write_text(head)
    (g / "refs" / "heads" / "main").write_text(H + "\n")
    (g / "config").write_text('[core]\n\tbare = false\n[remote "origin"]\n\turl = https://bot:s3cret@git.example.com/shop.git\n')
    (g / "FETCH_HEAD").write_text("")
    return tmp_path / "shop"


def test_file_facts(tmp_path):
    f = gf.file_facts(probe, str(_repo(tmp_path)), "")
    assert (f["state"], f["branch"], f["head"]) == ("ok", "main", H)
    assert f["remote"] == "https://***@git.example.com/shop.git" and "s3cret" not in str(f)
    assert f["head_at"].endswith("Z") and f["fetched_at"].endswith("Z")
    assert f["dirty"] is None and f["log"] == [] and f["authors"] == []


def test_file_facts_hostile(tmp_path):
    shop = _repo(tmp_path, head="ref: refs/heads/../../../../etc/passwd\n")
    assert gf.file_facts(probe, str(shop), "")["branch"] == ""
    (shop / ".git" / "HEAD").write_text("not-a-sha")
    assert gf.file_facts(probe, str(shop), "")["head"] == ""
    other = tmp_path / "wt"
    other.mkdir()
    (other / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n")
    assert gf.file_facts(probe, str(other), "")["state"] == "file-only"
    link = tmp_path / "ln"
    link.mkdir()
    os.symlink("/etc", link / ".git")
    assert gf.file_facts(probe, str(link), "")["state"] == "unreadable"


def test_choose_account():
    assert gf.choose_account(1000, 1000, 0o755, 0o644) == (1000, "")
    assert gf.choose_account(1000, 33, 0o755, 0o644) == (None, "not the probe user's repository")
    assert gf.choose_account(0, 33, 0o777, 0o666) == (33, "")
    assert gf.choose_account(0, 0, 0o755, 0o644) == (0, "")
    assert gf.choose_account(0, 0, 0o775, 0o644) == (None, "repository is writable by others")
    assert gf.choose_account(0, 0, 0o755, 0o646) == (None, "repository is writable by others")


def test_repo_of():
    assert gf.repo_of({"path": "/p", "found_by": ["root", "git"], "components": []}) == ("/p", "")
    assert gf.repo_of({"path": "/p", "found_by": ["root"], "components": [{"rel": "src", "markers": [".git"]}]}) == ("/p/src", "src")
    assert gf.repo_of({"path": "/p", "found_by": ["root"], "components": []}) is None


from tests.probe_part_fixture import run_probe_part  # noqa: E402


def test_parsers():
    assert gf.parse_version(b"git version 2.39.5\n") == (2, 39) and gf.parse_version(b"junk") == (0, 0)
    assert gf.parse_status(b" M a.php\n M b.php\n") == (2, ["a.php", "b.php"])
    assert gf.parse_counts(b"0\t3\n") == (0, 3) and gf.parse_counts(b"x") == (None, None)
    log = gf.parse_log(f"{H}\x1fAna\x1f2026-11-20T10:00:00+02:00\x1ffix cart\nbad\x1fx\n".encode())
    assert log == [{"h": H, "an": "Ana", "at": "2026-11-20T10:00:00+02:00", "s": "fix cart"}]
    assert gf.parse_shortlog(b"    12\tAna\n     1\tBob\n", log) == [
        {"name": "Ana", "commits": 12, "last": "2026-11-20"}, {"name": "Bob", "commits": 1, "last": ""}]


def test_gitfacts_dry_run_non_root(tmp_path, monkeypatch):
    shop = _repo(tmp_path)
    me = os.stat(shop).st_uid
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["root", "git"], "components": []}]}}
    answers = {("git", "--version"): (0, b"git version 2.39.5\n", ""),
               gf.GIT + ("-C", str(shop), "status"): (0, b" M a.php\n", ""),
               gf.GIT + ("-C", str(shop), "rev-list"): (0, b"0\t3\n", "")}
    ctx, calls = run_probe_part(probe, "gitfacts", tmp_path, answers, euid=me, share=share, monkeypatch=monkeypatch)
    g = ctx.share["discovery"]["projects"][0]["git"]
    assert (g["dirty"], g["dirty_files"], g["behind"], g["ahead"]) == (1, ["a.php"], 3, 0)
    assert all("fetch" not in argv for argv, _ in calls) and all(t <= 5.0 for _, t in calls)
    assert sum(1 for argv, _ in calls if argv == ("git", "--version")) == 1


def test_gitfacts_old_git(tmp_path, monkeypatch):
    shop = _repo(tmp_path)
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["git"], "components": []}]}}
    ctx, calls = run_probe_part(probe, "gitfacts", tmp_path, {("git", "--version"): (0, b"git version 2.11.0\n", "")},
                                euid=os.stat(shop).st_uid, share=share, monkeypatch=monkeypatch)
    g = ctx.share["discovery"]["projects"][0]["git"]
    assert g["head"] == H and g["dirty"] is None and len(calls) == 1
    assert probe.CAPS["git"]["status"] == "missing-tool"
