"""Probe 1.3: project roots as glob patterns (rules, expansion, bundle report)."""
import os

import pytest

import json
import tarfile

from tests.test_probe import FIX, _stub_collection, cfg, probe  # noqa: F401


# ------------------------------------------------------------------ B1: pattern rules

def test_root_pattern_accepts_home_star_projects(probe):
    assert probe.root_pattern_problem("/home/*/projects") is None
    assert probe.root_pattern_problem("/var/www/site-?") is None
    assert probe.root_pattern_problem("/home/*/www/*") is None


def test_root_pattern_accepts_plain_paths(probe):
    for p in ("/var/www", "/home/ana/projects", "/srv/docker", "/opt/apps"):
        assert probe.root_pattern_problem(p) is None, p


def test_root_pattern_refuses_double_star_brackets_braces(probe):
    for p in ("/home/**", "/home/**/x", "/srv/[ab]", "/srv/{a,b}", "/srv/a\\*", "/srv/a]"):
        assert probe.root_pattern_problem(p), p


def test_root_pattern_refuses_wildcard_first_component(probe):
    for p in ("/*", "/*/www", "/h?me/ana", "/*x/y"):
        assert probe.root_pattern_problem(p), p


def test_root_pattern_refuses_system_dirs(probe):
    for p in ("/", "/proc", "/proc/1", "/sys/fs", "/dev", "/run/user/*", "/boot", "/tmp/*",
              "/tmp", "/var/tmp", "/var/tmp/x"):
        assert probe.root_pattern_problem(p), p
    # Only whole components count: /procs and /var/tmpfiles are ordinary names.
    assert probe.root_pattern_problem("/procs") is None
    assert probe.root_pattern_problem("/var/tmpfiles") is None


def test_root_pattern_refuses_dotdot_and_relative(probe):
    for p in ("home/ana", "", "/home/../etc", "/home/./ana", "/home//ana", "/home/ana/", "./x",
              "/home/ana\n/x", None, 5, "/" + "a" * 300):
        assert probe.root_pattern_problem(p), repr(p)


def test_root_pattern_refuses_three_wildcards(probe):
    assert probe.root_pattern_problem("/home/*/a/*/b/*")
    assert probe.root_pattern_problem("/home/*/a/*") is None


# ------------------------------------------------------------------ B2: expansion

@pytest.fixture
def tree(probe, tmp_path, monkeypatch):
    """tmp_path/home/{ana,bob,carol} (+ a file, a dot dir, a symlink); pytest's tmp lives under
    /tmp, so the system-tree deny list is emptied for these tests."""
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    monkeypatch.setattr(probe, "ROOT_DENY", ())
    home = tmp_path / "home"
    for u in ("ana", "bob", "carol"):
        (home / u).mkdir(parents=True)
    (home / "ana" / "projects").mkdir()
    (home / "carol" / "projects").mkdir()
    (home / "notes.txt").write_text("x")
    (home / ".cache").mkdir()
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", home / "zed")
    for d in (tmp_path, home):
        os.chmod(d, 0o755)
    return tmp_path


def test_expand_matches_dirs_only(probe, tree):
    pat = f"{tree}/home/*"
    paths, report = probe.expand_roots([pat])
    want = [f"{tree}/home/{u}" for u in ("ana", "bob", "carol")]
    assert paths == want
    assert report == [{"pattern": pat, "matched": want, "truncated": False, "refused": [],
                       "problem": None}]


def test_expand_skips_matched_symlink(probe, tree):
    paths, _ = probe.expand_roots([f"{tree}/home/z*"])
    assert paths == []


def test_expand_skips_matched_root_symlink_too(probe, tree, monkeypatch):
    # Even a link trusted_link() would vouch for is not followed when a wildcard matched it.
    monkeypatch.setattr(probe, "trusted_link", lambda fd, name: "/anything")
    paths, _ = probe.expand_roots([f"{tree}/home/*"])
    assert f"{tree}/home/zed" not in paths


def test_expand_refuses_group_writable_dir(probe, tree):
    os.chmod(tree / "home", 0o775)
    paths, report = probe.expand_roots([f"{tree}/home/*"])
    assert paths == []
    assert report[0]["refused"] == [[f"{tree}/home", "group-writable"]]


def test_expand_refuses_world_writable_sticky_dir(probe, tree):
    os.chmod(tree / "home", 0o1757)
    paths, report = probe.expand_roots([f"{tree}/home/*"])
    assert paths == []
    assert report[0]["refused"] == [[f"{tree}/home", "world-writable"]]


def test_expand_refuses_dir_of_other_owner(probe, tree, monkeypatch):
    # neither "root" nor the probe user own the tree (CI runs the suite as uid 0, so root must be another uid here)
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid() + 4243)
    monkeypatch.setattr(probe.os, "geteuid", lambda: os.getuid() + 4242)
    _, report = probe.expand_roots([f"{tree}/home/*"])
    assert report[0]["refused"] == [[f"{tree}/home", f"owned by uid {os.getuid()}"]]


def test_expand_skips_dot_entries(probe, tree):
    paths, _ = probe.expand_roots([f"{tree}/home/*"])
    assert not any(p.endswith(".cache") for p in paths)
    paths, _ = probe.expand_roots([f"{tree}/home/?cache"])
    assert paths == []


def test_expand_literal_after_wildcard(probe, tree):
    paths, report = probe.expand_roots([f"{tree}/home/*/projects"])
    assert paths == [f"{tree}/home/ana/projects", f"{tree}/home/carol/projects"]
    assert report[0]["refused"] == []


def test_expand_literal_symlink_after_wildcard_refused(probe, tree):
    os.symlink(tree / "elsewhere", tree / "home" / "bob" / "projects")
    os.chmod(tree / "home" / "bob", 0o775)   # so trusted_link() does not vouch for it
    paths, report = probe.expand_roots([f"{tree}/home/*/projects"])
    assert paths == [f"{tree}/home/ana/projects", f"{tree}/home/carol/projects"]
    assert report[0]["refused"] == [[f"{tree}/home/bob/projects", "symlink not followed"]]


def test_expand_truncates_at_match_limit(probe, tree, monkeypatch):
    monkeypatch.setattr(probe, "EXPAND_MATCH_MAX", 2)
    paths, report = probe.expand_roots([f"{tree}/home/*"])
    assert paths == [f"{tree}/home/ana", f"{tree}/home/bob"]
    assert report[0]["truncated"] is True


def test_expand_truncates_at_total_limit(probe, tree, monkeypatch):
    monkeypatch.setattr(probe, "EXPAND_TOTAL_MAX", 1)
    paths, report = probe.expand_roots([f"{tree}/home/*", f"{tree}/elsewhere"])
    assert paths == [f"{tree}/home/ana"]
    assert report[0]["truncated"] is True and report[1]["truncated"] is True


def test_expand_dedups_same_inode(probe, tree):
    paths, report = probe.expand_roots([f"{tree}/home/*", f"{tree}/home/a*", f"{tree}/home/ana"])
    assert paths == [f"{tree}/home/{u}" for u in ("ana", "bob", "carol")]
    assert report[1]["matched"] == [f"{tree}/home/ana"]


def test_expand_skips_denied_match(probe, tree, monkeypatch):
    monkeypatch.setattr(probe, "ROOT_DENY", (f"{tree}/home/bob",))
    paths, _ = probe.expand_roots([f"{tree}/home/*"])
    assert paths == [f"{tree}/home/ana", f"{tree}/home/carol"]


def test_expand_literal_pattern_unchanged(probe, tree):
    paths, report = probe.expand_roots(["/nonexistent/projects", f"{tree}/home/ana"])
    assert paths == ["/nonexistent/projects", f"{tree}/home/ana"]
    assert report[0]["matched"] == ["/nonexistent/projects"]


def test_expand_missing_prefix_is_empty(probe, tree):
    paths, report = probe.expand_roots([f"{tree}/nothere/*"])
    assert paths == [] and report[0]["refused"] == [] and report[0]["problem"] is None


def test_expand_reports_problem_pattern(probe, tree):
    paths, report = probe.expand_roots(["/*", "relative/x", f"{tree}/home/ana"])
    assert paths == [f"{tree}/home/ana"]
    assert report[0]["problem"] and report[1]["problem"] and report[2]["problem"] is None
    assert report[0]["matched"] == []


def test_expand_caps_pattern_count(probe, tree):
    pats = [f"{tree}/home/ana"] * 17
    _, report = probe.expand_roots(pats)
    assert report[16]["problem"] == "more than 16 patterns"


# ------------------------------------------------------------------ B3: bundle

def _bundle_facts(probe, cfg, tmp_path, monkeypatch, roots):
    _stub_collection(probe, monkeypatch, tmp_path)
    cfg["project_roots"] = roots
    path = probe.build_bundle("audit", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        return (json.loads(t.extractfile("host/facts.json").read()),
                json.loads(t.extractfile("capabilities.json").read())["collectors"])


def test_bundle_facts_list_root_matches(probe, cfg, tree, monkeypatch):
    facts, _ = _bundle_facts(probe, cfg, tree, monkeypatch, [f"{tree}/home/*/projects"])
    assert facts["roots"] == [{"pattern": f"{tree}/home/*/projects",
                               "matched": [f"{tree}/home/ana/projects", f"{tree}/home/carol/projects"],
                               "truncated": False, "refused": [], "problem": None}]


def test_capability_project_roots_ok_counts(probe, cfg, tree, monkeypatch):
    _, caps = _bundle_facts(probe, cfg, tree, monkeypatch, [f"{tree}/home/*", f"{tree}/home/*/projects"])
    assert caps["project_roots"] == {"status": "ok", "reason": "2 patterns → 5 dirs"}


def test_capability_project_roots_denied_on_refused_dir(probe, cfg, tree, monkeypatch):
    os.chmod(tree / "home", 0o775)
    _, caps = _bundle_facts(probe, cfg, tree, monkeypatch, [f"{tree}/home/*"])
    assert caps["project_roots"]["status"] == "denied"
    assert f"{tree}/home (group-writable)" in caps["project_roots"]["reason"]


def test_capability_project_roots_error_on_bad_pattern(probe, cfg, tree, monkeypatch):
    _, caps = _bundle_facts(probe, cfg, tree, monkeypatch, ["/*/www"])
    assert caps["project_roots"]["status"] == "error"
    assert caps["project_roots"]["reason"].startswith("/*/www: ")


def test_capability_project_roots_empty(probe, cfg, tree, monkeypatch):
    _, caps = _bundle_facts(probe, cfg, tree, monkeypatch, [f"{tree}/home/x*"])
    assert caps["project_roots"] == {"status": "empty", "reason": "1 pattern matched no directory"}
    _, caps = _bundle_facts(probe, cfg, tree, monkeypatch, [])
    assert caps["project_roots"]["status"] == "empty"


def test_literal_roots_walk_unchanged(probe, cfg, tmp_path, monkeypatch):
    roots = list(cfg["project_roots"])
    seen = {}
    real = probe.walk_projects
    monkeypatch.setattr(probe, "walk_projects", lambda r, *a, **k: seen.setdefault("roots", r) and real(r, *a, **k))
    facts, caps = _bundle_facts(probe, cfg, tmp_path, monkeypatch, roots)
    assert seen["roots"] == roots
    assert facts["projects"] and caps["project_roots"]["status"] == "ok"


def test_expand_accepts_trailing_slash_of_old_configs(probe, tree):
    paths, report = probe.expand_roots([f"{tree}/home/ana/", f"{tree}/home/*/"])
    assert paths == [f"{tree}/home/ana", f"{tree}/home/bob", f"{tree}/home/carol"]
    assert report[0]["pattern"] == f"{tree}/home/ana/" and report[0]["problem"] is None
