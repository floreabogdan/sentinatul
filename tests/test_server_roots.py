"""Probe 1.3 on the server side: project roots may be patterns; same rules as the probe."""
import json

import pytest

from sentinel import servers
from sentinel.db import connect
from tests.test_probe import probe  # noqa: F401
from tests.test_sentinel import csrf, login
from tests.test_servers_web import web  # noqa: F401


def test_roots_accept_home_star_projects():
    assert servers.root_problem("/home/*/projects") is None
    assert servers._roots(["/home/*/projects", "/var/www", "/srv/site-?"]) == [
        "/home/*/projects", "/var/www", "/srv/site-?"]


def test_roots_normalise_trailing_slash():
    assert servers._roots(["/var/www/", "/var/www"]) == ["/var/www"]


def test_roots_refuse_root_and_system_dirs():
    for r in ("/", "/proc", "/proc/1", "/sys/x", "/dev", "/run/*", "/boot", "/tmp", "/tmp/*", "/var/tmp/x"):
        with pytest.raises(servers.ServerError, match="not / or a system directory"):
            servers._roots([r])


def test_roots_refuse_bad_pattern_message_ro():
    cases = {"srv/www": "it must start with /",
             "/home/**": "only \\* and \\? are allowed, within one level",
             "/srv/[ab]": "only \\* and \\? are allowed",
             "/srv/{a,b}": "only \\* and \\? are allowed",
             "/*/www": "the first level cannot be \\* or \\?",
             "/home/../etc": "no //, . or ..",
             "/a/*/b/*/c/*": "at most two levels"}
    for r, msg in cases.items():
        with pytest.raises(servers.ServerError, match=msg):
            servers._roots([r])


def test_roots_max_16():
    servers._roots([f"/srv/s{i}" for i in range(16)])
    with pytest.raises(servers.ServerError, match="at most 16 paths"):
        servers._roots([f"/srv/s{i}" for i in range(17)])


def test_probe_config_passes_patterns_verbatim(tmp_path):
    from tests.test_phase23 import settings_for
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, token = servers.add(c, "meridian", "MERIDIAN", "203.0.113.5", 22, "full", ["/home/*/projects", "/var/www"],
                             "none", [], "", by="bob", ip="127.0.0.1")
    cfg = servers.probe_config(s, servers.get(c, sid), token)
    assert cfg["project_roots"] == ["/home/*/projects", "/var/www"]
    c.close()


CASES = ["/home/*/projects", "/var/www", "/srv/site-?", "/home/*/www/*", "/", "/proc", "/procs", "/tmp/*",
         "/var/tmp", "/var/tmpx", "relative", "", "/home/**", "/srv/[a]", "/srv/{a}", "/srv/a\\b", "/*",
         "/*/www", "/h?me/x", "/a/*/b/*/c/*", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\nb", "/" + "x" * 300,
         "/srv/*?", "/srv/a*b/c?d"]


def test_root_rules_match_probe(probe):
    for r in CASES:
        assert (servers.root_problem(r) is None) == (probe.root_pattern_problem(r) is None), r
    assert servers.ROOT_DENY == probe.ROOT_DENY and servers.MAX_ROOTS == probe.MAX_ROOT_PATTERNS


def test_add_accepts_glob_roots(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get("/admin/servers").text
    r = tc.post("/admin/servers/add", data={"csrf": csrf(page), "slug": "glob", "name": "Glob", "address": "203.0.113.9",
                                            "ssh_port": "22", "variant": "full", "roots": "/home/*/projects\n/var/www"})
    assert r.status_code == 200
    c = connect(s.db_path)
    row = c.execute("SELECT project_roots FROM servers WHERE slug = 'glob'").fetchone()
    assert json.loads(row["project_roots"]) == ["/home/*/projects", "/var/www"]
    c.close()


def test_edit_collection_rejects_proc(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get("/admin/servers/2").text
    r = tc.post("/admin/servers/2/edit", data={"csrf": csrf(page), "name": "MERIDIAN corp", "address": "203.0.113.5",
                                               "roots": "/var/www /proc/1"},
                follow_redirects=False)
    assert r.status_code == 303
    page = tc.get("/admin/servers/2").text
    assert "not / or a system directory" in page
    c = connect(s.db_path)
    assert c.execute("SELECT project_roots FROM servers WHERE id = 2").fetchone()["project_roots"] in (None, "", "[]")
    c.close()


# ------------------------------------------------------------------ B7: the server page shows the matches

def _setup(s, roots, report=None, with_roots=True):
    from sentinel import probeapi
    c = connect(s.db_path)
    c.execute("UPDATE servers SET project_roots = ?, address = '203.0.113.5' WHERE id = 2", (json.dumps(roots),))
    c.commit()
    c.close()
    d = probeapi.data_dir(s) / "probe" / "meridian" / "20261125T010000Z" / "host"
    d.mkdir(parents=True, exist_ok=True)
    facts = {"server": "meridian", "projects": []}
    if with_roots:
        facts["roots"] = report or []
    (d / "facts.json").write_text(json.dumps(facts))


def _item(pattern, matched=(), refused=(), truncated=False, problem=None):
    return {"pattern": pattern, "matched": list(matched), "truncated": truncated, "refused": [list(r) for r in refused],
            "problem": problem}


def test_collection_shows_matched_dirs(web):
    tc, s = web
    many = [f"/home/u{i:02d}/projects" for i in range(23)]
    _setup(s, ["/home/*/projects", "/var/www"], [_item("/home/*/projects", many), _item("/var/www", ["/var/www"])])
    login(tc, "bob")
    page = tc.get("/admin/servers/2").text
    assert "→ /home/u00/projects, /home/u01/projects" in page
    assert "/home/u19/projects and 3 more" in page and "/home/u20/projects" not in page
    assert "does not understand * yet" not in page


def test_collection_shows_refused_dirs(web):
    tc, s = web
    _setup(s, ["/srv/shared/*"], [_item("/srv/shared/*", refused=[("/srv/shared", "group-writable")])])
    login(tc, "bob")
    page = tc.get("/admin/servers/2").text
    assert "/srv/shared not read: writable by its group" in page


def test_collection_warns_old_probe_for_patterns(web):
    tc, s = web
    _setup(s, ["/home/*/projects"], with_roots=False)
    login(tc, "bob")
    assert "This probe does not understand * yet; press Update now." in tc.get("/admin/servers/2").text


def test_collection_no_warning_for_literal_roots(web):
    tc, s = web
    _setup(s, ["/var/www"], with_roots=False)
    login(tc, "bob")
    page = tc.get("/admin/servers/2").text
    assert "does not understand * yet" not in page and "rootview" not in page


def test_root_report_needs_server_settings_view(web):
    """A manager reads the server page (Update now) but not its settings: no roots, no matches."""
    from sentinel import auth
    from tests.test_sentinel import member
    tc, s = web
    _setup(s, ["/home/*/projects"], [_item("/home/*/projects", ["/home/ana/projects"])])
    c = connect(s.db_path)
    auth.create_user(c, "mgr", "a-long-enough-password", "viewer", server_ids=(2,))
    member(c, "mgr", 2, "manager")
    c.commit()
    c.close()
    login(tc, "mgr")
    r = tc.get("/admin/servers/2")
    assert r.status_code == 200
    assert "/home/ana/projects" not in r.text and "does not understand * yet" not in r.text


def test_root_report_shape_is_checked(tmp_path):
    from sentinel import probeapi
    from tests.test_phase23 import settings_for
    s = settings_for(tmp_path)
    assert probeapi.root_report(s, "meridian") is None
    d = probeapi.data_dir(s) / "probe" / "meridian" / "20261125T010000Z" / "host"
    d.mkdir(parents=True)
    (d / "facts.json").write_text(json.dumps({"roots": [5, {"pattern": 3}, {"pattern": "/a/*", "matched": "x",
                                                                           "refused": [["/a"], 7, ["/a", "why"]]}]}))
    assert probeapi.root_report(s, "meridian") == [{"pattern": "/a/*", "matched": [], "more": 0, "truncated": False,
                                               "refused": [["/a", "why"]], "problem": None}]
    (d / "facts.json").write_text("not json")
    assert probeapi.root_report(s, "meridian") is None
