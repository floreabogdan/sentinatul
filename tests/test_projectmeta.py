# tests/test_projectmeta.py
import json
from sentinel import db, insights, meta, projectmeta, servers
from tests.project_model_fixture import TOPO
from tests.roles_fixture import make_roles_db


def _put(tmp_path, data, name="topology.json"):
    p = tmp_path / name
    p.write_text(json.dumps(data))
    return p


def test_topology_rows_and_edges(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    projectmeta.on_topology(c, s, srv, _put(tmp_path, TOPO), "meta/topology.json", "2026-11-27T08:00:00Z")
    rows = {r["name"]: r for r in c.execute("SELECT * FROM containers WHERE server_id = 1")}
    assert set(rows) == {"alpha-php", "alpha-nginx", "alpha-db", "beta-php"}
    assert rows["alpha-php"]["project_key"] == "alpha" and rows["beta-php"]["project_key"] == "beta"
    edges = {tuple(r) for r in c.execute("SELECT kind, src, dst, detail FROM edges WHERE server_id = 1")}
    assert ("seen", "alpha-php", "alpha-db", "3306") in edges and ("proxy", "alpha.example.com", "alpha-php", "alpha-nginx") in edges
    gone = dict(TOPO, containers=[x for x in TOPO["containers"] if x["name"] != "alpha-db"], seen=[])
    projectmeta.on_topology(c, s, srv, _put(tmp_path, gone), "meta/topology.json", "2026-11-28T08:00:00Z")
    r = c.execute("SELECT gone_at, first_seen FROM containers WHERE name = 'alpha-db'").fetchone()
    assert r["gone_at"] == "2026-11-28T08:00:00Z" and r["first_seen"] == "2026-11-27T08:00:00Z"
    assert not c.execute("SELECT 1 FROM edges WHERE kind = 'seen' AND dst = 'alpha-db'").fetchone()
    assert 1 not in insights._cache
    assert meta.cap_for("meta/topology.json") == 4 << 20


def test_topology_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    bad = {"schema": 1, "containers": [{"name": "../x"}, {"name": "ok-1", "ports": "x", "mounts": [{"source": 5}],
                                        "networks": [{"name": "n" * 5000}], "restarts": "lots"}, "junk", {"name": "z" * 999}],
           "seen": [{"src": "ok-1", "dst": "<script>", "port": "x"}], "vhosts": {"x": 1}}
    projectmeta.on_topology(c, s, srv, _put(tmp_path, bad), "meta/topology.json", db.now())
    assert [r[0] for r in c.execute("SELECT name FROM containers WHERE server_id = 1")] == ["ok-1"]
    facts = json.loads(c.execute("SELECT facts FROM containers WHERE name = 'ok-1'").fetchone()[0])
    assert facts["restarts"] is None and facts["ports"] == [] and all(len(n["name"]) <= 128 for n in facts["networks"])
    projectmeta.on_topology(c, s, srv, _put(tmp_path, {"schema": 2}), "meta/topology.json", db.now())
    projectmeta.on_topology(c, s, srv, _put(tmp_path, [1, 2]), "meta/topology.json", db.now())
    assert "meta/topology.json" in (db.kv_get(c, "meta_errors:" + srv["slug"]) or "")


from tests.project_model_fixture import PROJECTS, seed_model


def _projects(c, s, tmp_path, data, at):
    projectmeta.on_projects(c, s, servers.get(c, 1), _put(tmp_path, data, "projects.json"), "meta/projects.json", at)


def test_projects_rows_docs_git(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    keys = {r["path"]: r["key"] for r in c.execute("SELECT * FROM projects WHERE server_id = 1")}
    assert keys == {"/var/www/docker/alpha": "alpha", "/var/www/docker/beta": "beta", "/srv/media": "media"}
    doc = c.execute("SELECT text FROM project_docs WHERE key = 'alpha' AND name = 'README.md'").fetchone()[0]
    assert "Alpha-doc-text" in doc
    assert c.execute("SELECT COUNT(*) FROM project_git WHERE key = 'alpha'").fetchone()[0] == 1


def test_key_is_stable_and_never_stolen(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    moved = json.loads(json.dumps(PROJECTS))
    moved["projects"][0]["path"] = "/srv/new/alpha"                 # alpha renamed on disk: new path, same name
    moved["projects"].append(dict(moved["projects"][1], path="/opt/x/beta"))   # a second "beta"
    _projects(c, s, tmp_path, moved, "2026-11-29T00:00:00Z")
    rows = {r["path"]: (r["key"], r["gone_at"]) for r in c.execute("SELECT * FROM projects WHERE server_id = 1")}
    assert rows["/var/www/docker/alpha"] == ("alpha", "2026-11-29T00:00:00Z")          # old row kept, key never reused
    assert rows["/srv/new/alpha"][0] == "new-alpha" and rows["/opt/x/beta"][0] == "x-beta"
    assert rows["/var/www/docker/beta"][0] == "beta"


def test_projects_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    bad = {"schema": 1, "projects": [{"name": "..", "path": "/x"}, {"name": "ok", "path": "relative"},
                                     {"name": "fine", "path": "/srv/fine/../../etc"}, {"name": "good", "path": "/srv/good",
                                      "kind": "<b>", "git": {"head": "zz", "dirty": -5, "log": "x"}, "docs": [{"name": "../../x"}]}]}
    _projects(c, s, tmp_path, bad, db.now())
    rows = c.execute("SELECT key, kind, facts FROM projects WHERE server_id = 1").fetchall()
    assert [(r[0], r[1]) for r in rows] == [("good", "unknown")]
    git = json.loads(rows[0][2])["git"]
    assert git["head"] == "" and git["dirty"] is None and git["log"] == []
    assert c.execute("SELECT COUNT(*) FROM project_docs").fetchone()[0] == 0


def test_docs_path_tricks(tmp_path):
    s, c = make_roles_db(tmp_path)
    (tmp_path / "docs" / "good").mkdir(parents=True)
    (tmp_path / "secret").write_text("root-secret")
    import os
    os.symlink(tmp_path / "secret", tmp_path / "docs" / "good" / "README.md")
    _projects(c, s, tmp_path, {"schema": 1, "projects": [{"name": "good", "path": "/srv/good",
                                                          "docs": [{"name": "README.md"}, {"name": "../../secret"}]}]}, db.now())
    assert c.execute("SELECT COUNT(*) FROM project_docs").fetchone()[0] == 0


def test_git_events(tmp_path):
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE servers SET env = 'production' WHERE id = 1")
    seed_model(c, s)
    nxt = json.loads(json.dumps(PROJECTS))
    nxt["projects"][0]["git"].update(head="b" * 40, dirty=3)
    _projects(c, s, tmp_path, nxt, "2026-11-29T00:00:00Z")
    kinds = {r["kind"]: r["scope"] for r in c.execute("SELECT kind, scope FROM events WHERE source = 'project'")}
    assert kinds == {"git_moved": "alpha", "git_dirty": "alpha"}
    assert c.execute("SELECT version FROM deploys WHERE server_id = 1 AND project = 'alpha'").fetchone()[0] == "b" * 12


def test_bundle_upload_fills_tables(tmp_path):
    from tests.test_probe_api import bundle
    from sentinel import probeapi
    s, c = make_roles_db(tmp_path)
    body = tmp_path / "upload.tar.gz"           # probeapi.receive(conn, settings, server, body: Path)
    body.write_bytes(bundle(server="meridian", files={"meta/topology.json": json.dumps(TOPO).encode(),
                                                  "meta/projects.json": json.dumps(PROJECTS).encode()}))
    probeapi.receive(c, s, servers.by_slug(c, "meridian"), body)
    n = c.execute("SELECT COUNT(*) FROM containers WHERE server_id = 2").fetchone()[0]
    assert n == len(TOPO["containers"])
    assert c.execute("SELECT COUNT(*) FROM projects WHERE server_id = 2").fetchone()[0] == len(PROJECTS["projects"])
