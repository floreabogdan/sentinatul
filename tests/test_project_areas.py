# tests/test_project_areas.py
import json

from sentinel import access, insights, servers
from tests.project_model_fixture import PROJECTS, seed_model
from tests.roles_fixture import make_roles_db, user


def _areas(c, sid=1):
    insights.forget(sid)
    return {a["key"]: a for a in insights.snapshot(c, sid).areas}


def _add_run_containers(c, *items):
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    m = json.loads(run["meta"])
    m["containers"] = (m.get("containers") or []) + list(items)
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(m), run["id"]))
    c.commit()


def test_snapshot_unchanged_without_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    areas = _areas(c)
    assert set(areas) == {"alpha", "beta"}
    assert {k: sorted(x["name"] for x in a["containers"]) for k, a in areas.items()} == \
        {"alpha": ["alpha-php"], "beta": ["beta-php"]}
    for a in areas.values():
        assert (a["kind"], a["git"], a["facts"], a["links"], a["found_by"], a["meta_only"], a["project"]) == \
            ("", None, {}, None, [], False, None)


def test_rows_merge_into_areas(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    areas = _areas(c)
    assert areas["alpha"]["kind"] == "magento2" and areas["alpha"]["project"]["key"] == "alpha"
    assert areas["alpha"]["git"]["head"] == PROJECTS["projects"][0]["git"]["head"]
    media = areas["media"]
    assert media["meta_only"] is True and media["tids"] == [] and media["found_by"] == ["mount"]
    assert media["path"] == "/srv/media" and areas["alpha"]["meta_only"] is False


def test_listed_container_leaves_pseudo_area(tmp_path):
    s, c = make_roles_db(tmp_path)
    _add_run_containers(c, {"name": "alpha-worker", "image": "worker:1", "workdir": "/opt/worker", "project": "worker"},
                        {"name": "loose", "image": "loose:1", "workdir": "/opt/loose", "project": "loose"})
    assert "worker" in _areas(c)                                   # today's rule: a pseudo-area
    seed_model(c, s)
    after = _areas(c)
    assert "worker" not in after
    assert "alpha-worker" in [x["name"] for x in after["alpha"]["containers"]]
    assert "loose" in after                                        # listed nowhere: stays a pseudo-area
    assert c.execute("SELECT project_key FROM containers WHERE name = 'alpha-db'").fetchone()[0] == "alpha"


def test_restrict_drops_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    snap = insights.snapshot(c, 1)
    r = snap.restrict(access.view_scope(c, user(c, "vv"), servers.get(c, 1)))
    assert set(r.areas_by_key) == {"alpha"} and set(r.rows) == {"/var/www/docker/alpha"}
    assert "media" in snap.areas_by_key and "/srv/media" in snap.rows


def test_stale_child_of_a_live_project_gets_no_area(tmp_path):
    """oakdale: the last scan ran with the project root one level too deep, so its meta lists vendor/ and app/ as
    projects; discovery already knows the real project. The children get no area, their lockfiles go to it."""
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    m = json.loads(run["meta"])
    lock = "/var/www/docker/alpha/vendor/x/y/composer.lock"
    m["projects"] += [{"name": "vendor", "path": "/var/www/docker/alpha/vendor", "lockfiles": [lock]},
                      {"name": "app", "path": "/var/www/docker/alpha/app", "lockfiles": []}]
    m["scans"] = (m.get("scans") or []) + [{"name": "vendor/x/y/composer.lock", "kind": "lockfile", "path": lock,
                                             "project": "vendor"}]
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(m), run["id"]))
    c.execute("INSERT INTO targets (server_id, kind, name, project, active) VALUES (1, 'lockfile',"
              " 'vendor/x/y/composer.lock', 'vendor', 1)")
    c.commit()
    areas = _areas(c)
    assert "vendor" not in areas and "app" not in areas
    assert [l["name"] for l in areas["alpha"]["lockfiles"]] == ["vendor/x/y/composer.lock"]
    assert areas["alpha"]["meta_only"] is False


def test_a_project_known_only_to_discovery_is_scanned_once_a_lockfile_reaches_it(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    assert _areas(c)["media"]["meta_only"] is True
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    m = json.loads(run["meta"])
    m["projects"] += [{"name": "lib", "path": "/srv/media/lib", "lockfiles": ["/srv/media/lib/yarn.lock"]}]
    m["scans"] = (m.get("scans") or []) + [{"name": "lib/yarn.lock", "kind": "lockfile",
                                             "path": "/srv/media/lib/yarn.lock", "project": "lib"}]
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(m), run["id"]))
    c.execute("INSERT INTO targets (server_id, kind, name, project, active) VALUES (1, 'lockfile', 'lib/yarn.lock',"
              " 'lib', 1)")
    c.commit()
    areas = _areas(c)
    assert "lib" not in areas and areas["media"]["meta_only"] is False
    assert [l["name"] for l in areas["media"]["lockfiles"]] == ["lib/yarn.lock"]
