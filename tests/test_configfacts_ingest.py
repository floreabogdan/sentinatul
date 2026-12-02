import json

import pytest

from sentinel import configfacts, meta
from tests.roles_fixture import make_roles_db

AT = "2026-11-28T03:00:00Z"
DOC = {"schema": 1, "host": {"mem_total": 17179869184, "cpus": 8},
       "containers": [{"name": "alpha-php", "mem_limit": 2147483648, "cpus": 2.0, "runtimes": [
           {"runtime": "php", "version": "8.3.4", "flavour": "docker", "files": ["/usr/local/etc/php/conf.d/zz.ini"],
            "values": {"memory_limit": "1G", "display_errors": "On"}}]},
           {"name": "", "mem_limit": 0, "cpus": 0, "runtimes": [
               {"runtime": "nginx", "version": "", "flavour": "", "files": [], "values": {"gzip": "on"}}]}],
       "truncated": []}


def ingest(tmp_path, c, s, doc):
    p = tmp_path / "configs.json"
    p.write_text(json.dumps(doc))
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    configfacts.handle(c, s, srv, p, configfacts.MEMBER, AT)


def rows(c):
    return {(r["container"], r["runtime"], r["key"]): r["value"]
            for r in c.execute("SELECT * FROM config_facts WHERE server_id = 1")}


def test_ddl_exact(tmp_path):
    s, c = make_roles_db(tmp_path)
    cols = [r["name"] for r in c.execute("PRAGMA table_info(config_facts)")]
    assert cols == ["server_id", "container", "runtime", "key", "value", "source", "at"]
    sql = c.execute("SELECT sql FROM sqlite_master WHERE name = 'config_facts'").fetchone()[0]
    assert "PRIMARY KEY (server_id, container, runtime, key)" in sql


def test_ingest_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC)
    r = rows(c)
    assert r[("", "host", "mem_total")] == "17179869184" and r[("", "host", "cpus")] == "8"
    assert r[("alpha-php", "container", "mem_limit")] == "2147483648"
    assert r[("alpha-php", "php", "memory_limit")] == "1G" and r[("alpha-php", "php", "@flavour")] == "docker"
    assert json.loads(r[("alpha-php", "php", "@files")]) == ["/usr/local/etc/php/conf.d/zz.ini"]
    assert r[("", "nginx", "gzip")] == "on" and ("", "container", "mem_limit") not in r
    src = {x["source"] for x in c.execute("SELECT source FROM config_facts")}
    assert src == {"file"}


def test_ingest_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    bad = {"schema": 1, "host": {"mem_total": "lots", "cpus": [1]}, "containers": [
        {"name": "../etc", "runtimes": [{"runtime": "php", "values": {"memory_limit": "1G"}}]},
        {"name": "alpha-php", "mem_limit": -5, "runtimes": [
            {"runtime": "perl", "values": {"x": "1"}},
            {"runtime": "php", "version": "<script>", "flavour": "evil", "files": ["/a"] * 50 + [7],
             "values": {"memory_limit": "9" * 5000, "DB_PASSWORD": "pw", "display_errors": True,
                        "expose_php": {"x": 1}}},
            {"runtime": "php", "values": {"memory_limit": "2G"}}]}] + [{"name": f"c{i}"} for i in range(900)]}
    ingest(tmp_path, c, s, bad)
    r = rows(c)
    assert not any(k[0] == "../etc" for k in r) and not any(k[1] == "perl" for k in r)
    assert len(r[("alpha-php", "php", "memory_limit")]) == 200
    assert ("alpha-php", "php", "DB_PASSWORD") not in r and ("alpha-php", "php", "display_errors") not in r
    assert ("alpha-php", "php", "expose_php") not in r
    assert r[("alpha-php", "php", "@version")] == "" and r[("alpha-php", "php", "@flavour")] == ""
    assert len(json.loads(r[("alpha-php", "php", "@files")])) == 20
    assert r[("", "host", "mem_total")] == "0"
    assert len({k[0] for k in r}) <= configfacts.CONTAINERS_MAX + 1
    with pytest.raises(ValueError):
        ingest(tmp_path, c, s, {"schema": 2})


def test_ingest_replaces_old_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC)
    ingest(tmp_path, c, s, dict(DOC, containers=[]))
    assert set(rows(c)) == {("", "host", "mem_total"), ("", "host", "cpus")}


def test_member_registered():
    import sentinel.metaparts  # noqa: F401
    assert meta.cap_for("meta/configs.json") == 2 << 20


NOW = "2026-11-28T04:00:00Z"
STORES = [{"store": "mysql", "role": "db", "target": "alpha-db"}, {"store": "redis", "role": "cache",
                                                                    "target": "alpha-redis"}]
DOC2 = {"schema": 1, "host": {"mem_total": 8589934592, "cpus": 4}, "containers": [
    {"name": "alpha-db", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "mysql", "version": "", "flavour": "", "files": [], "values": {"max_connections": "100",
                                                                                   "slow_query_log": "OFF"}}]},
    {"name": "alpha-redis", "mem_limit": 1073741824, "cpus": 1, "runtimes": [
        {"runtime": "redis", "version": "7.2.4", "flavour": "redis", "files": [], "values": {"maxmemory": "0"}}]},
    {"name": "beta-php", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "php", "version": "8.3.4", "flavour": "docker", "files": [], "values": {"memory_limit": "9G"}}]}]}


def project(c, key, kind="magento2", stores=()):
    c.execute("INSERT OR REPLACE INTO projects (server_id, key, name, kind, facts, first_seen, last_seen) "
              "VALUES (1, ?, ?, ?, ?, ?, ?)", (key, key, kind, json.dumps({"stores": list(stores)}), NOW, NOW))


def live(c, key, store, check, data, at=NOW, status="ok"):
    c.execute("INSERT INTO datastore_results (server_id, project_key, store, check_id, at, status, data) "
              "VALUES (1, ?, ?, ?, ?, ?, ?)", (key, store, check, at, status, json.dumps(data)))


def test_live_rows_shapes():
    assert configfacts.live_rows({"rows": [["max_connections", 300]]}) == {"max_connections": "300"}
    assert configfacts.live_rows(json.dumps({"rows": [{"Variable_name": "Local_Infile", "Value": "ON"}]})) == \
        {"local_infile": "ON"}
    assert configfacts.live_rows({"id": "x", "status": "ok", "maxmemory": "1gb"}) == {"maxmemory": "1gb"}
    assert configfacts.live_rows("not json") == {} and configfacts.live_rows([1, 2]) == {}


def test_load_merges_live_over_file(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", stores=STORES)
    live(c, "alpha", "mysql", "mysql.vars", {"rows": [["max_connections", "500"], ["innodb_buffer_pool_size",
                                                                                    "4294967296"], ["secret", "x"]]})
    live(c, "alpha", "mysql", "mysql.vars", {"rows": [["max_connections", "1"]]}, at="2026-11-01T00:00:00Z")
    live(c, "alpha", "mysql", "mysql.version", {"rows": [["10.11.6-MariaDB-0+deb12u1"]], "columns": ["version"],
                                                "error": "", "findings": [], "target": "alpha-db"})   # plan 05 shape
    live(c, "alpha", "redis", "redis.config", {"rows": [["protected-mode", "no"], ["save", "off"],
                                                        ["auth_required", "yes"]], "columns": ["name", "value"],
                                               "error": "", "findings": ["dir"], "target": "alpha-redis"},
         status="finding")                                                    # finding rows carry live values too
    live(c, "alpha", "redis", "redis.config", {"rows": [], "columns": ["name", "value"], "error": "NOPERM",
                                               "findings": [], "target": "alpha-redis"},
         at="2026-11-28T05:00:00Z", status="denied")                          # newer but denied: skipped
    live(c, "beta", "mysql", "mysql.vars", {"rows": [["max_connections", "7"]]})
    f = configfacts.load(c, 1, "alpha", ["alpha-db", "alpha-redis", "ghost"])
    assert set(f["containers"]) == {"alpha-db", "alpha-redis", "ghost"}
    assert f["host"] == {"mem_total": 8589934592, "cpus": 4.0} and f["at"] == AT
    db = f["containers"]["alpha-db"]["runtimes"]["mysql"]
    assert db["values"]["max_connections"] == {"value": "500", "origin": "live"}
    assert db["values"]["slow_query_log"] == {"value": "OFF", "origin": "file"}
    assert "secret" not in db["values"] and (db["version"], db["flavour"]) == ("10.11.6", "mariadb")
    rd = f["containers"]["alpha-redis"]["runtimes"]["redis"]["values"]
    assert rd["requirepass"]["value"] == "set" and rd["save"]["value"] == "off"
    assert rd["protected-mode"] == {"value": "no", "origin": "live"}
    assert f["containers"]["ghost"] == {"mem_limit": 0, "cpus": 0.0, "runtimes": {}}


def test_load_without_live_table_and_scope(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    c.execute("DROP TABLE IF EXISTS datastore_results")
    f = configfacts.load(c, 1, "alpha", ["alpha-db"])
    assert list(f["containers"]) == ["alpha-db"]
    assert f["containers"]["alpha-db"]["runtimes"]["mysql"]["values"]["max_connections"]["origin"] == "file"
    assert configfacts.load(c, 1, "alpha", [])["containers"] == {}


def test_project_containers_adds_store_targets(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", stores=STORES + [{"store": "redis", "role": "session", "target": "nowhere"}])
    names = configfacts.project_containers(c, 1, "alpha")
    assert "alpha-db" in names and "alpha-redis" in names and "nowhere" not in names and "beta-php" not in names
