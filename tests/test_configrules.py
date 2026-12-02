import json

import pytest

from sentinel import configfacts, configrules as cr


@pytest.mark.parametrize("v,redis,want", [
    ("128M", False, 128 << 20), ("2G", False, 2 << 30), ("512K", False, 512 << 10), ("134217728", False, 134217728),
    ("-1", False, -1), ("1g", False, 1 << 30), ("64m", False, 64 << 20), ("2gb", True, 2 << 30),
    ("1k", True, 1000), ("1kb", True, 1024), ("100mb", True, 100 << 20), ("lots", False, None), (None, False, None),
    ("9" * 40, False, None)])
def test_size(v, redis, want):
    assert cr.size(v, redis=redis) == want


def test_flag_human_num():
    assert [cr.flag(v) for v in ("On", "1", "TRUE", "yes", "stderr")] == [True] * 5
    assert [cr.flag(v) for v in ("Off", "0", "false", "no", "")] == [False] * 5
    assert cr.flag("maybe") is None and cr.flag(None) is None
    assert cr.human(3 << 30) == "3G" and cr.human(1536 << 20) == "1536M"
    assert cr.num("500") == 500 and cr.num("5x") is None and cr.num(None) is None


def test_sources_are_https_vendor_pages():
    assert len(cr.SOURCES) == 29 and all(u.startswith("https://") for u in cr.SOURCES.values())
    assert cr.SOURCES["cm_redis"] == "https://github.com/colinmollenhour/Cm_Cache_Backend_Redis/blob/master/README.md"


def test_defaults_documented():
    assert cr.DEFAULTS["php"]["display_errors"] == "1" and cr.DEFAULTS["php"]["memory_limit"] == "128M"
    assert cr.DEFAULTS["mysql:mysql"]["local_infile"] == "OFF" and cr.DEFAULTS["mysql:mariadb"]["local_infile"] == "ON"
    assert "protected-mode" not in cr.DEFAULTS["redis"] and ("redis", "protected-mode") in cr.NO_DEFAULT
    assert cr.PER_THREAD == {"mysql": 1966080, "mariadb": 3051520}
    for rt, vals in cr.DEFAULTS.items():
        assert set(vals) <= configfacts.ALLOWED_KEYS[rt.split(":")[0]]


def test_check_rules_catches_bad_rules():
    bad = cr.Rule("x.y", "php", "nope", (), (), lambda v, c: True, lambda c: "1", "", "loud", "nowhere")
    probs = cr.check_rules([bad, bad])
    assert len(probs) >= 5      # duplicate, key, severity, source, empty why
    assert cr.check_rules(cr.RULES) == []


def ctx(**kw):
    base = {"kind": "magento2", "env": "production", "role": "", "flavour": "", "version": "", "container_mem": 0,
            "host_mem": 0, "mem": 0, "cpus": 0.0, "values": {}, "other": {}, "php_upload": None}
    base.update(kw)
    return base


def rule(rid):
    return next(r for r in cr.RULES if r.id == rid)


def test_php_rules_registered():
    ids = {r.id for r in cr.RULES if r.runtime == "php"}
    assert {"php.display_errors", "php.xdebug", "php.opcache", "m2.memory_limit", "sf.interned"} <= ids
    assert len(ids) == 18 and cr.check_rules(cr.RULES) == []


@pytest.mark.parametrize("rid,value,want", [
    ("php.display_errors", "On", False), ("php.display_errors", "Off", True), ("php.display_errors", "stderr", False),
    ("php.xdebug", "yes", False), ("php.opcache", "0", False), ("m2.memory_limit", "756M", False),
    ("m2.memory_limit", "-1", True), ("m2.memory_limit", "2G", True), ("m2.opcache_files", "100000", True),
    ("m2.realpath_size", "4M", False), ("sf.opcache_files", "20000", True), ("sf.realpath_size", "4096K", True),
    ("m2.validate_ts", "1", False), ("php.expose_php", "garbage", None), ("m2.opcache_memory", None, None)])
def test_php_rule_ok(rid, value, want):
    assert rule(rid).ok(value, ctx()) is want


def test_php_memory_vs_container():
    r = rule("php.memory_vs_container")
    assert r.ok("4G", ctx(mem=2 * cr.GIB)) is False and r.ok("1G", ctx(mem=2 * cr.GIB)) is True
    assert r.ok("-1", ctx(mem=2 * cr.GIB)) is False and r.ok("1G", ctx()) is None
    assert r.recommend(ctx(mem=2 * cr.GIB)) == "2G" and r.recommend(ctx()) == ""


def test_php_rule_kinds_and_envs():
    assert rule("m2.memory_limit").kinds == ("magento2",) and rule("sf.validate_ts").kinds == ("laravel", "symfony")
    assert rule("php.display_errors").envs == ("production", "staging") and rule("php.xdebug").envs == ("production",)
    assert rule("m2.memory_limit").recommend(ctx()) == "2G" and rule("sf.opcache_files").recommend(ctx()) == "32531"


def test_fpm_max_children():
    r = rule("fpm.max_children")
    c = ctx(mem=2 * cr.GIB, other={"php": {"memory_limit": "128M"}})
    assert cr.fpm_limit(c) == 14 and r.ok("14", c) is True and r.ok("50", c) is False and r.recommend(c) == "14"
    c2 = ctx(mem=2 * cr.GIB, other={"php": {"memory_limit": "-1"}})
    assert cr.fpm_limit(c2) == 7
    c3 = ctx(mem=2 * cr.GIB, values={"php_admin_value[memory_limit]": "512M"}, other={"php": {"memory_limit": "64M"}})
    assert cr.fpm_limit(c3) == 7
    assert r.ok("10", ctx()) is None and r.recommend(ctx()) == ""
    assert rule("fpm.max_requests").ok("0", ctx()) is False and rule("fpm.max_requests").ok("500", ctx()) is True


def test_mysql_buffer_pool():
    r = rule("mysql.buffer_pool")
    assert r.ok("4294967296", ctx(mem=8 * cr.GIB)) is True and r.ok("134217728", ctx(mem=8 * cr.GIB)) is False
    assert r.ok("8G", ctx(mem=8 * cr.GIB)) is False and r.ok("1G", ctx()) is None
    assert r.recommend(ctx(mem=8 * cr.GIB)) == "6G" and r.recommend(ctx(mem=2 * cr.GIB)) == "1G"


def test_mysql_connections_memory():
    r = rule("mysql.connections_memory")
    c = ctx(mem=2 * cr.GIB, flavour="mysql", values={"innodb_buffer_pool_size": "1G"})
    assert r.ok("151", c) is True and r.ok("1000", c) is False
    assert r.recommend(c) == str((cr.GIB) // 1966080)
    assert r.ok("151", ctx(mem=2 * cr.GIB, values={"innodb_buffer_pool_size": "1G"})) is None   # flavour unknown
    m = ctx(mem=2 * cr.GIB, flavour="mariadb", values={"innodb_buffer_pool_size": "1G"})
    assert r.recommend(m) == str(cr.GIB // 3051520)


def test_mysql_local_infile_needs_flavour():
    r = rule("mysql.local_infile")
    assert r.when(ctx(flavour="")) is False and r.when(ctx(flavour="mariadb")) is True
    assert r.ok("ON", ctx()) is False and rule("mysql.flush_commit").envs == ("production",)
    assert rule("mysql.flush_commit").ok("2", ctx()) is False and rule("mysql.skip_dns").ok("ON", ctx()) is True


def test_protected_mode_never_from_default():
    r = rule("redis.protected")
    assert ("redis", "protected-mode") in cr.NO_DEFAULT and "protected-mode" not in cr.DEFAULTS["redis"]
    assert r.ok(None, ctx()) is None
    assert r.ok("no", ctx(values={"requirepass": "unset"})) is False
    assert r.ok("no", ctx(values={"requirepass": "set"})) is True and r.ok("yes", ctx()) is True


def test_redis_maxmemory_units_and_roles():
    r = rule("redis.maxmemory")
    assert r.ok("0", ctx(mem=cr.GIB)) is False and r.ok("800mb", ctx(mem=cr.GIB)) is True
    assert r.ok("1gb", ctx(mem=cr.GIB)) is False and r.recommend(ctx(mem=10 * cr.GIB)) == "8gb"
    assert cr.redis_size(819 * cr.MIB) == "819mb"
    assert rule("redis.policy_m2").when(ctx(role="cache")) and not rule("redis.policy_m2").when(ctx(role=""))
    assert not rule("redis.policy_cache").when(ctx(role="cache"))            # magento2 uses policy_m2
    assert rule("redis.policy_cache").when(ctx(role="cache", kind="laravel"))
    assert rule("redis.policy_session").ok("allkeys-lru", ctx()) is False
    assert rule("redis.save_cache").ok("default", ctx()) is False and rule("redis.save_cache").ok("off", ctx())


def test_nginx_rules():
    b = rule("nginx.body_size")
    assert b.ok("1m", ctx(php_upload=64 * cr.MIB)) is False and b.ok("0", ctx(php_upload=64 * cr.MIB)) is True
    assert b.recommend(ctx(php_upload=64 * cr.MIB)) == "64M" and b.recommend(ctx(php_upload=512 << 10)) == "1M"
    assert b.when(ctx()) is False
    w = rule("nginx.workers")
    assert w.ok("auto", ctx()) is True and w.ok("1", ctx(cpus=4.0)) is False and w.ok("4", ctx()) is None


def test_opensearch_node_container_rules():
    assert rule("os.heap_equal").ok("2g", ctx(values={"xms": "1g"})) is False
    assert rule("os.heap_half").ok("6g", ctx(mem=8 * cr.GIB)) is False
    assert rule("os.heap_half").recommend(ctx(mem=8 * cr.GIB)) == "4G"
    assert rule("node.env").ok(None, ctx()) is False and rule("node.env").ok("production", ctx()) is True
    assert rule("node.old_space").recommend(ctx(mem=2 * cr.GIB)) == "1536"
    assert rule("container.mem_limit").ok("0", ctx()) is False and rule("container.cpus").ok("1.5", ctx()) is True
    assert rule("container.cpus").severity == "info"
    assert len(cr.RULES) == 42 and cr.check_rules(cr.RULES) == []


def facts(runtimes, mem_limit=2 * cr.GIB, cpus=2.0, name="alpha-php", host=8 * cr.GIB):
    return {"host": {"mem_total": host, "cpus": 4.0}, "at": "2026-11-28T03:00:00Z",
            "containers": {name: {"mem_limit": mem_limit, "cpus": cpus, "runtimes": runtimes}}}


def php(values, flavour="docker"):
    return {"php": {"version": "8.3.4", "flavour": flavour, "files": [],
                    "values": {k: {"value": v, "origin": "file"} for k, v in values.items()}}}


def row(rows, rid, container="alpha-php"):
    return next(r for r in rows if r["rule"] == rid and r["container"] == container)


def test_missing_phpini_uses_default():
    rows = cr.evaluate_facts(facts(php({})), [], "magento2", "production")
    d = row(rows, "php.display_errors")
    assert (d["current"], d["origin"], d["ok"]) == ("1", "default", False)
    assert d["source"] == "https://www.php.net/manual/en/errorfunc.configuration.php"
    m = row(rows, "m2.memory_limit")
    assert (m["current"], m["recommended"], m["ok"]) == ("128M", "2G", False)
    assert not any(r["rule"].startswith("sf.") for r in rows)


def test_env_unknown_marks_rows():
    rows = cr.evaluate_facts(facts(php({"display_errors": "On"})), [], "magento2", "")
    d = row(rows, "php.display_errors")
    assert d["ok"] is None and d["env"] is True
    rows = cr.evaluate_facts(facts(php({"display_errors": "On"})), [], "magento2", "dev")
    assert not any(r["rule"] == "php.display_errors" for r in rows)


def test_unknown_mysql_flavour_is_unknown():
    db = {"mysql": {"version": "", "flavour": "", "files": [], "values": {}}}
    rows = cr.evaluate_facts(facts(db, name="alpha-db"), [], "magento2", "production")
    s = row(rows, "mysql.slow_log", "alpha-db")
    assert (s["current"], s["origin"], s["ok"]) == ("", "unset", None)
    assert not any(r["rule"] == "mysql.local_infile" for r in rows)


def test_host_memory_when_no_limit_and_container_rows():
    rows = cr.evaluate_facts(facts(php({"memory_limit": "4G"}), mem_limit=0, cpus=0), [], "laravel", "production")
    assert row(rows, "php.memory_vs_container")["ok"] is True          # 4G <= host 8G
    assert row(rows, "container.mem_limit")["ok"] is False and row(rows, "container.cpus")["severity"] == "info"


def test_redis_role_from_stores():
    rd = {"redis": {"version": "7.2.4", "flavour": "redis", "files": [], "values": {}}}
    st = [{"store": "redis", "role": "cache", "target": "alpha-redis"}]
    rows = cr.evaluate_facts(facts(rd, name="alpha-redis"), st, "magento2", "production")
    assert row(rows, "redis.policy_m2", "alpha-redis")["current"] == "noeviction"
    p = row(rows, "redis.protected", "alpha-redis")
    assert (p["origin"], p["ok"]) == ("unset", None)
    assert cr.role_of(st + [{"store": "redis", "role": "session", "target": "alpha-redis"}], "alpha-redis") == "mixed"
    rows = cr.evaluate_facts(facts(rd, name="alpha-redis"), [], "magento2", "production")
    assert not any(r["rule"].startswith("redis.policy") for r in rows)


def test_counts():
    rows = [{"ok": False, "severity": "high", "env": False}, {"ok": False, "severity": "info", "env": False},
            {"ok": None, "severity": "low", "env": False}, {"ok": None, "severity": "high", "env": True},
            {"ok": True, "severity": "medium", "env": False}]
    assert cr.counts(rows) == {"high": 1, "medium": 0, "low": 0, "unknown": 1, "env": 1}


def test_evaluate_hub(tmp_path):
    from sentinel import projecthub
    from tests.roles_fixture import make_roles_db
    from tests.test_configfacts_ingest import DOC2, STORES, ingest, project
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", kind="magento2", stores=STORES)
    c.execute("UPDATE servers SET env = 'production' WHERE id = 1")
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    rows = cr.evaluate(hub)
    assert rows is cr.evaluate(hub) and cr.env_of(hub) == "production"
    assert {r["container"] for r in rows} == {"alpha-db", "alpha-redis"}          # beta-php not in project alpha
    assert row(rows, "mysql.flush_commit", "alpha-db")["origin"] == "unset"         # flavour "" → no defaults


def test_snippet_php_and_redis():
    rows = cr.evaluate_facts(facts(php({"display_errors": "On", "opcache.validate_timestamps": "1"})), [],
                             "magento2", "production")
    text = cr.snippet(rows, "php")
    lines = text.splitlines()
    assert lines[0].startswith("; Sentinel config advisor: php (rules php.display_errors")
    assert "display_errors = Off" in lines and "opcache.validate_timestamps = 0" in lines
    assert lines[lines.index("opcache.validate_timestamps = 0") + 1] == "; reset OPcache after each deploy"
    assert "alpha-php" not in text and all(" = On" not in ln for ln in lines)
    rd = {"redis": {"version": "", "flavour": "redis", "files": [], "values": {"save": {"value": "default",
                                                                                       "origin": "file"}}}}
    rows = cr.evaluate_facts(facts(rd, name="r"), [{"store": "redis", "role": "cache", "target": "r"}], "laravel",
                             "production")
    assert 'save ""' in cr.snippet(rows, "redis").splitlines() and cr.snippet(rows, "nginx") == ""


def test_snippet_formats():
    def f(runtime, key, rec):
        return {"rule": f"{runtime}.x", "runtime": runtime, "key": key, "ok": False, "recommended": rec}
    assert cr.snippet([f("mysql", "slow_query_log", "ON")], "mysql").splitlines()[1:] == ["[mysqld]",
                                                                                         "slow_query_log = ON"]
    assert cr.snippet([f("nginx", "gzip", "on")], "nginx").splitlines()[1] == "gzip on;"
    assert cr.snippet([f("opensearch", "xmx", "4G")], "opensearch").splitlines()[1] == "-Xmx4G"
    assert cr.snippet([f("node", "max_old_space_size", "1536")], "node").splitlines()[1] == \
        "NODE_OPTIONS=--max-old-space-size=1536"
    assert cr.snippet([f("nginx", "gzip", "")], "nginx") == ""


def test_facts_for_ai_shape(tmp_path):
    from sentinel import projecthub
    from tests.roles_fixture import make_roles_db
    from tests.test_configfacts_ingest import DOC2, STORES, ingest, project
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", kind="magento2", stores=STORES)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "magento2"}, cache={})
    f = cr.facts_for_ai(hub)
    assert set(f) == {"kind", "env", "counts", "failing", "unknown"} and f["kind"] == "magento2"
    keys = {"rule", "container", "runtime", "key", "current", "recommended", "severity", "why"}
    assert f["failing"] and all(set(r) == keys for r in f["failing"])
    order = [cr.SEV_ORDER[r["severity"]] for r in f["failing"]]
    assert order == sorted(order) and f["unknown"] == sorted(set(f["unknown"]))
    text = json.dumps(f)
    assert "2026-11-28" not in text and "https://" not in text and "/etc/" not in text
    assert json.dumps(cr.facts_for_ai(hub)) == text
