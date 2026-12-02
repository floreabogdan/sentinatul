# tests/test_configfacts_probe.py
import json
import os
import time

from tests import probeload

P = probeload.load()
cf = P.v2["configfacts"]


def test_parse_ini_last_wins_and_extensions():
    vals, zext = cf.parse_ini('memory_limit = 128M\n; c\n[PHP]\nmemory_limit="1G"\n'
                              'zend_extension=opcache.so\nzend_extension = /usr/lib/xdebug.so\n#x=1\n')
    assert vals == {"memory_limit": "1G"}
    assert zext == ["opcache.so", "/usr/lib/xdebug.so"]


def test_parse_fpm_pools():
    pools = cf.parse_fpm("pm = x\n[global]\npid = /run/x\n[www]\npm = dynamic\npm.max_children = 5\n"
                         "php_admin_value[memory_limit] = 256M\n[api]\npm = static\n")
    assert pools == {"www": {"pm": "dynamic", "pm.max_children": "5", "php_admin_value[memory_limit]": "256M"},
                     "api": {"pm": "static"}}


def test_parse_cnf_sections_and_flags():
    v = cf.parse_cnf("[client]\nmax_connections=1\n[mysqld]\nmax-connections = 500\nskip-name-resolve\n"
                     "loose-local-infile=0\n!includedir /etc/mysql/conf.d/\n[mariadb]\ninnodb_buffer_pool_size=2G\n")
    assert v == {"max_connections": "500", "skip_name_resolve": "ON", "local_infile": "0",
                 "innodb_buffer_pool_size": "2G"}


def test_parse_redis_save_and_secret():
    v = cf.parse_redis('save 900 1\nsave ""\nrequirepass "s3cret"\nmasterauth m4ster\nmaxmemory 2gb\n'
                       'protected-mode no\n')
    assert (v["save"], v["requirepass"], v["maxmemory"], v["protected-mode"]) == ("off", "set", "2gb", "no")
    assert "s3cret" not in json.dumps(v) and "m4ster" not in json.dumps(v)
    assert cf.parse_redis('save ""\nsave 60 100\n')["save"] == "on"
    assert "save" not in cf.parse_redis("maxmemory 1mb\n")
    assert cf.parse_redis('requirepass ""\n')["requirepass"] == "unset"


def test_parse_nginx_main_events_http_only():
    t = ("worker_processes auto; # c\nevents { worker_connections 1024; }\nhttp {\n gzip on;\n"
         " server_tokens off;\n client_max_body_size 64m;\n server { client_max_body_size 1m; gzip off; }\n}\n")
    assert cf.parse_nginx(t) == {"worker_processes": "auto", "worker_connections": "1024", "gzip": "on",
                                 "server_tokens": "off", "client_max_body_size": "64m"}


def test_parse_jvm_node_varnish_flags():
    assert cf.parse_jvm("-Xms1g\n# -Xmx9g\n8-:-Xmx2g\n") == {"xms": "1g", "xmx": "2g"}
    assert cf.parse_java_opts("-Dx=1 -Xms512m -Xmx512m") == {"xms": "512m", "xmx": "512m"}
    assert cf.parse_node_opts("--enable-source-maps --max-old-space-size=1536") == "1536"
    assert cf.parse_node_opts("--inspect") is None
    assert cf.parse_varnish(["varnishd", "-a", ":80", "-s", "malloc,256m"]) == "malloc,256m"
    assert cf.parse_varnish(["varnishd", "-smalloc,1G"]) == "malloc,1G"
    assert cf.parse_flags(["mysqld", "--max-connections=300", "--skip-name-resolve", "x"], "mysql") == \
        {"max_connections": "300", "skip_name_resolve": "ON"}
    assert cf.parse_flags(["redis-server", "/etc/redis.conf", "--maxmemory", "1gb", "--requirepass", "pw"],
                          "redis") == {"maxmemory": "1gb", "requirepass": "set"}


def test_parsers_linear_time():
    bad = ["[" * (2 << 20), "x" * (1 << 20), "a=b\0\n" * 200000, "{" * 300000 + "}" * 300000,
           "k = v\n" * 400000, "save " + '"' * (1 << 20)]
    t0 = time.process_time()
    for text in bad:
        cf.parse_ini(text), cf.parse_fpm(text), cf.parse_cnf(text), cf.parse_redis(text)
        cf.parse_nginx(text), cf.parse_jvm(text), cf.parse_java_opts(text), cf.parse_node_opts(text)
    assert time.process_time() - t0 < 5.0
    assert cf.parse_nginx("{" * 300000) == {}


A, B, C = "a" * 64, "b" * 64, "c" * 64


def fake_proc(tmp_path, procs):
    """procs: [(pid, comm, argv, cid or "", environ dict)] -> path of a fake /proc."""
    proc = tmp_path / "proc"
    (proc / "self" / "ns").mkdir(parents=True)
    os.symlink("mnt:[1]", proc / "self" / "ns" / "mnt")
    for pid, comm, argv, cid, env in procs:
        d = proc / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "root").mkdir()
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        (d / "cgroup").write_text(f"0::/system.slice/docker-{cid}.scope\n" if cid else "0::/init.scope\n")
        (d / "environ").write_bytes(b"\0".join(f"{k}={v}".encode() for k, v in env.items()))
        os.symlink("mnt:[2]" if cid else "mnt:[1]", d / "ns" / "mnt")
    return str(proc)


def put(proc, pid, rel, text):
    p = os.path.join(proc, str(pid), "root", rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def test_scan_groups_by_container_and_filters_env(tmp_path):
    proc = fake_proc(tmp_path, [
        (10, "php-fpm8.2", ["php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"], A,
         {"PHP_VERSION": "8.2.1", "DB_PASSWORD": "pw1"}),
        (11, "php-fpm8.2", ["php-fpm: pool www"], A, {}),
        (20, "redis-server", ["redis-server", "*:6379"], B, {"REDIS_VERSION": "7.2.4", "REDIS_PASSWORD": "pw2"}),
        (30, "java", ["java", "-Xmx1g", "org.opensearch.bootstrap.OpenSearch"], C,
         {"OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m"}),
        (31, "java", ["java", "-jar", "app.jar"], C, {}),
        (40, "bash", ["bash"], A, {}),
        (50, "nginx", ["nginx: master process"], "", {}),
    ])
    got = {(p["cid"], p["runtime"]): p for p in cf.scan(P, proc)}
    assert set(got) == {(A[:12], "php-fpm"), (B[:12], "redis"), (C[:12], "opensearch"), ("", "nginx")}
    assert got[(A[:12], "php-fpm")]["pid"] == 10
    assert got[(A[:12], "php-fpm")]["env"] == {"PHP_VERSION": "8.2.1"}
    assert got[(C[:12], "opensearch")]["env"] == {"OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m"}
    assert "pw1" not in json.dumps(list(got.values())) and "pw2" not in json.dumps(list(got.values()))


def test_scan_skips_unreadable_and_caps_argv(tmp_path):
    proc = fake_proc(tmp_path, [(60, "node", ["node"] + ["x" * 900] * 100, A, {"NODE_ENV": "y" * 500})])
    os.makedirs(os.path.join(proc, "61"))                     # no comm file
    got = cf.scan(P, proc)
    assert len(got) == 1 and len(got[0]["argv"]) == cf.ARGV_MAX and len(got[0]["argv"][1]) == 512
    assert len(got[0]["env"]["NODE_ENV"]) == cf.VALUE_MAX


def rootfd(proc, pid):
    return os.open(os.path.join(proc, str(pid), "root"), os.O_RDONLY | os.O_DIRECTORY)


def by_rt(entries):
    return {e["runtime"]: e for e in entries}


def test_php_docker_layout(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm: master process"], A, {"PHP_VERSION": "8.3.4"})])
    put(proc, 10, "usr/local/etc/php/php.ini-production", "display_errors = Off\n")
    put(proc, 10, "usr/local/etc/php/conf.d/docker-php-ext-opcache.ini", "zend_extension=opcache\n")
    put(proc, 10, "usr/local/etc/php/conf.d/zz.ini", "memory_limit=512M\ndisable_functions=exec,system\n")
    put(proc, 10, "usr/local/etc/php-fpm.d/docker.conf", "[global]\nerror_log = /proc/self/fd/2\n")
    put(proc, 10, "usr/local/etc/php-fpm.d/www.conf", "[www]\npm = dynamic\npm.max_children = 5\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    got = by_rt(cf.read_php(P, rootfd(proc, 10), "shop-php", procs, P._budget()))
    php = got["php"]
    assert (php["flavour"], php["version"]) == ("docker", "8.3.4")
    assert php["values"] == {"memory_limit": "512M", "disable_functions": "set", "xdebug": "no"}
    assert "/usr/local/etc/php/conf.d/zz.ini" in php["files"]
    assert got["php-fpm"]["values"] == {"pm": "dynamic", "pm.max_children": "5"}


def test_php_sapi_prefers_fpm(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm8.2", ["php-fpm: master process"], A, {})])
    put(proc, 10, "etc/php/8.1/cli/php.ini", "display_errors = On\n")
    put(proc, 10, "etc/php/8.2/cli/php.ini", "display_errors = On\n")
    put(proc, 10, "etc/php/8.2/fpm/php.ini", "display_errors = Off\n")
    put(proc, 10, "etc/php/8.2/fpm/pool.d/www.conf", "[www]\npm = ondemand\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    fpm = by_rt(cf.read_php(P, rootfd(proc, 10), "x", procs, P._budget()))
    assert (fpm["php"]["flavour"], fpm["php"]["version"]) == ("fpm", "8.2")
    assert fpm["php"]["values"]["display_errors"] == "Off" and fpm["php-fpm"]["values"] == {"pm": "ondemand"}
    cli = by_rt(cf.read_php(P, rootfd(proc, 10), "x", {}, P._budget()))
    assert (cli["php"]["flavour"], cli["php"]["version"]) == ("cli", "8.2")
    assert cli["php"]["values"]["display_errors"] == "On" and "php-fpm" in cli   # pool file still read


def test_opcache_not_loaded_reports_zero(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm"], A, {"PHP_VERSION": "8.3.0"}),
                                (20, "php-fpm", ["php-fpm"], B, {"PHP_VERSION": "8.5.0"})])
    for pid in (10, 20):
        put(proc, pid, "usr/local/etc/php/conf.d/a.ini", "zend_extension=xdebug.so\nopcache.enable=1\n")
    for pid, want in ((10, "0"), (20, "1")):
        procs = {p["runtime"]: p for p in cf.scan(P, proc) if p["pid"] == pid}
        php = by_rt(cf.read_php(P, rootfd(proc, pid), "x", procs, P._budget()))["php"]
        assert php["values"]["opcache.enable"] == want and php["values"]["xdebug"] == "yes"


def test_symlink_out_of_root_refused(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm"], A, {})])
    secret = tmp_path / "shadow"
    secret.write_text("memory_limit = 9G\nroot:$6$hash\n")
    os.makedirs(os.path.join(proc, "10", "root", "usr/local/etc/php/conf.d"))
    os.symlink(str(secret), os.path.join(proc, "10", "root", "usr/local/etc/php/php.ini"))
    put(proc, 10, "usr/local/etc/php/conf.d/big.ini", "memory_limit = 8G\n" + "x" * (2 << 20))
    put(proc, 10, "usr/local/etc/php/conf.d/ok.ini", "expose_php = Off\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    php = by_rt(cf.read_php(P, rootfd(proc, 10), "x", procs, P._budget()))["php"]
    assert php["values"] == {"expose_php": "Off", "xdebug": "no", "opcache.enable": "0"}
    assert php["files"] == ["/usr/local/etc/php/conf.d/ok.ini"]
    assert "hash" not in json.dumps(php)


def one(proc, pid, runtime):
    return [p for p in cf.scan(P, proc) if p["pid"] == pid and p["runtime"] == runtime][0]


def test_mysql_reader_flavour_files_and_flags(tmp_path):
    proc = fake_proc(tmp_path, [(10, "mariadbd", ["mariadbd", "--max-connections=300"], A,
                                 {"MARIADB_VERSION": "1:11.4.2+maria~ubu2204", "MARIADB_ROOT_PASSWORD": "pw"})])
    put(proc, 10, "etc/mysql/my.cnf", "[mysqld]\nmax_connections = 100\n")
    put(proc, 10, "etc/mysql/mariadb.conf.d/50-server.cnf", "[mariadbd]\ninnodb-buffer-pool-size = 1G\n"
                                                           "bind-address = 0.0.0.0\n")
    e = cf.read_mysql(P, rootfd(proc, 10), "db", one(proc, 10, "mysql"), P._budget())
    assert (e["runtime"], e["flavour"], e["version"]) == ("mysql", "mariadb", "11.4.2")
    assert e["values"] == {"max_connections": "300", "innodb_buffer_pool_size": "1G", "bind_address": "0.0.0.0"}
    assert "pw" not in json.dumps(e)


def test_mysql_reader_unknown_flavour(tmp_path):
    proc = fake_proc(tmp_path, [(10, "mysqld", ["mysqld"], A, {})])
    e = cf.read_mysql(P, rootfd(proc, 10), "db", one(proc, 10, "mysql"), P._budget())
    assert (e["flavour"], e["version"], e["values"]) == ("", "", {})


def test_redis_reader_conf_from_argv_valkey(tmp_path):
    proc = fake_proc(tmp_path, [(20, "valkey-server", ["valkey-server", "/data/my.conf", "--maxmemory", "1gb"], B,
                                 {"VALKEY_VERSION": "8.0.1"})])
    put(proc, 20, "data/my.conf", 'maxmemory 2gb\nmaxmemory-policy allkeys-lru\nrequirepass "x y"\nsave ""\n')
    put(proc, 20, "etc/redis/redis.conf", "maxmemory-policy noeviction\n")
    e = cf.read_redis(P, rootfd(proc, 20), "cache", one(proc, 20, "redis"), P._budget())
    assert (e["flavour"], e["version"]) == ("valkey", "8.0.1") and e["files"] == ["/data/my.conf"]
    assert e["values"] == {"maxmemory": "1gb", "maxmemory-policy": "allkeys-lru", "requirepass": "set",
                           "save": "off"}


def test_nginx_opensearch_node_varnish(tmp_path):
    proc = fake_proc(tmp_path, [
        (30, "nginx", ["nginx: master process nginx -g daemon off;"], A, {}),
        (40, "java", ["java", "-Xms2g", "-Xmx2g", "org.opensearch.bootstrap.OpenSearch"], B,
         {"OPENSEARCH_JAVA_OPTS": "-Xms1g -Xmx1g"}),
        (50, "node", ["node", "--max-old-space-size=3072", "server.js"], C,
         {"NODE_ENV": "production", "NODE_OPTIONS": "--max-old-space-size=1024"}),
        (60, "varnishd", ["varnishd", "-s", "malloc,256m"], "d" * 64, {})])
    put(proc, 30, "etc/nginx/nginx.conf", "worker_processes 2;\nhttp { server_tokens on; include conf.d/*.conf; }\n")
    put(proc, 30, "etc/nginx/conf.d/x.conf", "gzip on;\nserver_tokens off;\n")
    put(proc, 40, "usr/share/opensearch/config/jvm.options", "-Xms512m\n-Xmx512m\n")
    n = cf.read_nginx(P, rootfd(proc, 30), "web", P._budget())
    assert n["values"] == {"worker_processes": "2", "server_tokens": "on", "gzip": "on"}
    o = cf.read_opensearch(P, rootfd(proc, 40), "search", one(proc, 40, "opensearch"), P._budget())
    assert (o["flavour"], o["values"]) == ("opensearch", {"xms": "2g", "xmx": "2g"})
    assert cf.read_node(one(proc, 50, "node"))["values"] == {"node_env": "production", "max_old_space_size": "3072"}
    assert cf.read_varnish(one(proc, 60, "varnish"))["values"] == {"storage": "malloc,256m"}


kit = P.v2["kit"]

TOPO = {"containers": [
    {"name": "shop-php", "id": A, "state": "running", "mem_limit": 2 << 30, "cpus": 2.0},
    {"name": "shop-redis", "id": B, "state": "running", "mem_limit": 0, "cpus": 0},
    {"name": "shop-cron", "id": "e" * 64, "state": "running", "mem_limit": 0, "cpus": 0},
    {"name": "old", "id": "f" * 64, "state": "exited", "mem_limit": 0, "cpus": 0}]}


def shop_proc(tmp_path):
    proc = fake_proc(tmp_path, [
        (10, "php-fpm", ["php-fpm: master process"], A, {"PHP_VERSION": "8.3.4", "APP_KEY": "base64:k3y"}),
        (20, "redis-server", ["redis-server", "*:6379"], B, {"REDIS_VERSION": "7.2.4"}),
        (30, "nginx", ["nginx: master process"], "", {})])
    put(proc, 10, "usr/local/etc/php/conf.d/zz.ini", "memory_limit = 1G\n")
    put(proc, 20, "usr/local/etc/redis/redis.conf", "maxmemory 1gb\nrequirepass hunter2\n")
    with open(os.path.join(proc, "meminfo"), "w") as f:
        f.write("MemTotal:       16384000 kB\nMemFree: 1 kB\n")
    return proc


def test_collect_document_shape(tmp_path):
    doc = cf.collect(P, shop_proc(tmp_path), TOPO, time.monotonic() + 30)
    assert doc["schema"] == 1 and doc["truncated"] == []
    assert doc["host"]["mem_total"] == 16384000 * 1024
    assert [c["name"] for c in doc["containers"]] == ["", "shop-cron", "shop-php", "shop-redis"]
    php = {c["name"]: c for c in doc["containers"]}["shop-php"]
    assert (php["mem_limit"], php["cpus"]) == (2 << 30, 2.0)
    assert {r["runtime"] for r in php["runtimes"]} == {"php", "php-fpm"}
    assert {c["name"]: c for c in doc["containers"]}["shop-cron"]["runtimes"] == []
    text = json.dumps(doc)
    assert "hunter2" not in text and "k3y" not in text and len(text) < 2 << 20


def test_collect_caps_containers(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "CONTAINERS_MAX", 2)
    doc = cf.collect(P, shop_proc(tmp_path), TOPO, time.monotonic() + 30)
    assert len(doc["containers"]) == 2 and "containers" in doc["truncated"]


def test_configfacts_dry_run_non_root(tmp_path, monkeypatch):
    notes = []
    monkeypatch.setattr(P, "note", lambda n, st, r="": notes.append((n, st)))
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cf, "scan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("scanned")))
    ctx = kit.make_ctx("inventory", {"server": "t"}, tmp_path / "staging", tmp_path / "state", "dry-run", P)
    kit.run_part(ctx, kit.registry()["collectors"]["configfacts"])
    assert ("configfacts", "needs-root") in notes
    assert not (tmp_path / "staging" / "meta" / "configs.json").exists()


def test_configfacts_root_run_writes_member(tmp_path, monkeypatch):
    proc = shop_proc(tmp_path)
    monkeypatch.setattr(cf, "PROC", proc)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ctx = kit.make_ctx("inventory", {"server": "t"}, tmp_path / "staging", tmp_path / "state", "collect", P)
    ctx.share["topology"] = TOPO
    kit.run_part(ctx, kit.registry()["collectors"]["configfacts"])
    doc = json.loads((tmp_path / "staging" / "meta" / "configs.json").read_bytes())
    redis = {c["name"]: c for c in doc["containers"]}["shop-redis"]["runtimes"][0]
    assert redis["values"] == {"maxmemory": "1gb", "requirepass": "set"} and redis["version"] == "7.2.4"
    part = kit.registry()["collectors"]["configfacts"]
    assert part.commands == () and part.needs_root and part.kinds == ("inventory",)
