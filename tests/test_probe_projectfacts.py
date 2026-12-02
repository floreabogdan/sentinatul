# tests/test_probe_projectfacts.py
from tests.probeload import load

probe = load()
pf = probe.v2["projectfacts"]

COMPOSE = """services:
  php:
    image: shop-php:latest
    build:
      context: ./docker/php
    depends_on:
      - db
    ports:
      - "8080:80"
    environment:
      - DB_PASSWORD=hunter2
      APP_ENV: production
    healthcheck:
      test: ["CMD", "true"]
  db:
    image: mariadb:10.6
    volumes:
      - dbdata:/var/lib/mysql
volumes:
  dbdata: {}
"""


def test_compose_services():
    s = pf.compose_services(COMPOSE)
    assert [x["name"] for x in s] == ["php", "db"]
    php = s[0]
    assert (php["image"], php["build"], php["depends_on"], php["ports"]) == ("shop-php:latest", "./docker/php", ["db"], ["8080:80"])
    assert php["env_keys"] == ["DB_PASSWORD", "APP_ENV"] and php["healthcheck"] is True
    assert "hunter2" not in str(s) and s[1]["volumes"] == ["dbdata:/var/lib/mysql"]
    assert pf.compose_services("services:\n\tphp:\n") is None
    assert pf.compose_services("services: {php: {image: x}}\n") is None


def test_manifests():
    c = pf.composer_facts({"name": "acme/shop", "require": {"php": "^8.2"}, "scripts": {"post-install-cmd": "x"},
                           "repositories": [{"url": "https://u:p@repo"}], "config": {"http-basic": {"a": "b"}}})
    assert c == {"name": "acme/shop", "description": "", "type": "", "require": {"php": "^8.2"}, "scripts": ["post-install-cmd"]}
    p = pf.package_facts(probe, {"name": "front", "scripts": {"deploy": "curl -H 'Authorization: Bearer abcdef0123456789abcdef' x"},
                                 "dependencies": {"next": "14"}, "devDependencies": {"jest": "29"}})
    assert p["deps"] == {"next": "14", "jest": "29"} and "abcdef0123456789abcdef" not in p["scripts"]["deploy"]
    assert pf.dockerfile_facts("FROM php:8.2-fpm AS base\nEXPOSE 9000 \\\n  9001\nUSER www-data\n") == {
        "from": ["php:8.2-fpm"], "expose": ["9000", "9001"], "user": "www-data"}


import hashlib, json  # noqa: E402
from tests.probe_part_fixture import run_probe_part  # noqa: E402

ENV = "APP_ENV=production\nAPP_KEY=base64:s3cr3t\nDB_HOST=db\nDB_PASSWORD=hunter2\nMAIL_HOST=user@smtp.x\nexport REDIS_HOST=redis\n"
ENV_PHP = """<?php return ['db' => ['connection' => ['default' => ['host' => 'db', 'dbname' => 'shop',
 'username' => 'shop', 'password' => 'hunter2']]], 'session' => ['save' => 'redis', 'redis' => ['host' => 'redis', 'port' => '6379']],
 'queue' => ['amqp' => ['host' => 'rabbit', 'port' => '5672', 'password' => 'p']]];"""


def test_env_and_stores():
    pairs = pf.env_pairs(ENV)
    e = pf.env_facts(".env", pairs)
    assert e["keys"] == ["APP_ENV", "APP_KEY", "DB_HOST", "DB_PASSWORD", "MAIL_HOST", "REDIS_HOST"]
    assert e["values"] == {"APP_ENV": "production", "DB_HOST": "db", "REDIS_HOST": "redis"}
    s = pf.stores_from_env_php(probe, ENV_PHP)
    assert {"store": "mysql", "role": "db", "from": "env.php", "host": "db", "port": "", "name": "shop",
            "user_set": True, "password_set": True, "target": ""} in s
    assert {(x["store"], x["role"], x["host"]) for x in s} >= {("redis", "session", "redis"), ("rabbitmq", "queue", "rabbit")}
    wp = pf.stores_from_wp("define( 'DB_HOST', 'mysql:3306' ); define('DB_PASSWORD','x');")
    assert wp[0]["host"] == "mysql" and wp[0]["port"] == "3306" and wp[0]["password_set"] is True
    assert "hunter2" not in json.dumps(s + wp + [e])


def test_projectfacts_inventory_docs(tmp_path, monkeypatch):
    shop = tmp_path / "shop"
    shop.mkdir()
    (shop / "README.md").write_text("# Shop\npassword=hunter2\n<script>alert(1)</script>\n" + "x" * (60 << 10))
    (shop / ".env").write_text(ENV)
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["root"], "components": [],
                                         "containers": []}], "truncated": []},
             "topology": {"containers": []}}
    ctx, calls = run_probe_part(probe, "projectfacts", tmp_path, {}, share=share, monkeypatch=monkeypatch,
                                mode="dry-run")
    p = ctx.share["discovery"]["projects"][0]
    assert p["env"]["values"]["APP_ENV"] == "production" and calls == []
    assert not (tmp_path / "staging" / "meta" / "docs").exists()          # audit kind: no doc members
    ctx, _ = run_probe_part(probe, "projectfacts", tmp_path / "inv", {}, share=json.loads(json.dumps(share)),
                            monkeypatch=monkeypatch, kind="inventory")
    doc = (tmp_path / "inv" / "staging" / "meta" / "docs" / "shop" / "README.md").read_bytes()
    assert len(doc) <= 48 << 10 and b"hunter2" not in doc
    d = ctx.share["discovery"]["projects"][0]["docs"][0]
    assert d == {"name": "README.md", "bytes": len(doc), "sha256": hashlib.sha256(doc).hexdigest()}


def test_save_writes_projects_json(tmp_path, monkeypatch):
    share = {"discovery": {"schema": 1, "projects": [{"name": "a", "docs": [], "git": {"log": [], "dirty_files": []}}],
                           "unassigned": {"containers": [], "sites": [], "marker_dirs": []}, "truncated": []}}
    run_probe_part(probe, "discovery.save", tmp_path, {}, share=share, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "projects.json").read_bytes())
    assert data["schema"] == 1 and data["projects"][0]["name"] == "a"


def test_bundle_has_meta_members(tmp_path, monkeypatch):
    from tests.test_probe import _stub_collection
    _stub_collection(probe, monkeypatch, tmp_path)
    import tarfile
    out = probe.build_bundle("audit", {"server": "t", "project_roots": [], "max_upload_mb": 50}, tmp_path / "out", state=tmp_path / "st")
    names = tarfile.open(out).getnames()
    assert "meta/topology.json" in names and "meta/projects.json" in names
