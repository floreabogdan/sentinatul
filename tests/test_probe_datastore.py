import json
import os

import pytest

from tests import probeload

ENV_PHP = """<?php
return [
  'db' => ['table_prefix' => 'm2_', 'connection' => ['default' => [
      'host' => 'db', 'dbname' => 'magento', 'username' => 'shop', 'password' => 'S3cr3t-pw']]],
  'cache' => ['frontend' => ['default' => ['backend_options' => [
      'server' => 'redis', 'port' => '6379', 'password' => 'R3dis-pw', 'database' => '1']]]],
];
"""
NETS = {"shop-php": {"shop_default": {"IPAddress": "172.20.0.3", "Aliases": ["php"]}},
        "shop-db": {"shop_default": {"IPAddress": "172.20.0.2", "Aliases": ["db"]}},
        "shop-redis": {"shop_default": {"IPAddress": "172.20.0.4", "Aliases": ["redis"]}},
        "other-db": {"other_default": {"IPAddress": "172.30.0.2", "Aliases": ["db"]}}}
STORES = [{"store": "mysql", "role": "db", "from": "env.php", "host": "db", "port": 3306, "name": "magento",
           "user_set": True, "password_set": True, "target": ""},
          {"store": "redis", "role": "cache", "from": "env.php", "host": "redis", "port": 6379, "name": "1",
           "user_set": False, "password_set": True, "target": ""}]


@pytest.fixture
def D(tmp_path, monkeypatch):
    legacy = probeload.load()
    kit, ds = legacy.v2["kit"], legacy.v2["datastore"]
    shop = tmp_path / "srv/shop"
    (shop / "app/etc").mkdir(parents=True)
    (shop / "app/etc/env.php").write_text(ENV_PHP)
    calls = []

    def sh(argv, **kw):
        calls.append((argv, kw))
        if argv[:2] == ["docker", "ps"]:
            return 0, "\n".join(NETS).encode() + b"\n", ""
        if argv[:2] == ["docker", "inspect"]:
            return 0, "".join(f"/{n} {json.dumps(NETS[n])}\n" for n in argv[3:] if n in NETS).encode(), ""
        return 127, b"", "not found"
    monkeypatch.setattr(kit, "sh", sh)
    state = tmp_path / "state"
    state.mkdir()
    cfg = {"reads": ["datastore"], "datastore": {"exec": False, "projects": ["shop"]}}
    ctx = kit.make_ctx("read", cfg, None, str(state), "collect", legacy)
    ctx.share["discovery"] = {"projects": [{"name": "shop", "path": str(shop), "kind": "magento2",
                                            "containers": ["shop-php"], "stores": STORES}]}
    return legacy, kit, ds, ctx, shop, calls


def test_remember_keeps_no_secret(D):
    legacy, kit, ds, ctx, shop, calls = D
    ds.remember(ctx)
    raw = open(os.path.join(ctx.state, ds.REMEMBER)).read()
    assert "S3cr3t" not in raw and "R3dis" not in raw and "password_set" not in raw
    assert json.loads(raw)["shop"]["kind"] == "magento2"


def test_project_gates(D):
    legacy, kit, ds, ctx, shop, calls = D
    ds.remember(ctx)
    assert ds.project_of(ctx, "shop")["path"] == str(shop)
    for name, why in (("../etc", "bad params"), ("blog", "project not enabled in config.json")):
        with pytest.raises(kit.Refused, match=why):
            ds.project_of(ctx, name)
    ctx.cfg["datastore"]["projects"] = ["*"]
    with pytest.raises(kit.Refused, match="unknown project"):
        ds.project_of(ctx, "blog")


def test_credentials_each_source(D):
    legacy, kit, ds, ctx, shop, calls = D
    ds.remember(ctx)
    p = ds.project_of(ctx, "shop")
    m = ds.credentials(ctx, p, p["stores"][0])
    assert (m["host"], m["user"], m["password"], m["db"], m["prefix"]) == ("db", "shop", "S3cr3t-pw", "magento", "m2_")
    r = ds.credentials(ctx, p, p["stores"][1])
    assert (r["host"], r["port"], r["password"], r["db"]) == ("redis", 6379, "R3dis-pw", "1")
    (shop / ".env").write_text("DATABASE_URL=mysql://app:p%40ss@db:3307/shop\n")
    e = ds.credentials(ctx, p, dict(p["stores"][0], **{"from": ".env"}))
    assert (e["user"], e["password"], e["port"], e["db"]) == ("app", "p@ss", 3307, "shop")
    (shop / "wp-config.php").write_text("<?php define('DB_NAME','wp'); define('DB_USER','u');"
                                        "define('DB_PASSWORD','pw'); define('DB_HOST','db:3308');\n$table_prefix = 'x_';\n")
    w = ds.credentials(ctx, p, dict(p["stores"][0], **{"from": "wp-config.php"}))
    assert (w["db"], w["port"], w["prefix"]) == ("wp", 3308, "x_")


@pytest.mark.parametrize("old,new", [("'S3cr3t-pw'", '"a\\nb"'), ("'host' => 'db'", "'host' => 'db;rm -rf /'"),
                                     ("'magento'", "'../x'"), ("'m2_'", "'a b'")])
def test_credentials_hostile_env_php(D, old, new):
    legacy, kit, ds, ctx, shop, calls = D
    (shop / "app/etc/env.php").write_text(ENV_PHP.replace(old, new, 1))
    ds.remember(ctx)
    p = ds.project_of(ctx, "shop")
    with pytest.raises(kit.Refused, match="credentials not usable"):
        ds.credentials(ctx, p, p["stores"][0])


def test_target_on_shared_network_only(D):
    legacy, kit, ds, ctx, shop, calls = D
    ds.remember(ctx)
    p = ds.project_of(ctx, "shop")
    t = ds.target_of(ctx, p, p["stores"][0])
    assert t == {"via": "network", "container": "shop-db", "host": "172.20.0.2", "port": 3306}
    assert ds.target_label(t) == "shop-db"                       # other-db (alias db, other network) never wins
    with pytest.raises(kit.Refused, match="store not reachable"):
        ds.target_of(ctx, p, dict(p["stores"][0], host="mail"))


def test_non_root_remember_never_raises(D, monkeypatch):
    legacy, kit, ds, ctx, shop, calls = D
    monkeypatch.setattr(kit, "sh", lambda argv, **kw: (127, b"", "permission denied"))
    ctx.share.pop("discovery")
    ds.remember(ctx)                                             # no discovery: writes {} and returns
