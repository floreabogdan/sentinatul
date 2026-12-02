# tests/test_probe_discovery.py
import json, os
from tests.probeload import load

probe = load()
disc = probe.v2["discovery"]


def _tree(tmp_path):
    shop = tmp_path / "shop"
    (shop / "bin").mkdir(parents=True)
    (shop / "bin" / "magento").write_text("#!php")
    (shop / "composer.json").write_text(json.dumps({"require": {"magento/product-community-edition": "2.4.7"}}))
    (shop / "vendor" / "x").mkdir(parents=True)
    (shop / "vendor" / "x" / "package.json").write_text("{}")
    (shop / "front").mkdir()
    (shop / "front" / "package.json").write_text(json.dumps({"dependencies": {"next": "14"}}))
    (shop / "a" / "b" / "c" / "d").mkdir(parents=True)
    (shop / "a" / "b" / "c" / "d" / "go.mod").write_text("module x")
    os.symlink("/etc", shop / "etc-link")
    return shop


def test_walk_markers(tmp_path):
    shop = _tree(tmp_path)
    top, comps, extras = disc.walk_markers(probe, str(shop), 3)
    assert top == ["composer.json", "bin/magento"]                           # MARKERS order
    assert comps == [{"rel": "front", "markers": ["package.json"]}]          # vendor pruned, depth 4 not reached
    assert disc.walk_markers(probe, str(tmp_path / "missing"), 3) == ([], [], set())


def test_kinds():
    assert disc.kinds_of({"bin/magento", "composer.json"}, set(), set(), set())[0] == "magento2"
    k = disc.kinds_of({"package.json"}, set(), {"next", "express"}, set())
    assert k == ["node", "node:next", "node:express"] and disc.kind_of(k) == "node"
    assert disc.kinds_of({"artisan"}, {"laravel/framework"}, set(), set()) == ["laravel"]
    assert disc.kinds_of(set(), {"drupal/core-recommended"}, set(), set()) == ["drupal"]
    assert disc.kinds_of(set(), set(), set(), {"index.html"}) == ["static"]
    assert disc.kind_of([]) == "unknown"


def test_read_json_hostile(tmp_path):
    (tmp_path / "composer.json").write_text("[1,2]")
    (tmp_path / "big.json").write_text("{" + " " * (2 << 20) + "}")
    assert disc.read_json(probe, str(tmp_path), "composer.json") == {}
    assert disc.read_json(probe, str(tmp_path), "big.json") == {}


from tests.probe_part_fixture import run_probe_part  # noqa: E402


def _topo(shop, extra):
    return {"containers": [{"name": "shop-php", "state": "running", "compose": {"project": "shop", "workdir": str(shop)},
                            "mounts": [{"type": "bind", "source": str(extra), "dest": "/data", "rw": True},
                                       {"type": "bind", "source": "/etc/nginx", "dest": "/etc/nginx", "rw": False}]},
                           {"name": "lonely", "state": "running", "compose": {"project": ""}, "mounts": []}],
            "vhosts": [{"names": ["shop.example.ro"], "host_root": str(shop / "pub"), "target": ""},
                       {"names": ["old.example.ro"], "host_root": "", "target": ""}]}


def test_build_projects(tmp_path):
    shop = _tree(tmp_path / "roots")
    extra = tmp_path / "srv" / "media"
    extra.mkdir(parents=True)
    (tmp_path / "roots" / "loose" / "app").mkdir(parents=True)
    (tmp_path / "roots" / "loose" / "app" / "composer.json").write_text("{}")
    legacy = [{"name": "shop", "path": str(shop), "owner": "web"}]
    d = disc.build(probe, legacy, _topo(shop, extra), [str(tmp_path / "roots")], 3)
    p = d["projects"][0]
    assert (p["name"], p["kind"], p["found_by"][:1]) == ("shop", "magento2", ["root"])
    assert "marker:bin/magento" in p["found_by"] and "node" in p["kinds"]
    assert p["components"] == [{"rel": "front", "kind": "node", "markers": ["package.json"]}]
    assert p["containers"] == ["shop-php"] and p["sites"] == ["shop.example.ro"]
    media = d["projects"][1]
    assert (media["name"], media["found_by"]) == ("media", ["mount"])
    assert all(not x["path"].startswith("/etc") for x in d["projects"])
    assert d["unassigned"]["containers"] == ["lonely"] and d["unassigned"]["sites"] == ["old.example.ro"]
    assert d["unassigned"]["marker_dirs"] == [{"path": str(tmp_path / "roots" / "loose" / "app"), "markers": ["composer.json"]}]
    assert disc.unique_name("shop", {"shop", "shop-2"}) == "shop-3"


def test_discovery_dry_run_non_root(tmp_path, monkeypatch):
    shop = _tree(tmp_path / "roots")
    share = {"topology": {"containers": [], "vhosts": []}}
    monkeypatch.setattr(probe, "SHARE", {"projects": [{"name": "shop", "path": str(shop), "owner": "web"}],
                                         "roots": [str(tmp_path / "roots")]}, raising=False)
    ctx, calls = run_probe_part(probe, "discovery", tmp_path, {}, share=share, monkeypatch=monkeypatch)
    assert ctx.share["discovery"]["projects"][0]["name"] == "shop" and calls == []
    assert not (tmp_path / "staging" / "meta" / "projects.json").exists()
