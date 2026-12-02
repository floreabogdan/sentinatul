import json

from tests import probeload


def ctx(P, tmp_path, kind="inventory", mode="collect"):
    c = P.v2["kit"].make_ctx(kind, {"server": "t"}, tmp_path, tmp_path, mode, P)
    c.share["_put"] = {}
    c.put = lambda name, data: c.share["_put"].__setitem__(name, data)
    return c


DF = json.dumps({"Images": [{"ID": "sha256:" + "a" * 64, "Repository": "shop", "Tag": "1", "Size": "1.2GB",
                             "SharedSize": "300MB", "Containers": "2"}],
                 "Volumes": [{"Name": "shop_db", "Size": "3.5GiB", "Links": "1"}, {"Name": "../x", "Size": "1B"}],
                 "BuildCache": [{"Size": "10MB"}, {"Size": "garbage"}]}).encode()



def test_parse_df():
    d = probeload.load().v2["disk"].parse_df(DF)
    assert d["volumes"] == [{"name": "shop_db", "bytes": int(3.5 * (1 << 30)), "links": 1}]
    assert d["images"][0] == {"id": "sha256:" + "a" * 64, "tags": ["shop:1"], "bytes": 1_200_000_000,
                              "shared": 300_000_000, "containers": 2}
    assert d["build_cache"] == 10_000_000 and probeload.load().v2["disk"].parse_df(b"{oops") == \
        {"volumes": [], "images": [], "build_cache": 0}


def test_missing_docker_is_missing_tool(tmp_path, monkeypatch):
    P = probeload.load(); dk = P.v2["disk"]
    def sh(argv, **k):
        return (0, b"2048\t/srv/shop\n", "") if argv[3] == "du" else (127, b"", "docker: not found")
    monkeypatch.setattr(P.v2["kit"], "sh", sh)
    c = ctx(P, tmp_path, kind="inventory")
    c.share["discovery"] = {"projects": [{"name": "shop", "path": "/srv/shop"}]}
    dk.collect_disk(c)
    doc = json.loads(c.share["_put"]["meta/disk.json"])
    assert doc["projects"] == [{"name": "shop", "bytes": 2048 * 1024}] and doc["volumes"] == [] and doc["images"] == []
    assert P.CAPS["disk.docker"]["status"] == "missing-tool"


def test_dry_run_non_root_never_raises(tmp_path, monkeypatch):
    P = probeload.load(); kit = P.v2["kit"]
    monkeypatch.setattr(kit, "sh", lambda argv, **k: (_ for _ in ()).throw(OSError("boom")))
    c = ctx(P, tmp_path, kind="inventory", mode="dry-run"); c.root = False
    c.share["discovery"] = {"projects": [{"name": "shop", "path": "/srv/shop"}]}
    kit.run_part(c, kit.registry()["collectors"]["disk"])
