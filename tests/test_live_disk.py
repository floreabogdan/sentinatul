import json
from sentinel import liveerrors
from tests.live_fixture import live_db

GiB = 1 << 30


def kinds(c): return [r["kind"] for r in c.execute("SELECT kind FROM events ORDER BY id")]


def feed(tmp_path, c, s, srv, doc, day):
    p = tmp_path / "disk.json"
    p.write_text(json.dumps(doc))
    liveerrors.on_disk(c, s, srv, p, "meta/disk.json", f"{day}T03:00:00+00:00")
    c.commit()


def caps(tmp_path, statuses):
    b = tmp_path / "b"
    b.mkdir(exist_ok=True)
    (b / "capabilities.json").write_text(json.dumps(
        {"collectors": {n: {"status": st, "reason": "r"} for n, st in statuses.items()}}))
    return b


def disk(shop, vol=1 * GiB):
    return {"schema": 1, "projects": [{"name": "shop", "bytes": shop}], "truncated": [],
            "volumes": [{"name": "shop_db", "bytes": vol, "links": 1}],
            "images": [{"id": "sha256:" + "a" * 64, "tags": ["shop:1"], "bytes": GiB, "shared": 0, "containers": 2}],
            "build_cache": 5 * GiB}


def test_disk_rows_and_growth(tmp_path):
    s, c, srv = live_db(tmp_path)
    feed(tmp_path, c, s, srv, disk(8 * GiB), "2026-11-20")
    feed(tmp_path, c, s, srv, disk(9 * GiB), "2026-11-25")
    assert kinds(c) == []
    feed(tmp_path, c, s, srv, disk(11 * GiB), "2026-11-27")
    rows = {(r["kind"], r["name"]) for r in c.execute("SELECT kind, name FROM disk_usage WHERE day = '2026-11-27'")}
    assert rows == {("project", "shop"), ("volume", "shop_db"), ("image", "sha256:" + "a" * 64), ("cache", "build")}
    assert kinds(c) == ["disk_growth"]
    assert c.execute("SELECT scope FROM events").fetchone()[0] == "shop"
    feed(tmp_path, c, s, srv, disk(12 * GiB), "2026-11-28")
    assert kinds(c) == ["disk_growth"]


def test_hostile_disk(tmp_path):
    s, c, srv = live_db(tmp_path)
    doc = {"projects": [{"name": "../x", "bytes": 1}, {"name": "a", "bytes": -5}, {"name": "b", "bytes": "9"}] * 400,
           "volumes": "x", "images": [{"id": "<b>", "bytes": 1}], "build_cache": 10**30}
    feed(tmp_path, c, s, srv, doc, "2026-11-27")
    feed(tmp_path, c, s, srv, disk(GiB), "not-a-day")
    assert c.execute("SELECT COUNT(*) FROM disk_usage").fetchone()[0] == 0


def test_coverage_drop_two_in_a_row(tmp_path):
    s, c, srv = live_db(tmp_path)
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"docker": "ok", "git": "ok"}))
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"docker": "denied", "git": "ok"}))
    assert kinds(c) == []
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"docker": "missing-tool"}))
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"docker": "error"}))
    assert kinds(c) == ["coverage_drop"]
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"docker": "ok", "new": "denied"}))
    liveerrors.coverage(c, s, srv, caps(tmp_path, {"new": "denied"}))
    assert kinds(c) == ["coverage_drop"]
