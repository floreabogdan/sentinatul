"""Exposure context (research #8, Batch 17): internet-facing vs internal only, a chip and a sort key, no demotion."""
from __future__ import annotations

import json

from sentinel import access, crossfind, fixplan, importer, insights, servers
from tests.test_sentinel import conn, vuln, write_run  # noqa: F401 - the conn fixture

IMAGES = {"nginx:1": "CVE-2026-0001", "shop-php:1": "CVE-2026-0002", "mysql:8": "CVE-2026-0003",
          "builder:1": "CVE-2026-0004", "tools:1": "CVE-2026-0005"}
CONTAINERS = [
    {"name": "shop-nginx", "image": "nginx:1", "workdir": "/var/www/docker/shop", "virtual_host": "shop.example.ro"},
    {"name": "shop-php", "image": "shop-php:1", "workdir": "/var/www/docker/shop"},             # behind the web tier
    {"name": "shop-db", "image": "mysql:8", "workdir": "/var/www/docker/shop", "ports": "127.0.0.1:3306->3306/tcp"},
    {"name": "tools-cron", "image": "tools:1", "workdir": "/var/www/docker/tools"},              # no vhost anywhere
]


def import_fleet(conn, tmp_path, meta_extra):
    d = write_run(tmp_path / "in", "r1", {img: [vuln(cve, sev="CRITICAL")] for img, cve in IMAGES.items()})
    meta = json.loads((d / "meta.json").read_text())
    (d / "meta.json").write_text(json.dumps({**meta, **meta_extra}))
    insights._cache.clear()
    importer.import_run(conn, d)
    return insights.snapshot(conn)


def test_exposure_per_target_and_cve(conn, tmp_path):
    snap = import_fleet(conn, tmp_path, {"containers": CONTAINERS, "projects": [
        {"name": "shop", "path": "/var/www/docker/shop"}, {"name": "tools", "path": "/var/www/docker/tools"}]})
    by_name = {t["name"]: snap.exposure.get(t["id"]) for t in snap.targets.values()}
    assert by_name == {"nginx:1": "internet", "shop-php:1": "internet", "mysql:8": "internal",
                       "builder:1": "internal", "tools:1": "internal"}
    tid = {t["name"]: t["id"] for t in snap.targets.values()}
    assert insights.exposure_of(snap.exposure, [tid["mysql:8"], tid["nginx:1"]]) == "internet"
    assert insights.exposure_of(snap.exposure, [tid["mysql:8"], tid["builder:1"]]) == "internal"
    assert insights.exposure_of(snap.exposure, [999]) is None                          # unknown: no chip
    # all five CVEs are the same priority: internet-facing first, nothing demoted
    srv = servers.get(conn, 1)
    rows = crossfind.rows(conn, [srv], {1: access.FULL})
    assert {r["priority"] for r in rows} == {rows[0]["priority"]}
    assert [r["exposure"] for r in rows] == ["internet", "internet", "internal", "internal", "internal"]
    plan = fixplan.build(conn, 1, None, snap.exposure)
    assert [r["exposure"] for r in plan["remedies"]][:2] == ["internet", "internet"]


def test_no_container_list_means_no_exposure(conn, tmp_path):
    snap = import_fleet(conn, tmp_path, {})
    assert snap.exposure == {}
    assert {r["exposure"] for r in crossfind.rows(conn, [servers.get(conn, 1)], {1: access.FULL})} == {None}
