"""ui-redesign B8/B9: the Software page answers "Where do we run X?" (a catalogue of what runs where)."""
import json
import re
from html import unescape

from sentinel import access, importer, insights, servers, software
from tests.roles_fixture import as_user, roles_app, user
from tests.test_sentinel import vuln, write_run

# server 1 gets a richer scan: official images in alpha and beta, a custom one, the host and its kernel
IMAGES = {"alpha": ["php:8.1-fpm", "nginx:1.25-alpine"], "beta": ["php:8.2-fpm", "mailhog/mailhog:latest"]}


def shop_run(inbox):
    reports = {img: [] for imgs in IMAGES.values() for img in imgs}
    reports["php:8.1-fpm"] = [vuln("CVE-2099-0101", pkg="libxml2", sev="CRITICAL")]
    reports["host-os"] = [vuln("CVE-2099-0102", pkg="openssl", sev="HIGH")]
    d = write_run(inbox, "r-shop", reports)
    meta = json.loads((d / "meta.json").read_text())
    for s in meta["scans"]:
        if s["name"] == "host-os":
            s["kind"] = "host"
    containers = [{"name": f"{p}-{img.split(':')[0].split('/')[-1]}", "image": img, "project": p, "status": "Up",
                   "workdir": f"/var/www/docker/{p}", "ports": ""} for p, imgs in IMAGES.items() for img in imgs]
    meta.update(schema=2, kernel="6.1.0-25-amd64", os="Debian GNU/Linux 12 (bookworm)",
                projects=[{"name": n, "path": f"/var/www/docker/{n}", "lockfiles": []} for n in IMAGES],
                containers=containers)
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def shop_app(tmp_path):
    app, s, c = roles_app(tmp_path)
    importer.import_run(c, shop_run(tmp_path / "in" / "shop"))
    insights._cache.clear()
    return app, s, c


def products(cat):
    return {p["product"]: p for g in cat["groups"] for p in g["products"]}


def count(cat):
    return sum(v["count"] for g in cat["groups"] for p in g["products"] for v in p["versions"])


def test_catalogue_groups_and_counts(tmp_path):
    app, s, c = shop_app(tmp_path)
    cat = software.catalogue(c, [servers.get(c, 1)], {1: access.FULL})
    titles = [g["title"] for g in cat["groups"]]
    assert titles == [t for t in software.GROUPS if t in titles]           # fixed order
    assert {"Operating systems", "Kernels", "Runtimes", "Web servers", "Other container images"} <= set(titles)
    php = products(cat)["PHP"]
    assert [v["version"] for v in php["versions"]] == ["8.2", "8.1"] and all(v["count"] == 1 for v in php["versions"])
    assert products(cat)["nginx"]["versions"][0]["version"] == "1.25"
    assert products(cat)["mailhog/mailhog"]["versions"][0]["version"] == "latest"
    assert products(cat)["Linux"]["versions"][0]["version"] == "6.1.0-25-amd64"


def test_catalogue_scoped_for_viewer(tmp_path):
    app, s, c = shop_app(tmp_path)
    srv = servers.get(c, 1)
    full = software.catalogue(c, [srv], {1: access.FULL})
    mine = software.catalogue(c, [srv], {1: access.view_scope(c, user(c, "vv"), srv)})
    assert count(full) > count(mine) > 0
    assert "8.2" not in [v["version"] for v in products(mine)["PHP"]["versions"]]     # beta is not vv's
    assert not [g for g in mine["groups"] if g["title"] in ("Operating systems", "Kernels")]   # no host for vv
    assert software.catalogue(c, [srv], {})["groups"] == []                  # no scope: nothing


def test_catalogue_marks_unscanned_servers(tmp_path):
    app, s, c = shop_app(tmp_path)
    c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(3, 'juniper', 'Juniper', 1)")
    c.commit()
    srvs = [servers.get(c, i) for i in (1, 2, 3)]
    cat = software.catalogue(c, srvs, {i: access.FULL for i in (1, 2, 3)})
    assert [r["slug"] for r in cat["partial"]] == ["juniper"]


def test_places_shows_zero_vulns(tmp_path):
    app, s, c = shop_app(tmp_path)
    rows = software.places(c, [servers.get(c, 1)], {1: access.FULL}, "PHP", "8.1")
    assert [(r["area"]["key"], r["where"], r["vulns"]) for r in rows] == [("alpha", "alpha-php", 1)]
    rows = software.places(c, [servers.get(c, 1)], {1: access.FULL}, "PHP", "8.2")
    assert [r["vulns"] for r in rows] == [0]
    assert software.places(c, [servers.get(c, 1)], {1: access.view_scope(c, user(c, "vv"), servers.get(c, 1))},
                           "PHP", "8.2") == []
    assert software.places(c, [servers.get(c, 1)], {1: access.FULL}, "nope", "1") == []


# ---------- B9: the page ----------

def test_software_home_shows_catalogue(tmp_path):
    app, _, _ = shop_app(tmp_path)
    html = as_user(app, "own").get("/software").text
    assert "Where do we run" in html and "Runtimes" in html and "Web servers" in html
    assert 'href="/software?product=PHP&amp;v=8.1"' in html
    assert 'aria-label="Home menu"' in html                         # a home page


def test_software_version_click_lists_places(tmp_path):
    app, _, _ = shop_app(tmp_path)
    own = as_user(app, "own")
    html = own.get("/software").text
    link = re.search(r'href="(/software\?product=PHP[^"]+v=8\.1[^"]*)"', html).group(1)
    page = own.get(unescape(link)).text
    assert "PHP 8.1" in page and 'href="/s/redwood-staging/project/alpha"' in page
    assert 'href="/s/redwood-staging/findings?target=' in page


def test_software_server_filter_and_old_all(tmp_path):
    app, _, _ = shop_app(tmp_path)
    own = as_user(app, "own")
    assert "MERIDIAN corp" in own.get("/software").text                  # the server chips
    on = own.get("/software?on=meridian").text
    assert "PHP" not in on and "gamma-php" in on
    assert own.get("/s/redwood-staging/software", follow_redirects=False).headers["location"] == "/software?on=redwood-staging"
    assert own.get("/software?q=php&all=1").status_code == 200
    vv = as_user(app, "vv")
    page = vv.get("/software?on=meridian").text                          # invisible → ignored, vv's servers only
    assert "MERIDIAN corp" not in page and "gamma" not in page and "v=8.2" not in page and "v=8.1" in page


def test_software_search_still_works_and_shows_zero(tmp_path):
    app, _, _ = shop_app(tmp_path)
    html = as_user(app, "own").get("/software?q=nginx").text
    assert "nginx:1.25-alpine" in html and "Where do we run" in html
    row = html[html.index("alpha-nginx"):]
    assert re.search(r'findings\?target=\d+&amp;p=4&amp;acc=1">0</a>', row[:2000])


# ---------- independent review M4, M5 ----------

def vuln_counts(c, fn):
    """Run fn() and return the CVE-count statements it sent."""
    seen = []
    c.set_trace_callback(seen.append)
    try:
        out = fn()
    finally:
        c.set_trace_callback(None)
    return out, [q for q in seen if "COUNT(DISTINCT vuln_id)" in q]


def test_vuln_counts_one_query_per_server_not_per_row(tmp_path):     # M4
    app, s, c = shop_app(tmp_path)
    srvs = [servers.get(c, 1), servers.get(c, 2)]
    scopes = {1: access.FULL, 2: access.FULL}
    res, qs = vuln_counts(c, lambda: software.search(c, srvs, "php", scopes))
    images = [r for r in res["rows"] if r["type"] == "image" and r["tid"]]
    assert len(images) > len({r["srv"]["id"] for r in images})       # more rows than servers
    assert len(qs) == 1 + len({r["srv"]["id"] for r in images})       # the package query + one per server
    assert {r["name"]: r["vulns"] for r in images}["php"] is not None
    rows, qs = vuln_counts(c, lambda: software.places(c, srvs, scopes, "Other container images", "latest")
                           + software.places(c, srvs, scopes, "PHP", "8.1"))
    assert len(qs) <= 2 and any(p["vulns"] == 1 for p in rows)


def test_unknown_product_is_not_found(tmp_path):                    # M5
    app, s, c = shop_app(tmp_path)
    r = as_user(app, "own").get("/software?product=NoSuchThing&v=1.0")
    assert r.status_code == 404 and "Not found" in r.text and "NoSuchThing" not in r.text.split('<main class="content">')[-1]
    r = as_user(app, "vv").get("/software?product=Other%20container%20images&v=latest")     # beta's mailhog
    assert r.status_code == 404
