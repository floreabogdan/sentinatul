"""B8: the domains of a project area come from VIRTUAL_HOST, from the vhosts read inside its containers
and from host vhosts that proxy to a port one of its containers publishes (probe 1.3 facts)."""
from sentinel import insights
from tests.test_sentinel import client  # noqa: F401


def _snap(containers, vhosts=None, projects=()):
    snap = insights.Snapshot.__new__(insights.Snapshot)
    snap.server_id = 2
    snap.meta = {"projects": list(projects), "containers": containers, "scans": []}
    if vhosts is not None:
        snap.meta["vhosts"] = vhosts
    snap.targets, snap.by_target, snap.fixable = {}, {}, {}
    return snap


def _areas(*a, **kw):
    return {x["key"]: x for x in _snap(*a, **kw)._areas()}


def _ctr(name, workdir, **kw):
    return {"name": name, "image": "img:1", "status": "Up", "ports": "", "workdir": workdir, **kw}


def _vh(file, names, proxy=(), server="apache"):
    return {"server": server, "file": file, "names": list(names), "listen": [], "root": None,
            "proxy_pass": list(proxy)}


SHOP = {"name": "shop", "path": "/var/www/docker/shop"}
DESK = {"name": "desk", "path": "/var/www/docker/desk"}


def test_area_domains_keep_virtual_host():
    a = _areas([_ctr("shop-web", "/var/www/docker/shop", virtual_host="shop.example.ro, www.shop.example.ro")],
               projects=[SHOP])
    assert a["shop"]["vhosts"] == ["shop.example.ro", "www.shop.example.ro"]
    assert a["shop"]["exposed"]


def test_area_domains_from_container_vhosts():
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907"),
            _ctr("desk-app", "/var/www/docker/desk", id="aaaaaaaaaaaa")]
    vh = [_vh("container 1150e7515907:/opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", ["testlink.example.ro"]),
          _vh("container aaaaaaaaaaaa:/etc/apache2/sites-enabled/000-default.conf", ["desk.example.ro"]),
          _vh("container bbbbbbbbbbbb:/etc/apache2/sites-enabled/x.conf", ["other.example.ro"])]
    a = _areas(ctrs, vh, projects=[SHOP, DESK])
    # no published port, nothing forwards to them: configured, not seen from outside
    assert a["shop"]["vhosts_internal"] == ["testlink.example.ro"] and a["shop"]["vhosts"] == []
    assert a["desk"]["vhosts_internal"] == ["desk.example.ro"]
    assert not a["shop"]["exposed"] and not a["desk"]["exposed"]
    assert "other.example.ro" not in a["shop"]["vhosts_internal"] + a["desk"]["vhosts_internal"]


def test_area_domains_drop_placeholders():
    ctrs = [_ctr("app", "/var/www/docker/shop", id="1150e7515907")]
    vh = [_vh("container 1150e7515907:/etc/apache2/sites-enabled/000-default.conf",
              ["www.example.com", "example.com", "localhost", "_", "*", "10.0.0.5", "intranet", "~^(.+)$",
               "real.example.ro", "REAL.example.ro."])]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts_internal"] == ["real.example.ro"]
    assert insights.real_names(["*.example.ro", "::1", "[::1]", "a" * 300 + ".ro", 5]) == ["*.example.ro"]


def test_area_domains_from_host_proxy_pass_published_port():
    ctrs = [_ctr("shop-web", "/var/www/docker/shop", ports="127.0.0.1:8081->80/tcp", id="1150e7515907"),
            _ctr("desk-web", "/var/www/docker/desk", ports="0.0.0.0:8082->80/tcp, :::8082->80/tcp")]
    vh = [_vh("/etc/nginx/sites-enabled/shop", ["shop.example.ro", "www.shop.example.ro"],
              ["http://127.0.0.1:8081"], server="nginx"),
          _vh("/etc/apache2/sites-enabled/desk.conf", ["desk.example.ro"], ["http://localhost:8082/"])]
    a = _areas(ctrs, vh, projects=[SHOP, DESK])
    assert a["shop"]["vhosts"] == ["shop.example.ro", "www.shop.example.ro"]
    assert a["desk"]["vhosts"] == ["desk.example.ro"]


def test_area_domains_ignore_proxy_to_unpublished_port():
    ctrs = [_ctr("shop-web", "/var/www/docker/shop", ports="127.0.0.1:8081->80/tcp")]
    vh = [_vh("/etc/nginx/sites-enabled/a", ["a.example.ro"], ["http://127.0.0.1:9000"], server="nginx"),
          _vh("/etc/nginx/sites-enabled/b", ["b.example.ro"], ["http://10.0.0.7:8081"], server="nginx"),
          _vh("/etc/nginx/sites-enabled/c", ["c.example.ro"], ["http://backend"], server="nginx")]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts"] == [] and a["shop"]["vhosts_internal"] == []


def test_area_domains_old_bundle_without_container_id():
    """A 1.2 probe reports no container id: container vhosts cannot be placed, nothing breaks."""
    ctrs = [_ctr("testlink", "/var/www/docker/shop", virtual_host="tl.example.ro")]
    vh = [_vh("container 1150e7515907:/opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", ["testlink.example.ro"]),
          {"file": 5, "names": "x", "proxy_pass": None}, "junk"]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts"] == ["tl.example.ro"]
    assert _areas(ctrs, None, projects=[SHOP])["shop"]["vhosts"] == ["tl.example.ro"]


TL = "container 1150e7515907:/opt/bitnami/apache/conf/vhosts/testlink-vhost.conf"


def test_container_vhost_domain_exposed_when_port_published():
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907", ports="0.0.0.0:8080->8080/tcp")]
    a = _areas(ctrs, [_vh(TL, ["testlink.example.ro"])], projects=[SHOP])
    assert a["shop"]["vhosts"] == ["testlink.example.ro"] and a["shop"]["vhosts_internal"] == []
    assert a["shop"]["exposed"]


def test_container_vhost_on_loopback_port_only_is_internal():
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907", ports="127.0.0.1:8080->8080/tcp")]
    a = _areas(ctrs, [_vh(TL, ["testlink.example.ro"])], projects=[SHOP])
    assert a["shop"]["vhosts"] == [] and a["shop"]["vhosts_internal"] == ["testlink.example.ro"]
    assert not a["shop"]["exposed"]


def test_container_vhost_domain_exposed_when_host_forwards():
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907", ports="127.0.0.1:8080->8080/tcp")]
    vh = [_vh(TL, ["testlink.example.ro"]),
          _vh("/etc/nginx/sites-enabled/tl", ["tl.redwood.example"], ["http://127.0.0.1:8080"], server="nginx")]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts"] == ["testlink.example.ro", "tl.redwood.example"] and a["shop"]["exposed"]


def test_area_domains_from_host_proxy_to_container_ip():
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907", ips=["172.18.0.5"]),
            _ctr("desk-web", "/var/www/docker/desk", ips=["172.19.0.7", "bad"])]
    vh = [_vh(TL, ["testlink.example.ro"]),
          _vh("/etc/nginx/sites-enabled/tl", ["tl.redwood.example"], ["http://172.18.0.5:8080/"], server="nginx"),
          _vh("/etc/apache2/sites-enabled/desk.conf", ["desk.redwood.example"], ["https://172.19.0.7"]),
          _vh("/etc/nginx/sites-enabled/x", ["x.redwood.example"], ["http://172.18.0.99:80"], server="nginx"),
          _vh("/etc/nginx/sites-enabled/y", ["y.redwood.example"], ["http://172.18.0.55:80"], server="nginx")]
    a = _areas(ctrs, vh, projects=[SHOP, DESK])
    assert a["shop"]["vhosts"] == ["testlink.example.ro", "tl.redwood.example"] and a["shop"]["exposed"]
    assert a["desk"]["vhosts"] == ["desk.redwood.example"]
    assert "x.redwood.example" not in a["shop"]["vhosts"] + a["desk"]["vhosts"]
    assert "y.redwood.example" not in a["shop"]["vhosts"] + a["desk"]["vhosts"]


def test_area_page_shows_internal_domain(client, tmp_path):
    import json
    from sentinel import importer
    from sentinel.db import connect
    from tests.test_sentinel import login, write_infra_run
    tc, settings = client
    d = write_infra_run(tmp_path / "inbox")
    meta = json.loads((d / "meta.json").read_text())
    meta["containers"][0]["id"] = "1150e7515907"
    meta["vhosts"] = [_vh("container 1150e7515907:/etc/apache2/sites-enabled/000-default.conf",
                          ["intern.example.ro"])]
    (d / "meta.json").write_text(json.dumps(meta))
    c = connect(settings.db_path)
    importer.import_run(c, d)
    c.close()
    login(tc)
    page = tc.get("/project/shop").text
    assert "intern.example.ro" in page and "configured, not reachable from outside" in page    # English UI
    assert 'href="https://intern.example.ro"' not in page


def test_area_domains_from_host_proxy_into_published_port_range():
    """Review M-8: docker shows a published range as 0.0.0.0:8000-8010->8000-8010/tcp."""
    ctrs = [_ctr("shop-web", "/var/www/docker/shop", ports="127.0.0.1:8000-8010->8000-8010/tcp")]
    vh = [_vh("/etc/nginx/sites-enabled/a", ["a.example.ro"], ["http://127.0.0.1:8005"], server="nginx"),
          _vh("/etc/nginx/sites-enabled/b", ["b.example.ro"], ["http://127.0.0.1:8011"], server="nginx")]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts"] == ["a.example.ro"]


def test_container_vhost_public_with_wide_published_range():
    """Review R2-M4: 0.0.0.0:1-65535 is too wide to map ports one by one, but it still publishes the container."""
    ctrs = [_ctr("testlink", "/var/www/docker/shop", id="1150e7515907", ports="0.0.0.0:1-65535->1-65535/tcp")]
    vh = [_vh(TL, ["testlink.example.ro"]),
          _vh("/etc/nginx/sites-enabled/x", ["x.redwood.example"], ["http://127.0.0.1:8080"], server="nginx")]
    a = _areas(ctrs, vh, projects=[SHOP])
    assert a["shop"]["vhosts"] == ["testlink.example.ro"] and a["shop"]["vhosts_internal"] == []
