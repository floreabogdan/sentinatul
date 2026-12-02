# tests/test_probe_topology.py
import json
from tests.probeload import load

probe = load()
topo = probe.v2["topology"]

INSPECT = {
    "Id": "0123456789abcdef" * 4, "Name": "/shop-php", "Image": "sha256:" + "a" * 64, "RestartCount": 2,
    "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Pid": 4242,
              "StartedAt": "2026-11-27T08:00:00.123Z", "FinishedAt": "0001-01-01T00:00:00Z",
              "Health": {"Status": "healthy"}},
    "Config": {"Image": "shop-php:latest", "User": "www-data", "Env": ["DB_PASSWORD=hunter2"],
               "Healthcheck": {"Test": ["CMD", "curl", "-u", "admin:hunter2", "http://x"]},
               "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "php",
                          "com.docker.compose.project.working_dir": "/var/www/shop",
                          "com.docker.compose.project.config_files": "/var/www/shop/docker-compose.yml",
                          "com.docker.compose.depends_on": "db:service_started:false,redis:service_healthy:true",
                          "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$hunter2"}},
    "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "Memory": 2147483648, "NanoCpus": 2000000000},
    "NetworkSettings": {"Networks": {"shop_default": {"IPAddress": "172.20.0.3", "Aliases": ["php", "shop-php"]}},
                        "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "9000/tcp": None}},
    "Mounts": [{"Type": "bind", "Source": "/var/www/shop/src", "Destination": "/var/www/html", "RW": True},
               {"Type": "volume", "Name": "shop_dbdata", "Source": "/var/lib/docker/volumes/shop_dbdata/_data",
                "Destination": "/data", "RW": False}],
}


def test_container_record_shape():
    r = topo.container_record(INSPECT)
    assert r["name"] == "shop-php" and r["id"] == "0123456789ab" and r["image"] == "shop-php:latest"
    assert (r["state"], r["health"], r["restarts"], r["exit"], r["oom_killed"]) == ("running", "healthy", 2, 0, False)
    assert r["started"] == "2026-11-27T08:00:00.123Z" and r["finished"] == ""
    assert r["compose"] == {"project": "shop", "service": "php", "workdir": "/var/www/shop",
                            "files": ["/var/www/shop/docker-compose.yml"]}
    assert r["depends_on"] == ["db", "redis"]
    assert r["networks"] == [{"name": "shop_default", "ip": "172.20.0.3", "aliases": ["php", "shop-php"]}]
    assert {"host_ip": "0.0.0.0", "host_port": 8080, "port": 80, "proto": "tcp"} in r["ports"]
    assert {"host_ip": "", "host_port": None, "port": 9000, "proto": "tcp"} in r["ports"]
    assert r["mounts"][1] == {"type": "volume", "source": "shop_dbdata", "dest": "/data", "rw": False}
    assert (r["healthcheck"], r["user"], r["mem_limit"], r["cpus"]) == (True, "www-data", 2147483648, 2.0)
    assert (r["rollback"], r["isolated"], r["protected"]) == ([], False, False)


def test_container_record_never_ships_secrets():
    text = json.dumps(topo.container_record(INSPECT))
    for bad in ("hunter2", "Env", "traefik", "4242", "curl"):
        assert bad not in text


def test_container_record_hostile_types():
    r = topo.container_record({"Name": 7, "State": "x", "Config": [], "NetworkSettings": {"Ports": {"x/y": 5}},
                               "Mounts": "nope", "Id": None})
    assert r["name"] == "" and r["networks"] == [] and r["ports"] == [] and r["mounts"] == []


def test_classify_and_small_records():
    net = {"Name": "shop_default", "Driver": "bridge", "Internal": False, "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]}}
    vol = {"Name": "shop_dbdata", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/shop_dbdata/_data"}
    c, n, v = topo.classify([INSPECT, net, vol, "junk", {"Other": 1}])
    assert (len(c), len(n), len(v)) == (1, 1, 1)
    assert topo.network_record(net) == {"name": "shop_default", "driver": "bridge", "subnet": "172.20.0.0/16",
                                        "internal": False}
    assert topo.volume_record(vol) == {"name": "shop_dbdata", "driver": "local"}
    assert topo.parse_depends("a:x:y,../evil:x:y,b") == ["a", "b"]
    assert topo.pid_of(INSPECT) == 4242 and topo.pid_of({}) == 0


NGINX = """
upstream fastcgi_backend { server php:9000; server php2:9000 weight=2; }
# upstream fake { server evil:1; }
server { listen 443 ssl; server_name shop.example.ro; root /var/www/html/pub;
  location /static/ { root /var/www/html/pub/static; }
  location ~ \\.php$ { fastcgi_pass fastcgi_backend; }
}
server { listen 80; server_name api.example.ro; proxy_pass http://u:pw@api:3000; }
"""


def test_nginx_extra():
    ex = topo.nginx_extra(probe, "/etc/nginx/conf.d/shop.conf", NGINX)
    assert len(ex) == len(probe.nginx_vhosts("/etc/nginx/conf.d/shop.conf", NGINX)) == 2
    assert ex[0]["fastcgi_pass"] == "fastcgi_backend"
    assert ex[0]["roots"] == ["/var/www/html/pub/static"]
    assert ex[0]["upstreams"] == {"fastcgi_backend": ["php:9000", "php2:9000"]}
    assert ex[1]["fastcgi_pass"] == "" and ex[1]["roots"] == []


def test_nginx_texts_captured_and_vhost_dicts_unchanged(tmp_path):
    conf = tmp_path / "shop.conf"
    conf.write_text(NGINX)
    out = probe.vhosts(nginx=[str(conf)], apache=[])
    assert probe.NGINX_TEXTS == [(str(conf), NGINX)]
    assert set(out[0]) == {"server", "file", "names", "listen", "root", "proxy_pass"}
    probe.vhosts(nginx=[], apache=[])
    assert probe.NGINX_TEXTS == []


import ipaddress  # noqa: E402


def _rec(name, ip, aliases=(), host_port=None, mounts=(), cid="0" * 12):
    r = topo.container_record({"Name": "/" + name, "Id": cid + "f" * 52, "State": {"Status": "running"},
                               "NetworkSettings": {"Networks": {"shop_default": {"IPAddress": ip, "Aliases": list(aliases)}},
                                                   "Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(host_port)}]} if host_port else {}},
                               "Mounts": [dict(m) for m in mounts]})
    return r


RECS = [_rec("shop-nginx", "172.20.0.2", ["nginx"], 8080, cid="aaaaaaaaaaaa",
             mounts=[{"Type": "bind", "Source": "/var/www/shop/src", "Destination": "/var/www/html", "RW": True},
                     {"Type": "bind", "Source": "/srv/x", "Destination": "/var/www", "RW": True}]),
        _rec("shop-php", "172.20.0.3", ["php"]), _rec("shop-db", "172.20.0.4", ["db"])]


def test_enrich_container_vhost():
    v = {"server": "nginx", "file": "container aaaaaaaaaaaa:/etc/nginx/conf.d/shop.conf", "names": ["shop.example.ro"],
         "listen": ["443 ssl"], "root": "/var/www/html/pub", "proxy_pass": []}
    ex = {v["file"]: [{"fastcgi_pass": "fastcgi_backend", "roots": [], "upstreams": {"fastcgi_backend": ["php:9000"]}}]}
    out = topo.enrich_vhosts([v], ex, RECS)
    assert set(v) == {"server", "file", "names", "listen", "root", "proxy_pass"}      # input untouched
    e = out[0]
    assert (e["container"], e["target"], e["host_root"]) == ("shop-nginx", "shop-php", "/var/www/shop/src/pub")
    assert e["proxy_pass"] == [] and e["upstreams"] == {"fastcgi_backend": ["php:9000"]}


def test_enrich_host_vhost_by_published_port():
    v = {"server": "nginx", "file": "/etc/nginx/sites-enabled/shop", "names": ["shop.example.ro"], "listen": ["443"],
         "root": None, "proxy_pass": ["http://127.0.0.1:8080"]}
    e = topo.enrich_vhosts([v], {}, RECS)[0]
    assert (e["container"], e["target"], e["host_root"], e["fastcgi_pass"]) == ("", "shop-nginx", "", "")


def test_seen_pairs():
    ip = ipaddress.ip_address
    socks = [("shop-php", [{"local": (ip("172.20.0.3"), 51000), "remote": (ip("172.20.0.4"), 3306), "state": "01"},
                           {"local": (ip("172.20.0.3"), 51001), "remote": (ip("172.20.0.4"), 3306), "state": "01"},
                           {"local": (ip("172.20.0.3"), 51002), "remote": (ip("172.20.0.1"), 22), "state": "01"},
                           {"local": (ip("172.20.0.3"), 9000), "remote": (ip("172.20.0.2"), 40000), "state": "01"}]),
             ("shop-db", [{"local": (ip("0.0.0.0"), 3306), "remote": (ip("0.0.0.0"), 0), "state": "0A"},
                          {"local": (ip("172.20.0.4"), 3306), "remote": (ip("172.20.0.3"), 51000), "state": "01"}])]
    owner = {"172.20.0.2": "shop-nginx", "172.20.0.3": "shop-php", "172.20.0.4": "shop-db"}
    rows, cut = topo.seen_pairs(socks, owner, {"172.20.0.1"})
    assert rows == [{"src": "shop-php", "dst": "shop-db", "port": 3306, "n": 2},
                    {"src": "shop-php", "dst": "host", "port": 22, "n": 1}]
    assert cut is False


from tests.probe_part_fixture import run_probe_part  # noqa: E402

ID = "0123456789abcdef" * 4


def test_build_shape_and_truncation():
    data = topo.build(probe, [INSPECT] * 2, [], [], [])
    assert data["schema"] == 1 and set(data) == {"schema", "containers", "networks", "volumes", "seen", "vhosts", "truncated"}
    assert len(data["containers"]) == 2 and data["truncated"] == []
    many = topo.build(probe, [dict(INSPECT, Name=f"/c{i}") for i in range(topo.CONTAINERS_MAX + 5)], [], [], [])
    assert len(many["containers"]) == topo.CONTAINERS_MAX and "containers" in many["truncated"]


def test_topology_dry_run_non_root(tmp_path, monkeypatch):
    answers = {("docker", "ps", "-a", "-q", "--no-trunc"): (0, (ID + "\n").encode(), ""),
               ("docker", "network", "ls", "-q", "--no-trunc"): (0, b"", ""),
               ("docker", "volume", "ls", "-q"): (0, b"", ""),
               ("docker", "inspect"): (0, json.dumps([INSPECT]).encode(), "")}
    ctx, calls = run_probe_part(probe, "topology", tmp_path, answers, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "topology.json").read_bytes())
    assert data["containers"][0]["name"] == "shop-php" and data["seen"] == []
    assert ctx.share["topology"] == data
    assert [c[0][:2] for c in calls].count(("docker", "inspect")) == 1
    assert all(timeout <= 5.0 for _, timeout in calls)


def test_topology_without_docker(tmp_path, monkeypatch):
    run_probe_part(probe, "topology", tmp_path, {}, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "topology.json").read_bytes())
    assert data["containers"] == [] and data["schema"] == 1


def test_share_filled_by_build_bundle():
    from tests.probeload import legacy_source      # inspect.getsource cannot read a zipapp member
    src = legacy_source()
    body = src[src.index("def build_bundle("):]
    body = body[:body.index("\ndef ", 1)]
    assert "SHARE.update(" in body and body.index("SHARE.update(") < body.index('HOOKS["collect"](')
