# tests/test_mapview.py — the server map: who is behind the front door, who has a port of its own, who has no way in
import json

from sentinel import insights, mapview
from tests.roles_fixture import make_roles_db


def _meta(c, change):
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    meta = json.loads(run["meta"])
    change(meta)
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(meta), run["id"]))
    c.commit()
    insights.forget(1)
    return mapview.build(insights.snapshot(c, 1), "redwood-staging")


def _ids(m):
    return {n["id"]: n for n in m["nodes"]}


def _touches(m, node, side="left"):
    """Edges that end on the middle of that side of the node."""
    x = node["x"] if side == "left" else node["x"] + node["w"]
    return [e for e in m["edges"] if e["d"].rstrip().endswith(f"{x:.1f},{node['y'] + node['h'] / 2:.1f}")
            or e["d"].startswith(f"M{x:.1f},{node['y'] + node['h'] / 2:.1f}")]


def test_nothing_exposed_is_one_dashed_band_without_lines(tmp_path):
    s, c = make_roles_db(tmp_path)
    m = _meta(c, lambda meta: None)
    ids = _ids(m)
    assert [b["title"] for b in m["bands"]] == ["NO WAY IN FROM THE INTERNET", "THE SERVER ITSELF"]
    assert "dashed" in ids["a-alpha"]["cls"] and "dashed" in ids["a-beta"]["cls"]
    assert not [e for e in m["edges"] if "pub" in e["cls"]]


def test_projects_behind_the_proxy_are_all_linked_to_it(tmp_path):
    s, c = make_roles_db(tmp_path)

    def change(meta):
        meta["containers"][0]["virtual_host"] = "alpha.example.com"
        meta["containers"][1]["virtual_host"] = "beta.example.com"
        meta["containers"].append({"name": "proxy", "image": "nginxproxy/nginx-proxy", "project": "proxy",
                                   "status": "Up", "workdir": "/var/www/docker/proxy",
                                   "ports": "0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp"})
    m = _meta(c, change)
    ids = _ids(m)
    assert m["bands"][0]["title"] == "BEHIND THE FRONT DOOR"
    door = next(n for n in m["nodes"] if "door" in n["cls"])
    assert "proxy" in door["full"]
    for key in ("a-alpha", "a-beta"):
        assert "dashed" not in ids[key]["cls"]
        assert [e for e in _touches(m, ids[key]) if e["cls"] == "edge pub" and e.get("arrow")], key
    assert _touches(m, ids["net"], "right")                            # the Internet reaches the door
    assert "alpha.example.com" in json.dumps(ids["a-alpha"])


def test_a_site_of_the_host_web_server_puts_its_project_behind_it(tmp_path):
    s, c = make_roles_db(tmp_path)

    def change(meta):
        meta["projects"].append({"name": "shop", "path": "/home/shop/www", "lockfiles": []})
        meta["vhosts"] = [{"server": "nginx", "file": "/etc/nginx/conf.d/shop.conf", "names": ["shop.example.com"],
                           "listen": ["443 ssl"], "root": "/home/shop/www/pub", "proxy_pass": []}]
        meta["listeners"] = [{"port": 443, "public": True, "process": "nginx"},
                             {"port": 9200, "public": True, "process": "java"},
                             {"port": 2222, "public": True, "process": "sshd"},
                             {"port": 3306, "public": False, "process": "mysqld"}]
        meta["ssh_ports"] = [2222]
    m = _meta(c, change)
    ids = _ids(m)
    door = next(n for n in m["nodes"] if "door" in n["cls"])
    assert door["full"] == "nginx" and "dashed" not in ids["a-shop"]["cls"]
    assert [e for e in _touches(m, ids["a-shop"]) if e["cls"] == "edge pub"]
    assert "9200 opensearch" in json.dumps(ids["e-host"]) and ":2222" in json.dumps(ids["e-ssh"])
    assert "3306" in json.dumps(ids["e-local"])
    assert mapview.build(insights.snapshot(c, 1), "redwood-staging") == m      # deterministic


def test_stopped_containers_are_counted_on_the_project(tmp_path):
    s, c = make_roles_db(tmp_path)
    m = mapview.build(insights.snapshot(c, 1), "redwood-staging", {"alpha": 3})
    assert "3 stopped" in json.dumps(_ids(m)["a-alpha"])
