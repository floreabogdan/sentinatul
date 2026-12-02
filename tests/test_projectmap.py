# tests/test_projectmap.py
from sentinel import access, insights, projecthub, projectmap, servers
from tests.project_model_fixture import seed_model
from tests.roles_fixture import make_roles_db, user


def _hub(c, s, who, key="alpha"):
    srv = servers.get(c, 1)
    u = user(c, who)
    snap = insights.snapshot(c, 1).restrict(access.view_scope(c, u, srv))
    return projecthub.Hub(c, s, u, srv, snap, snap.areas_by_key[key])


def test_map_nodes_edges(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    m = projectmap.build(_hub(c, s, "own"))
    ids = {n["id"]: n for n in m["nodes"]}
    assert {"c:alpha-php", "c:alpha-nginx", "c:alpha-db", "s:alpha.example.com"} <= set(ids)
    assert ids["c:alpha-nginx"]["x"] == m["x"]["entry"] and ids["c:alpha-db"]["x"] == m["x"]["data"]
    assert m["x"]["entry"] < m["x"]["app"] < m["x"]["data"] and "out" not in m["x"]      # an empty column is not drawn
    assert [t for _, t, _ in m["cols"]] == ["INTERNET", "SITES", "ENTRY", "APP", "DATA"]
    assert ids["c:beta-php"]["cls"] == "pm nb" and "/project/beta/container/beta-php" in ids["c:beta-php"]["href"]
    assert {e["cls"] for e in m["edges"]} >= {"edge proxy", "edge seen"}
    assert any(l["text"] == "3306" for l in m["labels"])
    assert projectmap.build(_hub(c, s, "own")) == m                 # deterministic


def test_map_hides_neighbour_from_viewer(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    m = projectmap.build(_hub(c, s, "vv"))
    nb = [n for n in m["nodes"] if n["cls"] == "pm nb"]
    assert nb and all(n["href"] is None and n["full"] == "another project" for n in nb)
    assert "beta" not in repr(m)


def test_map_empty_without_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert projectmap.build(_hub(c, s, "own"))["nodes"] == []


def test_map_every_container_is_linked_and_no_box_overlaps(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    c.execute("INSERT INTO containers (server_id, name, project_key, facts, state, health, image, image_id,"
              " first_seen, last_seen) SELECT server_id, 'alpha-cron', project_key, facts, 'running', '', 'cron:1',"
              " 'sha256:cron', first_seen, last_seen FROM containers WHERE name = 'alpha-php'")
    for a, b in (("alpha-cron", "alpha-php"), ("alpha-cron", "alpha-db"), ("alpha-cron", "alpha-nginx")):
        c.execute("INSERT INTO edges (server_id, kind, src, dst, detail, first_seen, last_seen) VALUES (1, 'net', ?, ?,"
                  " 'alpha_default', '2026-11-20', '2026-11-20')", (a, b))
    c.execute("INSERT INTO edges (server_id, kind, src, dst, detail, first_seen, last_seen) VALUES (1, 'vol',"
              " 'alpha-db', 'volume:dbdata', '/var/lib/mysql', '2026-11-20', '2026-11-20')")
    c.commit()
    m = projectmap.build(_hub(c, s, "own"))
    ids = {n["id"]: n for n in m["nodes"]}
    assert not [i for i in ids if i.startswith("v:")]                  # a volume is a line of its container
    assert any("/var/lib/mysql" in ln for ln in ids["c:alpha-db"]["lines"])
    net = [e for e in m["edges"] if e["cls"] == "edge net"]
    assert len(net) == 1                                               # one link, not one per pair on the network
    for n in ("c:alpha-php", "c:alpha-nginx", "c:alpha-db", "c:alpha-cron"):
        box = ids[n]
        mine = {(round(box["x"] + dx, 1), round(box["y"] + box["h"] / 2, 1)) for dx in (0, box["w"])}
        assert any(f"{x:.1f},{y:.1f}" in e["d"] for e in m["edges"] for x, y in mine), n
    by_col = {}
    for n in m["nodes"]:
        by_col.setdefault(n["x"], []).append(n)
    for col in by_col.values():
        col.sort(key=lambda n: n["y"])
        assert all(a["y"] + a["h"] <= b["y"] for a, b in zip(col, col[1:]))


def test_map_of_a_project_the_host_web_server_serves(tmp_path):
    import json
    s, c = make_roles_db(tmp_path)
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    meta = json.loads(run["meta"])
    meta["projects"].append({"name": "shop", "path": "/home/shop/www", "lockfiles": []})
    meta["vhosts"] = [{"server": "nginx", "file": "/etc/nginx/conf.d/shop.conf", "names": ["shop.example.com"],
                       "listen": ["443 ssl"], "root": "/home/shop/www/pub", "proxy_pass": []}]
    meta["listeners"] = [{"port": 443, "public": True, "process": "nginx"}, {"port": 3306, "public": False}]
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(meta), run["id"]))
    c.commit()
    insights.forget(1)
    m = projectmap.build(_hub(c, s, "own", "shop"))
    ids = {n["id"]: n for n in m["nodes"]}
    assert m["host"] is True and {"i:net", "s:shop.example.com", "h:web", "h:app", "h:3306"} <= set(ids)
    assert ids["h:3306"]["title"] == "mysql" and "localhost only" in ids["h:3306"]["sub"]
    assert {e["cls"] for e in m["edges"]} == {"edge web", "edge proxy", "edge net"}
