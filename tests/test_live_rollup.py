from sentinel import live
from tests.live_fixture import live_db

H = 1_764_237_600   # an hour start


def test_hour_rollup(tmp_path):
    s, c, srv = live_db(tmp_path)
    for k, cpu in enumerate([10.0, 30.0]):
        c.execute("INSERT INTO container_samples(server_id, container, at, cpu, mem) VALUES(?, 'shop-php', ?, ?, ?)",
                  (srv["id"], H + k * 240, cpu, 100 * (k + 1)))
    c.execute("INSERT INTO site_samples(server_id, site, at, status, ms) VALUES(?, 'shop.example.ro', ?, 200, 100)",
              (srv["id"], H + 10))
    c.execute("INSERT INTO site_samples(server_id, site, at, status, ms) VALUES(?, 'shop.example.ro', ?, 503, 300)",
              (srv["id"], H + 20))
    assert live.rollup(c, s, now=H + 3600 + 5)["hours"] >= 1
    r = c.execute("SELECT n, cpu_avg, cpu_max, mem_max FROM container_hours WHERE hour = ?", (H,)).fetchone()
    assert tuple(r) == (2, 20.0, 30.0, 200)
    r = c.execute("SELECT n, ok, ms_avg, ms_max FROM site_hours WHERE hour = ?", (H,)).fetchone()
    assert tuple(r) == (2, 1, 200, 300)
    assert live.rollup(c, s, now=H + 3600 + 60) == {"hours": 0, "deleted": 0, "slow": 0}


def test_retention_in_batches_and_archived(tmp_path):
    s, c, srv = live_db(tmp_path)
    c.execute("UPDATE servers SET archived_at = '2026-11-01T00:00:00+00:00' WHERE id = ?", (srv["id"],))
    old = H - 8 * 86400
    c.executemany("INSERT INTO container_samples(server_id, container, at) VALUES(?, 'x', ?)",
                  [(srv["id"], old + k) for k in range(12_000)])
    c.execute("INSERT INTO container_samples(server_id, container, at) VALUES(?, 'x', ?)", (srv["id"], H))
    out = live.rollup(c, s, now=H + 3600 + 5)
    assert out["deleted"] >= 12_000
    assert c.execute("SELECT COUNT(*) FROM container_samples").fetchone()[0] == 1


def test_site_slow(tmp_path):
    s, c, srv = live_db(tmp_path)
    c.executemany("INSERT INTO site_hours(server_id, site, hour, n, ok, ms_avg, ms_max) VALUES(?, 'shop.example.ro', ?, 15, 15, 300, 400)",
                  [(srv["id"], H - k * 3600) for k in range(1, 49)])
    for k in range(3):
        c.execute("INSERT INTO site_samples(server_id, site, at, status, ms) VALUES(?, 'shop.example.ro', ?, 200, 2500)",
                  (srv["id"], H + k * 240))
    assert live.rollup(c, s, now=H + 3600 + 5)["slow"] == 1
    assert c.execute("SELECT severity, scope FROM events WHERE kind = 'site_slow'").fetchone()[:] == ("medium", "shop")
