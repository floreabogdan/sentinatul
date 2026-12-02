# tests/test_traffic_wave.py
import datetime as dt
import random

from sentinel import traffic
from tests.test_traffic_run import NOW, SITE, W, ev, line, ship  # noqa: F401 (fixture W)

NOW_H = int(NOW.timestamp()) // 3600
H = NOW_H - 2                                  # the wave hour; H - 1 is the control hour

def at(h, minute=10):
    return dt.datetime.fromtimestamp(h * 3600 + minute * 60, dt.timezone.utc)

def history(c, h, days=8, reqs=100):
    for k in range(1, days + 1):
        c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
                  "VALUES(1, ?, ?, ?, 0, 0, 10)", (SITE, h - 24 * k, reqs))

def wave_hour(h):                              # 400 new addresses, one request each, one template
    return [line(f"198.18.{i // 200}.{i % 200 + 1}", f"/catalog/product/view/id/{1000 + i}", 200, t=at(h, i % 50))
            for i in range(400)]

def control_hour(c, h):                        # 40 returning addresses, 10 requests each, many paths
    out = []
    for a in range(40):
        ip = f"198.19.0.{a + 1}"
        c.execute("INSERT INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths, score_max, score_sum) "
                  "VALUES(1, ?, ?, ?, 5, 5, 0, 0, 0, 5, 0, 0)", (SITE, ip, h - 30))
        out += [line(ip, f"/category-{a}-{j}.html", 200, t=at(h, j)) for j in range(10)]
    return out

def close(s, c, mark):
    from sentinel import db
    db.kv_set(c, "traffic_closed", str(mark))
    c.commit()
    return traffic.run(s, c, now=NOW, rng=random.Random(0))

def test_constants():
    assert (traffic.WAVE_IPS, traffic.WAVE_NEW, traffic.WAVE_SINGLE, traffic.WAVE_GROWTH, traffic.WAVE_TPL,
            traffic.WAVE_UA) == (300, 0.7, 0.7, 3, 0.4, 0.6)

def test_wave_hour_and_control_hour(W):
    s, c = W
    history(c, H)
    ship(s, control_hour(c, H - 1) + wave_hour(H))
    close(s, c, H - 2)
    row = c.execute("SELECT * FROM traffic_site_hours WHERE site = ? AND hour = ?", (SITE, H)).fetchone()
    assert (row["ips"], row["new_ips"], row["single_ips"], row["wave"]) == (400, 400, 400, 1)
    assert (row["top_tpl"], row["top_tpl_reqs"]) == ("/catalog/product/view/id/{n}", 400)
    ctl = c.execute("SELECT * FROM traffic_site_hours WHERE site = ? AND hour = ?", (SITE, H - 1)).fetchone()
    assert (ctl["ips"], ctl["new_ips"], ctl["single_ips"], ctl["wave"]) == (40, 0, 0, 0)
    e = ev(c, "scrape_wave")
    assert len(e) == 1 and e[0]["severity"] == "medium" and "400 addresses" in e[0]["detail"]
    assert "/catalog/product/view/id/{n}" in e[0]["detail"]
    traffic.close_hours(c, NOW_H + 1)
    assert len(ev(c, "scrape_wave")) == 1                  # once per site and day
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0

def test_short_history_means_no_wave(W):
    s, c = W
    history(c, H, days=3)
    ship(s, wave_hour(H))
    close(s, c, H - 1)
    assert c.execute("SELECT wave FROM traffic_site_hours WHERE hour = ?", (H,)).fetchone()[0] == 0
    assert ev(c, "scrape_wave") == []

def test_wave_of_each_condition():
    base = {"ips": 400, "new_ips": 400, "single_ips": 400, "reqs": 400, "top_tpl_reqs": 400, "top_ua_reqs": 0}
    assert traffic.wave_of(base, 100, True)
    for k, v in (("ips", 299), ("new_ips", 279), ("single_ips", 279), ("top_tpl_reqs", 159)):
        assert not traffic.wave_of(dict(base, **{k: v}), 100, True), k
    assert traffic.wave_of(dict(base, top_tpl_reqs=0, top_ua_reqs=240), 100, True)
    assert not traffic.wave_of(base, 134, True) and not traffic.wave_of(base, 100, False)

def test_shape_cap_and_good_bots(W):
    from sentinel import intel
    s, c = W
    intel.store(c, "intel-googlebot", "googlebot", [("66.249.64.0/19", 0, "")])
    ship(s, [line("203.0.113.7", f"/page-{i}.html", 200, t=at(NOW_H)) for i in range(250)]
         + [line("66.249.66.1", "/bot-only.html", 200, t=at(NOW_H))])
    traffic.run(s, c, now=NOW, rng=random.Random(0))
    q = "SELECT COUNT(*), SUM(reqs) FROM traffic_shape_hours WHERE kind = 'tpl' AND value {} '*'"
    assert tuple(c.execute(q.format("!=")).fetchone()) == (traffic.SHAPE_MAX, traffic.SHAPE_MAX)
    assert c.execute(q.format("=")).fetchone()[1] == 50
    assert c.execute("SELECT COUNT(*) FROM traffic_shape_hours WHERE value = '/bot-only.html'").fetchone()[0] == 0
