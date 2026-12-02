# tests/test_traffic_run.py
import datetime as dt
import inspect
import random

import pytest

from sentinel import db, dnsbl, hostaudit, remotelogs, servers, traffic, trafficdict, watch
from tests.roles_fixture import make_roles_db

NOW = dt.datetime.now(dt.timezone.utc).replace(minute=30, second=0, microsecond=0)
SITE = "alpha.example.com"

def line(ip, path, status=200, ua="Mozilla/5.0 Chrome/131", t=None, host=SITE):
    t = t or NOW - dt.timedelta(minutes=5)
    return f'{host} {ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {status} 10 "-" "{ua}"'

def ship(s, lines, slug="redwood-staging", name=None, mode="a"):
    d = remotelogs.server_dir(s, slug) / "nginx"
    d.mkdir(parents=True, exist_ok=True)
    p = d / (name or f"nginx-{NOW.date().isoformat()}.log")
    with open(p, mode) as f:
        f.write("\n".join(lines) + "\n")
    return p

@pytest.fixture
def W(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path)
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, server_id=1: {SITE: "alpha"} if server_id == 1 else {})
    monkeypatch.setattr(dnsbl, "addresses", lambda conn, srv: ["198.51.100.250"])
    for i, (kind, value, fam, sev) in enumerate([("path", "/app/etc/env.php", "sensitive-file", "critical"),
                                                 ("path", "/.git/config", "sensitive-file", "high"),
                                                 ("path", "/phpinfo.php", "sensitive-file", "medium"),
                                                 ("path", "/backup.sql", "sensitive-file", "high"),
                                                 ("path", "/shell.php", "webshell", "critical")]):
        trafficdict.propose(c, kind, value, fam, value, "seed", severity=sev, state="approved")
    c.commit()
    return s, c

def run(s, c, now=NOW):
    return traffic.run(s, c, now=now, rng=random.Random(0))

def ev(c, kind):
    return c.execute("SELECT * FROM events WHERE kind = ? ORDER BY id", (kind,)).fetchall()

def test_run_counts_hour_rows(W):
    s, c = W
    ship(s, [line("203.0.113.7", "/"), line("203.0.113.7", "/a", 404), line("203.0.113.8", "/app/etc/env.php", 404)])
    out = run(s, c)
    assert (out["lines"], out["requests"]) == (3, 3)
    r = c.execute("SELECT * FROM traffic_ip_hours WHERE ip = '203.0.113.7'").fetchone()
    assert (r["site"], r["reqs"], r["s2"], r["s4"], r["paths"], r["score_max"]) == (SITE, 2, 1, 1, 2, 0)
    sh = c.execute("SELECT * FROM traffic_site_hours").fetchone()
    assert (sh["reqs"], sh["suspicious"], sh["ips"], sh["attack_hits"]) == (3, 1, 2, 0)
    h = c.execute("SELECT * FROM traffic_hits").fetchone()
    assert (h["project_key"], h["status_class"], h["hits"], h["last_ip"]) == ("alpha", "4xx", 1, "203.0.113.8")
    assert h["sample"] == 'GET /app/etc/env.php 404 "Mozilla/5.0 Chrome/131"'
    assert run(s, c)["lines"] == 0                                         # offsets kept

def test_run_rotated_file_rereads(W):
    s, c = W
    p = ship(s, [line("203.0.113.7", f"/p{i}") for i in range(10)])
    run(s, c)
    ship(s, [line("203.0.113.9", "/after")], mode="w")                     # rotated: smaller than the offset
    assert run(s, c)["lines"] == 1
    assert c.execute("SELECT COUNT(*) FROM traffic_ip_hours WHERE ip = '203.0.113.9'").fetchone()[0] == 1
    assert c.execute("SELECT offset FROM traffic_offsets WHERE path = ?", (str(p),)).fetchone()[0] == p.stat().st_size

def test_own_probe_and_own_address_skipped_cdn_not_scored(W):
    from sentinel import intel
    s, c = W
    intel.store(c, "intel-cloudflare-v4", "cdn", [("172.64.0.0/13", 0, "")])
    ship(s, [line("203.0.113.7", "/", ua="sentinel-probe/1.9.0"), line("198.51.100.250", "/"),
             line("172.64.1.1", "/app/etc/env.php", 200)])
    run(s, c)
    assert c.execute("SELECT COUNT(*) FROM traffic_ip_hours").fetchone()[0] == 0
    assert tuple(c.execute("SELECT reqs, suspicious FROM traffic_site_hours").fetchone()) == (1, 0)
    assert ev(c, "attack_hit") == []

def test_attack_hit_once_per_pattern_site_day(W):
    s, c = W
    ship(s, [line("203.0.113.7", "/app/etc/env.php", 200), line("203.0.113.8", "/app/etc/env.php", 200)])
    run(s, c)
    ship(s, [line("203.0.113.9", "/app/etc/env.php", 200)])
    run(s, c)
    e = ev(c, "attack_hit")
    assert len(e) == 1 and e[0]["severity"] == "high" and e[0]["scope"] == "alpha" and e[0]["source"] == "traffic"
    assert c.execute("SELECT attack_hits FROM traffic_site_hours").fetchone()[0] == 3

def test_catch_all_site_no_attack_hit(W):
    s, c = W
    ship(s, [line("203.0.113.7", p, 200) for p in ("/app/etc/env.php", "/.git/config", "/phpinfo.php", "/backup.sql", "/shell.php")])
    run(s, c)
    assert ev(c, "attack_hit") == [] and len(ev(c, "site_catch_all")) == 1
    assert db.kv_get(c, f"catch_all:1:{SITE}") > NOW.isoformat()
    ship(s, [line("203.0.113.8", "/app/etc/env.php", 200)])
    run(s, c)
    assert ev(c, "attack_hit") == [] and len(ev(c, "site_catch_all")) == 1

def test_scan_wave(W):
    s, c = W
    ship(s, [line(f"203.0.113.{i}", "/app/etc/env.php", 404, ua="sqlmap/1.8") for i in range(1, 21)])
    run(s, c)
    assert len(ev(c, "scan_wave")) == 1

def test_spike_at_hour_close(W):
    s, c = W
    h = int(NOW.timestamp()) // 3600 - 1
    for k in range(1, 9):
        c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
                  "VALUES(1, ?, ?, 100, 0, 0, 1)", (SITE, h - 24 * k))
    c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
              "VALUES(1, ?, ?, 2500, 0, 0, 1)", (SITE, h))
    db.kv_set(c, "traffic_closed", str(h - 1))
    c.commit()
    run(s, c)
    assert len(ev(c, "traffic_spike")) == 1 and db.kv_get(c, "traffic_closed") == str(h)
    run(s, c)
    assert len(ev(c, "traffic_spike")) == 1

def test_first_run_closes_nothing(W):
    s, c = W
    run(s, c)
    assert db.kv_get(c, "traffic_closed") == str(int(NOW.timestamp()) // 3600 - 1)

def test_hostile_lines_never_raise(W):
    s, c = W
    junk = ["\x00" * 100, "a" * 200_000, '1.2.3.4 - - [99/Foo/2026:99:99:99 +0000] "GET / HTTP/1.1" 200 1 "-" "-"',
            line("203.0.113.7", "/" + "%" * 5000), "\ud800".encode("utf-8", "surrogatepass").decode("utf-8", "replace")]
    ship(s, junk)
    out = run(s, c)
    assert out["skipped"] >= 4

def test_samples_hot_and_capped(W):
    s, c = W
    ship(s, [line(f"203.0.113.{i}", "/app/etc/env.php", 404, ua="nikto") for i in range(1, 40)])
    run(s, c)
    rows = c.execute("SELECT hot, line, feats FROM traffic_samples").fetchall()
    assert len(rows) == traffic.SAMPLES_PER_HOUR and all(r["hot"] == 1 for r in rows)
    assert '"tpl:/app/etc/env.php"' in rows[0]["feats"] and '"ua:tool"' in rows[0]["feats"]

def test_retention(W):
    s, c = W
    old_h = int(NOW.timestamp()) // 3600 - 24 * 15
    c.execute("INSERT INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths, score_max, score_sum) "
              "VALUES(1, ?, '203.0.113.1', ?, 1, 1, 0, 0, 0, 1, 0, 0)", (SITE, old_h))
    c.commit()
    run(s, c)
    assert c.execute("SELECT COUNT(*) FROM traffic_ip_hours").fetchone()[0] == 0

def test_archived_server_skipped(W):
    s, c = W
    c.execute("UPDATE servers SET archived_at = ? WHERE id = 2", (db.now(),))
    c.commit()
    ship(s, [line("203.0.113.7", "/")], slug="meridian")
    assert servers.is_archived(servers.get(c, 2))
    assert run(s, c)["lines"] == 0

def test_watcher_step_after_agentscan():
    src = inspect.getsource(watch.run_once)
    assert src.index("agentscan.run(") < src.index("traffic.run(") < src.index("maintain_if_due")
