# tests/test_traffic_templates.py
import datetime as dt
import random

from sentinel import traffic, traffictpl, trafficdict
from tests.test_traffic_run import NOW, SITE, W, line, ship  # noqa: F401 (fixture W)

DAY = NOW.date().isoformat()

def tpl(c, t, hits=60, s2=0, s4=60, state="new"):
    c.execute("INSERT INTO traffic_templates(template, hits, s2, s4, servers, sites, first_seen, last_seen, state) "
              "VALUES(?, ?, ?, ?, 1, 1, ?, ?, ?)", (t, hits, s2, s4, NOW.isoformat(), NOW.isoformat(), state))

def days(c, t, servers=(1, 2, 3), hits=20, day=DAY):
    for sid in servers:
        c.execute("INSERT INTO traffic_template_days VALUES(?, ?, ?, 'x.example', ?)", (t, day, sid, hits))

def test_run_counts_templates_of_unmatched_requests(W):
    s, c = W
    ship(s, [line("203.0.113.9", "/old-shop/item/123", 404), line("203.0.113.9", "/old-shop/item/456", 404),
             line("203.0.113.9", "/app/etc/env.php", 404),           # approved pattern: not counted
             line("203.0.113.10", "/old-shop/item/789", 200)])
    traffic.run(s, c, now=NOW, rng=random.Random(0))
    row = c.execute("SELECT * FROM traffic_templates WHERE template = '/old-shop/item/{n}'").fetchone()
    assert (row["hits"], row["s2"], row["s4"], row["state"]) == (3, 1, 2, "new")
    assert "old-shop" in row["sample"] and len(row["sample"]) <= traffic.SAMPLE_MAX
    assert c.execute("SELECT COUNT(*) FROM traffic_templates WHERE template = '/app/etc/env.php'").fetchone()[0] == 0
    assert c.execute("SELECT SUM(hits) FROM traffic_template_days").fetchone()[0] == 2

def test_refresh_adds_and_drops_auto_rows(W):
    s, c = W
    tpl(c, "/vendor/x/eval-me.php"); days(c, "/vendor/x/eval-me.php")             # 3 servers, 60 hits: auto
    tpl(c, "/two-servers.php"); days(c, "/two-servers.php", servers=(1, 2), hits=40)
    tpl(c, "/answered.php", s2=1); days(c, "/answered.php")
    tpl(c, "/few.php"); days(c, "/few.php", hits=10)                             # 30 hits
    tpl(c, "/<script>alert(1)</script>"); days(c, "/<script>alert(1)</script>")
    v0 = trafficdict.version(c)
    out = traffictpl.refresh(c, NOW)
    rows = c.execute("SELECT kind, value, state, source, family, severity FROM traffic_patterns "
                     "WHERE source = 'auto'").fetchall()
    assert [tuple(r) for r in rows] == [("path", "/vendor/x/eval-me.php", "auto", "auto", "scanner", "low")]
    assert out["auto_added"] == 1 and trafficdict.version(c) == v0 + 1
    t = c.execute("SELECT servers, sites FROM traffic_templates WHERE template = '/vendor/x/eval-me.php'").fetchone()
    assert tuple(t) == (3, 3)
    c.execute("UPDATE traffic_templates SET s2 = 1 WHERE template = '/vendor/x/eval-me.php'")
    assert traffictpl.refresh(c, NOW)["auto_dropped"] == 1
    assert c.execute("SELECT COUNT(*) FROM traffic_patterns WHERE source = 'auto'").fetchone()[0] == 0

def test_auto_row_scores_and_never_raises_events(W):
    s, c = W
    trafficdict.propose(c, "path", "/vendor/x/eval-me.php", "scanner", "auto", "auto", severity="low", state="auto")
    ship(s, [line("203.0.113.11", "/vendor/x/eval-me.php", 200)])
    traffic.run(s, c, now=NOW, rng=random.Random(0))
    assert c.execute("SELECT score_max FROM traffic_ip_hours WHERE ip = '203.0.113.11'").fetchone()[0] == traffic.P_AUTO
    assert c.execute("SELECT COUNT(*) FROM events WHERE source = 'traffic'").fetchone()[0] == 0

def test_nightly_runs_templates_step(W):
    import httpx
    from sentinel import intelnews
    s, c = W
    tpl(c, "/vendor/x/eval-me.php"); days(c, "/vendor/x/eval-me.php")
    out = intelnews.nightly(c, s, httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))),
                            sleep=lambda x: None)
    assert out["templates"]["auto_added"] == 1
    assert list(out).index("templates") == list(out).index("match") + 1

def test_literal_of():
    assert traffictpl.literal_of("/a/b.php") == ("path", "/a/b.php")
    assert traffictpl.literal_of("/media/catalog/{h}") == ("prefix", "/media/catalog/")
    assert traffictpl.literal_of("/{n}/x") is None and traffictpl.literal_of("/{n}") is None
    assert traffictpl.literal_of("/a/<b>.php") is None

def test_prune_and_cap_hostile(W, monkeypatch):
    s, c = W
    monkeypatch.setattr(traffictpl, "TEMPLATES_MAX", 100)
    ship(s, [line("203.0.113.12", f"/p{i}-x", 200) for i in range(150)]
         + [line("203.0.113.12", f"/q{i}-x", 404) for i in range(30)])
    traffic.run(s, c, now=NOW, rng=random.Random(0))
    assert c.execute("SELECT COUNT(*) FROM traffic_templates").fetchone()[0] == 130   # 100 answered + 30 unanswered
    old = (NOW - dt.timedelta(days=31)).isoformat()
    c.execute("UPDATE traffic_templates SET last_seen = ?", (old,))
    days(c, "/gone.php", day=(NOW - dt.timedelta(days=9)).date().isoformat())
    assert traffictpl.refresh(c, NOW)["pruned"] == 130
    assert c.execute("SELECT COUNT(*) FROM traffic_template_days WHERE template = '/gone.php'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM traffic_template_days").fetchone()[0] == 30     # today's rows stay
