"""The Fleet landing (ui-redesign Part B): summary numbers, the 30-day trend, server cards with donut and
sparkline, worst first, every number counted with the user's scope."""
import datetime as dt

from sentinel import access, fleet, servers, stats
from tests.roles_fixture import as_user, roles_app, user


# ---------- B2: fleet.summary, fleet.trend, richer rows ----------

def test_summary_counts_attention(tmp_path):
    rows = [{"p1": 2, "p2": 1, "kev": 0, "attention": True}, {"p1": 0, "p2": 3, "kev": 1, "attention": True},
            {"p1": 0, "p2": 0, "kev": 0, "attention": False}]
    assert fleet.summary(rows) == {"p1": 2, "p2": 4, "kev": 1, "attention": 2, "servers": 3}


def test_fleet_trend_viewer_scoped(tmp_path):
    app, s, c = roles_app(tmp_path)
    srv = servers.get(c, 1)
    full = fleet.trend(c, [srv], {1: access.FULL})
    mine = fleet.trend(c, [srv], {1: access.view_scope(c, user(c, "vv"), srv)})
    assert len(full) == 30 and full[-1]["ts"] == dt.datetime.now(dt.timezone.utc).date().isoformat()
    assert sum(full[-1]["counts"].values()) > sum(mine[-1]["counts"].values()) > 0


def test_fleet_trend_sums_servers(tmp_path):
    app, s, c = roles_app(tmp_path)
    a, b = servers.get(c, 1), servers.get(c, 2)
    both = fleet.trend(c, [a, b], {1: access.FULL, 2: access.FULL})
    one = fleet.trend(c, [a], {1: access.FULL})
    two = fleet.trend(c, [b], {2: access.FULL})
    assert both[-1]["counts"] == {p: one[-1]["counts"][p] + two[-1]["counts"][p] for p in (1, 2, 3, 4)}
    assert sum(one[-1]["counts"].values()) > 0
    assert fleet.trend(c, [a], {})[-1]["counts"] == {1: 0, 2: 0, 3: 0, 4: 0}      # no scope: nothing


def test_fleet_trend_carries_the_last_import_forward(tmp_path):
    app, s, c = roles_app(tmp_path)
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10)).isoformat(timespec="seconds")
    c.execute("UPDATE runs SET imported_at = ?, collected_at = ? WHERE server_id = 1", (old, old))
    c.execute("UPDATE findings SET first_seen = ? WHERE target_id IN (SELECT id FROM targets WHERE server_id = 1)",
              (old,))
    c.execute("DELETE FROM server_stats")        # history rewritten behind the importer's back: replay it
    stats.backfill(c, force=True)
    t = fleet.trend(c, [servers.get(c, 1)], {1: access.FULL})
    assert sum(t[-12]["counts"].values()) == 0                     # the day before the import
    assert t[-10]["counts"] == t[-1]["counts"] and sum(t[-1]["counts"].values()) > 0
    assert sum(t[0]["counts"].values()) == 0                       # before the first import


def test_row_has_counts_spark_attention(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = fleet.rows(c, s, [servers.get(c, 1)], {1: access.FULL})[0]
    assert set(r["counts"]) == {1, 2, 3, 4} and isinstance(r["spark"], list) and 1 <= len(r["spark"]) <= 14
    assert r["attention"] == bool(r["p1"] or r["kev"] or r["host_bad"] or r["stale"])
    none = fleet.rows(c, s, [servers.get(c, 1)], {})[0]
    assert none["counts"] == {1: 0, 2: 0, 3: 0, 4: 0} and set(none["spark"]) <= {0}


# ---------- B3: the Fleet landing ----------

def test_fleet_cards_worst_first_and_link(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/fleet").text
    main = html[html.index("<main"):]
    assert main.index('href="/s/redwood-staging/"') < main.index('href="/s/meridian/"')   # fixture: staging has P1
    assert html.count('class="card pcard fl-card') == 2
    assert 'data-test="fleet-totals"' in html and 'href="/urgent?p=1"' in html


def test_fleet_shows_label(tmp_path):
    app, _, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET name = 'elmwood', alias = 'meridian-old' WHERE id = 2"); c.commit()
    assert "elmwood · meridian-old" in as_user(app, "own").get("/fleet").text


def test_fleet_viewer_numbers_scoped(tmp_path):
    app, _, c = roles_app(tmp_path)
    uid = user(c, "vv")["id"]                    # give vv a 2nd server in the test only (fixture stays untouched)
    access.set_member(c, uid, 2, "viewer", "test"); access.set_projects(c, uid, 2, {"*"}, "test"); c.commit()
    vv = as_user(app, "vv").get("/fleet").text
    assert vv.count('class="card pcard fl-card') == 2 and "beta" not in vv     # numbers counted with vv's scope
    assert "/s/redwood-staging/host" not in vv                           # no host chip without host_view


def test_fleet_has_no_table_view(tmp_path):        # decision 3: cards only
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/fleet?view=table").text
    assert html.count('class="card pcard fl-card') == 2 and 'view=table' not in html.split('<main class="content">')[-1] and 'class="grid fleet"' not in html


def test_fleet_attention_filter(tmp_path):
    app, _, c = roles_app(tmp_path)
    own = as_user(app, "own")
    html = own.get("/fleet?attention=1").text
    assert own.get("/fleet?attention=1").status_code == 200
    assert 'href="/fleet?attention=1"' in own.get("/fleet").text
    n = html.count('class="card pcard fl-card')
    assert 1 <= n <= 2 and "Show all servers" in html


def test_fleet_trend_has_a_table_fallback(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/fleet").text
    assert 'class="chart"' in html and 'class="hv"' in html and '<table class="sr-only">' in html and '>P1</th>' in html
    assert " style=" not in html and "<script>" not in html


def test_trend_drops_targets_gone_from_the_latest_import(tmp_path):
    # a container gone from the next import keeps its findings unresolved (target inactive): the trend at that
    # import must not count them, like the cards and the Overview do
    from sentinel import importer, insights
    from tests.test_software_catalogue import shop_run
    _, _, c = roles_app(tmp_path)
    day = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat(timespec="seconds")
    c.execute("UPDATE runs SET imported_at = ? WHERE server_id = 1", (day,))     # not in the same second
    c.execute("UPDATE findings SET first_seen = ?, last_seen = ?", (day, day))
    c.commit()
    importer.import_run(c, shop_run(tmp_path / "in" / "shop"))
    insights._cache.clear()
    last = c.execute("SELECT imported_at FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()[0]
    snap = insights.snapshot(c, 1)
    assert insights.counts_at(c, 1, last) == {p: snap.total.counts.get(p, 0) for p in (1, 2, 3, 4)}


# ---------- review I1: the Fleet page reads each server's history once ----------

def test_counts_over_matches_counts_at(tmp_path):
    # one query for many timestamps gives what counts_at gives for each of them
    from sentinel import insights
    from tests.test_software_catalogue import shop_app
    _, _, c = shop_app(tmp_path)
    c.execute("UPDATE findings SET resolved_at = (SELECT MAX(imported_at) FROM runs) WHERE id = (SELECT MIN(id) FROM findings)")
    c.commit()
    stamps = sorted({r[0] for r in c.execute("SELECT imported_at FROM runs")}
                    | {"2000-01-01", "2026-11-25", "2099-01-01T00:00:00+00:00"})
    for sid in (1, 2):
        for tids in (None, frozenset(), frozenset({1, 5, 7})):
            assert insights.counts_over(c, sid, stamps, tids) == [insights.counts_at(c, sid, t, tids) for t in stamps]


def fake_imports(c, n):
    """n more imports per server over the last n days (same findings): history to draw."""
    now = dt.datetime.now(dt.timezone.utc)
    for sid in (1, 2):
        for i in range(n):
            ts = (now - dt.timedelta(days=n - i, hours=1)).isoformat(timespec="seconds")
            c.execute("INSERT INTO runs(dir, hostname, collected_at, imported_at, meta, server_id)"
                      " VALUES(?, 'h', ?, ?, '{}', ?)", (f"fake-{sid}-{n}-{i}", ts, ts, sid))
    c.commit()


def fleet_queries(c, s):
    """SQL statements the Fleet numbers (cards + trend) run, cold."""
    from sentinel import insights
    fleet._history.clear()
    insights._cache.clear()
    seen = []
    c.set_trace_callback(seen.append)
    try:
        visible = [servers.get(c, 1), servers.get(c, 2)]
        scopes = {1: access.FULL, 2: access.FULL}
        fleet.rows(c, s, visible, scopes)
        fleet.trend(c, visible, scopes)
    finally:
        c.set_trace_callback(None)
    return seen


def test_fleet_queries_do_not_grow_with_imports(tmp_path):
    app, s, c = roles_app(tmp_path)
    stats.backfill(c)                            # once per database (the watcher does it at start)
    fake_imports(c, 3)
    few = fleet_queries(c, s)
    fake_imports(c, 25)
    many = fleet_queries(c, s)
    assert len(many) == len(few)
    # whole servers: no findings replay at all, the history comes from server_stats rows
    assert not [q for q in many if "first_seen" in q] and [q for q in many if "server_stats" in q]
