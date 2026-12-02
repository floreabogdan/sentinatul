"""server_stats (sentinel/stats.py): the daily rows the Fleet trend and sparklines read for whole servers."""
import datetime as dt

from sentinel import access, accepted, db, fleet, insights, servers, stats
from tests.roles_fixture import roles_app, user

TODAY = lambda: dt.datetime.now(dt.timezone.utc).date().isoformat()     # noqa: E731


def row(c, sid=1, day=None):
    return c.execute("SELECT * FROM server_stats WHERE server_id = ? AND day = ?", (sid, day or TODAY())).fetchone()


def live(c, sid=1, scope=access.FULL):
    insights._cache.clear()
    return insights.snapshot(c, sid).restrict(scope)


def test_import_writes_the_day_row(tmp_path):
    _, _, c = roles_app(tmp_path)
    for sid in (1, 2):
        r, snap = row(c, sid), live(c, sid)
        assert r is not None and r["run_id"] == c.execute("SELECT MAX(id) FROM runs WHERE server_id = ?", (sid,)).fetchone()[0]
        assert {p: r[f"p{p}"] for p in (1, 2, 3, 4)} == snap.total.counts
        assert r["kev"] == len(snap.kev) and r["fixable"] == len(set().union(*snap.fixable.values()))
        assert r["new_urgent"] == snap.total.counts[1] + snap.total.counts[2]     # all first seen today


def test_accept_and_revoke_rewrite_the_row(tmp_path):
    _, _, c = roles_app(tmp_path)
    before = row(c)
    vuln, p = next((v, p) for v, p in live(c).total.vulns.items() if p <= 2)
    aid = accepted.accept(c, 1, vuln, None, "compensating control", (dt.date.today() + dt.timedelta(days=30)).isoformat(), "own")
    after = row(c)
    assert after[f"p{p}"] == before[f"p{p}"] - 1 and {q: after[f"p{q}"] for q in (1, 2, 3, 4)} == live(c).total.counts
    accepted.revoke(c, 1, aid, "own")
    assert dict(row(c)) == dict(before)


def test_backfill_once_and_keeps_import_rows(tmp_path):
    _, _, c = roles_app(tmp_path)
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=5)).isoformat(timespec="seconds")
    c.execute("INSERT INTO runs(dir, hostname, collected_at, imported_at, meta, server_id) VALUES('old', 'h', ?, ?, '{}', 1)",
              (old, old))
    c.execute("UPDATE findings SET first_seen = ? WHERE target_id IN (SELECT id FROM targets WHERE server_id = 1)", (old,))
    c.execute("UPDATE server_stats SET p4 = 999 WHERE server_id = 1")        # an import's row: never overwritten
    c.commit()
    assert stats.backfill(c) > 0 and db.kv_get(c, stats.BACKFILL_KEY)
    r = row(c, 1, old[:10])
    assert r is not None and {p: r[f"p{p}"] for p in (1, 2, 3, 4)} == live(c).total.counts   # no acceptances
    assert row(c)["p4"] == 999
    c.execute("DELETE FROM server_stats"); c.commit()
    assert stats.backfill(c) == 0 and c.execute("SELECT COUNT(*) FROM server_stats").fetchone()[0] == 0


def test_backfill_matches_counts_over(tmp_path):
    _, _, c = roles_app(tmp_path)
    c.execute("DELETE FROM server_stats"); c.commit()
    stats.backfill(c, force=True)
    for sid in (1, 2):
        stamps = [r[0] for r in c.execute("SELECT MAX(imported_at) FROM runs WHERE server_id = ?"
                                          " GROUP BY substr(imported_at, 1, 10) ORDER BY 1", (sid,))]
        got = [{p: r[f"p{p}"] for p in (1, 2, 3, 4)} for r in
               c.execute("SELECT * FROM server_stats WHERE server_id = ? ORDER BY day", (sid,))]
        assert got == insights.counts_over(c, sid, stamps)


def test_trend_and_spark_whole_server_from_rows_today_live(tmp_path):
    _, s, c = roles_app(tmp_path)
    srv = servers.get(c, 1)
    c.execute("UPDATE server_stats SET p1 = 50 WHERE server_id = 1"); c.commit()      # a stale stored today
    t = fleet.trend(c, [srv], {1: access.FULL})
    assert t[-1]["counts"][1] == 50                                                   # rows, not a replay
    r = fleet.rows(c, s, [srv], {1: access.FULL})[0]
    t = fleet.trend(c, [srv], {1: access.FULL}, live={1: r["counts"]})
    assert t[-1]["counts"] == r["counts"] and r["spark"][-1] == r["p1"] + r["p2"]     # today = the card


def test_scoped_user_keeps_live_scoped_numbers(tmp_path):
    _, s, c = roles_app(tmp_path)
    srv = servers.get(c, 1)
    scope = access.view_scope(c, user(c, "vv"), srv)
    assert scope.tids is not None
    c.execute("UPDATE server_stats SET p1 = 50, p2 = 50"); c.commit()         # whole-server rows must not leak in
    mine = fleet.rows(c, s, [srv], {1: scope})[0]
    full = fleet.rows(c, s, [srv], {1: access.FULL})[0]
    snap = live(c, 1, scope)
    assert mine["counts"] == snap.total.counts and mine["kev"] == len(snap.kev & set(snap.total.vulns))
    assert sum(mine["counts"].values()) < sum(full["counts"].values())
    t = fleet.trend(c, [srv], {1: scope})
    assert t[-1]["counts"] == mine["counts"] and 50 not in mine["spark"]


def test_distinct_totals_count_a_cve_once(tmp_path):
    _, _, c = roles_app(tmp_path)
    a, b = servers.get(c, 1), servers.get(c, 2)
    vuln = next(v for v, p in live(c, 1).total.vulns.items() if p <= 2)
    # put the same CVE on server 2 too, and in KEV (so P1 on both)
    tid = c.execute("SELECT id FROM targets WHERE server_id = 2 AND active = 1 LIMIT 1").fetchone()[0]
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, last_seen)"
              " SELECT ?, vuln_id, 'dup', '1', fixed, severity, first_seen, last_seen FROM findings"
              " WHERE vuln_id = ? AND target_id IN (SELECT id FROM targets WHERE server_id = 1) LIMIT 1", (tid, vuln))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, updated) VALUES(?, 1, 'x') ON CONFLICT(vuln_id) DO UPDATE"
              " SET kev = 1, updated = 'x'", (vuln,))
    c.commit()
    insights._cache.clear()
    scopes = {1: access.FULL, 2: access.FULL}
    u = fleet.distinct_totals(c, [a, b], scopes)
    one, two = live(c, 1), live(c, 2)
    p1 = {v for s_ in (one, two) for v, p in s_.total.vulns.items() if p == 1}
    assert u["p1"] == len(p1) < one.total.counts[1] + two.total.counts[1]
    assert u["p1_on"] == 2 and u["kev"] == len(one.kev | two.kev) and u["kev_on"] == 2
    vv = {1: access.view_scope(c, user(c, "vv"), a), 2: access.NOTHING}
    mine = fleet.distinct_totals(c, [a, b], vv)
    assert mine["p1"] == live(c, 1, vv[1]).total.counts[1] and mine["p1_on"] <= 1
