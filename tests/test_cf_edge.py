"""Cloudflare plan Tasks 10–12: the edge events poll, the site card and IP lines, attacked now."""
import datetime as dt

import pytest

from sentinel import cfedge, cloudflare, exposure, hostaudit
from sentinel.db import kv_get
from tests.cf_fake import ACC, KEY, TOKEN, Z1, standard
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}
NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)
EVAL = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"


def ev(host, path="/", ip="198.51.100.20", action="block", source="waf", country="RO", minute=30, every=1):
    return {"action": action, "source": source, "clientIP": ip, "clientCountryName": country,
            "clientRequestHTTPHost": host, "clientRequestPath": path, "datetime": f"2026-12-01T11:{minute:02d}:00Z",
            "rayName": "8f00aa", "sampleInterval": every}


def gql(rows, groups=None, enabled=False):
    def answer(req, body):
        if "firewallEventsAdaptiveGroups(" in body["query"]:
            return {"data": {"viewer": {"zones": [{"firewallEventsAdaptiveGroups": groups or []}]}}, "errors": None}
        return {"data": {"viewer": {"zones": [{"settings": {"firewallEventsAdaptiveGroups": {"enabled": enabled}},
                                                "firewallEventsAdaptive": rows}]}}, "errors": None}
    return answer


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "on")                    # cve_hits reads the switch (final batch bb)
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    fake = standard()
    cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=fake.transport)
    c.commit()
    return s, c, fake


def test_free_zone_rows_weighted_mapped_and_tagged(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com", EVAL, every=10), ev("gamma.example.com"),
                                     ev("unknown.example.com"), ev("alpha.example.com", ip="not-an-ip")]))
    out = cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert out["rows"] == 3
    rows = {(r["server_id"], r["site"]): r for r in c.execute("SELECT * FROM cf_events")}
    assert rows[(1, "alpha.example.com")]["cve"] == "CVE-2017-9841" and rows[(1, "alpha.example.com")]["weight"] == 10
    assert (2, "gamma.example.com") in rows and (0, "unknown.example.com") in rows
    n = c.execute("SELECT n, exact FROM cf_counts WHERE site = 'alpha.example.com'").fetchone()
    assert tuple(n) == (10, 0)
    window = [b["variables"] for m, p, _, b, _ in fake.calls if p == "/graphql"][0]
    assert window["since"] == "2026-12-01T10:55:00Z" and window["until"] == "2026-12-01T11:55:00Z"


def test_pro_zone_uses_groups_for_counts(env):
    s, c, fake = env
    groups = [{"count": 1234, "dimensions": {"action": "block", "source": "waf", "clientCountryName": "CN",
                                             "clientRequestHTTPHost": "alpha.example.com",
                                             "datetimeHour": "2026-12-01T11:00:00Z"}}]
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")], groups, enabled=True))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert tuple(c.execute("SELECT n, exact FROM cf_counts WHERE site = 'alpha.example.com'").fetchone()) == (1234, 1)
    assert c.execute("SELECT groups FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0] == 1


def test_window_moves_and_is_capped(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(days=2))
    w = [b["variables"] for m, p, _, b, _ in fake.calls if p == "/graphql"]
    assert w[-1]["since"] == "2026-12-03T05:55:00Z"                    # 6 h at most


def test_due_every_fifteen_minutes(env):
    s, c, fake = env
    spawned = []
    assert cfedge.start_if_due(s, now=NOW, spawn=spawned.append)
    assert not cfedge.start_if_due(s, now=NOW + dt.timedelta(minutes=10), spawn=spawned.append)
    assert cfedge.start_if_due(s, now=NOW + dt.timedelta(minutes=16), spawn=spawned.append)


def test_cve_from_query_string_but_query_never_stored(env):
    s, c, fake = env
    row = {**ev("alpha.example.com", "/api/index.php/v1/config/application"), "clientRequestQuery": "?public=true"}
    fake.on("POST", "/graphql", gql([row]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    r = c.execute("SELECT cve, path FROM cf_events").fetchone()
    assert tuple(r) == ("CVE-2023-23752", "/api/index.php/v1/config/application")


def test_stored_times_match_the_retention_purge(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com", minute=5)]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    ts, hour = c.execute("SELECT e.ts, n.hour FROM cf_events e, cf_counts n").fetchone()
    assert (ts, hour) == ("2026-12-01T11:05:00+00:00", "2026-12-01T11")
    assert cloudflare.purge(c, NOW + dt.timedelta(days=29))["events"] == 0              # fresh: kept
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 1
    assert cloudflare.purge(c, NOW + dt.timedelta(days=30, minutes=-50))["events"] == 1  # 30 days + 5 min old
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 0
    assert cloudflare.purge(c, NOW + dt.timedelta(days=400, hours=-1))["counts"] == 0   # cutoff in its hour: kept
    assert cloudflare.purge(c, NOW + dt.timedelta(days=400))["counts"] == 1


def test_failed_query_keeps_cursor_and_bad_rows_are_skipped(env):
    s, c, fake = env
    fake.on("POST", "/graphql", {"data": None, "errors": [{"message": "zone does not have access to the path"}]})
    out = cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert out["failed"] == 1 and kv_get(c, f"cf_ev:{Z1}") is None
    fake.on("POST", "/graphql", gql(["junk", {**ev("alpha.example.com"), "sampleInterval": "x"},
                                     ev("beta.example.com")]))
    out = cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert out == {"zones": 1, "rows": 1, "failed": 0}
    assert kv_get(c, f"cf_ev:{Z1}") == "2026-12-01T11:55:00+00:00"


def ago(base: dt.datetime, **delta) -> str:
    """A time `delta` before `base`, in the poll's format (UTC, +00:00, seconds; the hour is its first 13 chars)."""
    return (base - dt.timedelta(**delta)).astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def seed_events(c, base: dt.datetime = NOW):
    """Edge rows relative to `base`: the card/IP tests pass now=NOW; the page tests seed with the real clock."""
    rows = [(Z1, 1, "alpha.example.com", ago(base, minutes=30), "block", "waf", "198.51.100.20", "RO", EVAL,
             "CVE-2017-9841", 10),
            (Z1, 1, "alpha.example.com", ago(base, minutes=29), "managed_challenge", "securitylevel",
             "198.51.100.21", "CN", "/", None, 10),
            (Z1, 2, "gamma.example.com", ago(base, minutes=28), "block", "firewallCustom", "198.51.100.20",
             "RO", "/x", None, 1),
            (Z1, 1, "alpha.example.com", ago(base, days=61, minutes=30), "block", "waf", "198.51.100.20", "RO", "/",
             None, 1)]
    c.executemany("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve, weight)"
                  " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    for zid, sid, site, ts, action, source, ip, cc, path, cve, w in rows:
        c.execute("INSERT INTO cf_counts VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0) ON CONFLICT DO UPDATE SET n = n + excluded.n",
                  (zid, sid, site, ts[:13], action, source, cc, w))
    c.commit()


def test_site_card(env):
    s, c, fake = env
    seed_events(c)
    card = cfedge.site_card(c, 1, "alpha.example.com", now=NOW)
    assert card["blocked"] == 10 and card["challenged"] == 10 and card["exact"] is False
    assert (EVAL, 10, "CVE-2017-9841") in card["paths"]
    assert card["plan"] == "free" and ("RO", 10) in card["countries"]
    assert cfedge.site_card(c, 1, "nowhere.example.net", now=NOW) is None


def test_site_card_logged_total_and_exact_counts(env):
    """Spec R7 / F7: a "logged" total; "estimate (sampled)" only when a count of the window is not exact."""
    s, c, fake = env
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', '2026-12-01T11', 'log', 'waf', 'RO', 7, 1)",
              (Z1,))
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', '2026-12-01T10', 'block', 'waf', 'DE', 3, 1)",
              (Z1,))
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', '2026-11-29T10', 'block', 'waf', 'DE', 99, 0)",
              (Z1,))                                                   # outside the 24 hours
    c.commit()
    card = cfedge.site_card(c, 1, "alpha.example.com", now=NOW)
    assert (card["blocked"], card["challenged"], card["logged"]) == (3, 0, 7)
    assert card["exact"] is True and card["paths"] == [] and card["ips"] == []
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', '2026-12-01T11', 'block', 'waf', 'CN', 1, 0)",
              (Z1,))
    assert cfedge.site_card(c, 1, "alpha.example.com", now=NOW)["exact"] is False
    assert cfedge.site_card(c, 2, "alpha.example.com", now=NOW) is None        # not a site of server 2


def test_ip_lines(env):
    s, c, fake = env
    seed_events(c)
    from tests.roles_fixture import user
    lines = cfedge.ip_lines(c, user(c, "own"), "198.51.100.20", now=NOW)
    assert {(x["slug"], x["site"], x["n"]) for x in lines} == {("redwood-staging", "alpha.example.com", 10),
                                                               ("meridian", "gamma.example.com", 1)}
    assert all(x["about"] for x in lines)                              # Free zone: weighted sample
    mm = cfedge.ip_lines(c, user(c, "mm"), "198.51.100.20", now=NOW)
    assert {x["slug"] for x in mm} == {"redwood-staging"}                # mm manages server 1 only


def test_ip_lines_never_unmapped_rows_nor_other_projects(env):
    s, c, fake = env
    seed_events(c)
    from tests.roles_fixture import user
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
              " VALUES(?, 0, 'unknown.example.com', '2026-12-01T11:40:00+00:00', 'block', 'waf', '198.51.100.20',"
              " 'RO', '/', 5)", (Z1,))
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
              " VALUES(?, 1, 'beta.example.com', '2026-12-01T11:40:00+00:00', 'block', 'waf', '198.51.100.20',"
              " 'RO', '/', 5)", (Z1,))
    c.commit()
    own = {x["site"] for x in cfedge.ip_lines(c, user(c, "own"), "198.51.100.20", now=NOW)}
    assert "unknown.example.com" not in own and "beta.example.com" in own
    vv = {x["site"] for x in cfedge.ip_lines(c, user(c, "vv"), "198.51.100.20", now=NOW)}
    assert vv == {"alpha.example.com"}                                 # viewer of project alpha only
    assert cfedge.ip_lines(c, user(c, "v0"), "198.51.100.20", now=NOW) == []


def test_cve_hits_feed_cve_attacks(env):
    s, c, fake = env
    seed_events(c)
    from sentinel import cshub
    hits = cfedge.cve_hits(c, "2026-11-24T12:00:00+00:00")
    assert [(r["server_id"], r["cve"], r["n"]) for r in hits] == [(1, "CVE-2017-9841", 10)]
    assert cshub.refresh_attacks(c, at=NOW)
    row = c.execute("SELECT * FROM cve_attacks WHERE server_id = 1 AND vuln_id = 'CVE-2017-9841'").fetchone()
    assert row["scenario"].startswith("cloudflare: alpha.example.com /vendor/phpunit") and row["n"] == 10
    assert not cshub.refresh_attacks(c, at=NOW)                        # nothing changed: no write


def test_edge_hit_on_an_open_cve_is_p1_and_escalates_like_crowdsec(env):
    """Spec R9: blocked at the edge still counts; unmapped rows (server 0) and old rows never do; a CrowdSec alert
    of the same CVE adds up in the same cve_attacks row."""
    s, c, fake = env
    from sentinel import cshub, escalate
    from tests.roles_fixture import A_CVE

    def prio():
        return c.execute("SELECT MIN(priority) FROM v_findings WHERE server_id = 1 AND vuln_id = ?",
                         (A_CVE,)).fetchone()[0]
    escalate.run(c, at=NOW)                                            # first sight of the pairs: quiet
    assert prio() != 1
    rows = [(1, "alpha.example.com", "2026-12-01T11:30:00+00:00", "/old", "block", 3),
            (0, "unknown.example.com", "2026-12-01T11:31:00+00:00", "/x", "block", 1),
            (1, "alpha.example.com", "2026-11-01T11:30:00+00:00", "/older", "block", 1),   # older than 7 days
            (1, "alpha.example.com", "2026-12-01T11:40:00+00:00", "/new", "managed_challenge", 2)]
    c.executemany("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve, weight)"
                  f" VALUES('{Z1}', ?, ?, ?, ?, 'waf', '45.155.205.233', 'RO', ?, '{A_CVE}', ?)",
                  [(sid, site, ts, action, path, w) for sid, site, ts, path, action, w in rows])
    c.commit()
    assert cshub.refresh_attacks(c, at=NOW) and prio() == 1
    a = c.execute("SELECT * FROM cve_attacks WHERE vuln_id = ?", (A_CVE,)).fetchall()
    assert [(r["server_id"], r["n"], r["first_at"], r["last_at"], r["scenario"], r["sources"]) for r in a] == [
        (1, 5, "2026-12-01T11:30:00+00:00", "2026-12-01T11:40:00+00:00", "cloudflare: alpha.example.com /new",
         "cloudflare")]
    assert escalate.run(c, at=NOW) == 1
    e = c.execute("SELECT * FROM events WHERE source = 'intel' AND kind = 'vuln_escalated'").fetchone()
    assert e["severity"] == "high" and "being attacked now (CrowdSec or Cloudflare)" in e["title"]
    assert "is now P1" in e["title"] and "Seen at Cloudflare (blocked or challenged at the edge): /new" in e["detail"]
    assert "alpha.example.com" not in e["detail"]                     # the site may be another project's
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id)"
              f" VALUES('u1', '2026-12-01T11:50:00+00:00', 'crowdsecurity/vpatch-{A_CVE}', 'x', 'high', '1.2.3.4', 1)")
    c.commit()
    assert cshub.refresh_attacks(c, at=NOW)
    r = c.execute("SELECT n, last_at, scenario, sources FROM cve_attacks WHERE vuln_id = ?", (A_CVE,)).fetchone()
    assert tuple(r) == (6, "2026-12-01T11:50:00+00:00", f"crowdsecurity/vpatch-{A_CVE}",   # latest scenario wins
                        "cloudflare,crowdsec")                                             # both sources kept
    assert cshub.refresh_attacks(c, at=NOW + dt.timedelta(days=8)) and prio() != 1        # all gone stale


# ---------------------------------------------------------------- final batch B

def gql_window(rows, enabled=False):
    """Like gql, but answers only the rows inside the asked window (datetime_geq since, datetime_lt until)."""
    def answer(req, body):
        v = body["variables"]
        inside = [r for r in rows if v["since"] <= r["datetime"] < v["until"]]
        return gql(inside, enabled=enabled)(req, body)
    return answer


def graphql_calls(fake) -> list:
    return [b for m, p, _, b, _ in fake.calls if p == "/graphql"]


def test_two_polls_count_each_event_once_with_a_five_minute_lag(env):
    """(v)/(w): the window ends 5 minutes before now; an event in those 5 minutes is read by the next poll, once."""
    s, c, fake = env
    late = {**ev("alpha.example.com", every=3), "datetime": "2026-12-01T11:57:00Z"}
    fake.on("POST", "/graphql", gql_window([ev("alpha.example.com", every=2), late]))
    assert cfedge.run_poll(s, transport=fake.transport, now=NOW)["rows"] == 1
    assert cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(minutes=15))["rows"] == 1
    assert cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(minutes=30))["rows"] == 0
    assert c.execute("SELECT COUNT(*), SUM(weight) FROM cf_events").fetchone()[:] == (2, 5)
    assert c.execute("SELECT SUM(n) FROM cf_counts").fetchone()[0] == 5
    w = [b["variables"] for b in graphql_calls(fake)]
    assert [(x["since"], x["until"]) for x in w] == [("2026-12-01T10:55:00Z", "2026-12-01T11:55:00Z"),
                                                     ("2026-12-01T11:55:00Z", "2026-12-01T12:10:00Z"),
                                                     ("2026-12-01T12:10:00Z", "2026-12-01T12:25:00Z")]


def test_free_zone_makes_no_grouped_query(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    calls = graphql_calls(fake)
    assert len(calls) == 1 and "firewallEventsAdaptiveGroups(" not in calls[0]["query"]
    assert kv_get(c, f"cf_ev_cut:{Z1}") is None                        # a window under LIMIT is whole
    assert cfedge.site_card(c, 1, "alpha.example.com", now=NOW)["truncated"] is False


def test_zone_without_a_mapped_site_is_not_polled(env):
    s, c, fake = env
    c.execute("DELETE FROM cf_sites")
    c.commit()
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")]))
    assert cfedge.run_poll(s, transport=fake.transport, now=NOW) == {"zones": 0, "rows": 0, "failed": 0}
    assert graphql_calls(fake) == []


def test_starter_not_when_running_or_switched_off(env):
    import dataclasses
    s, c, fake = env
    spawned = []
    with cfedge._lock:                                                 # a poll is running
        assert not cfedge.start_if_due(s, now=NOW, spawn=spawned.append)
    assert not cfedge.start_if_due(dataclasses.replace(s, cloudflare=False), now=NOW, spawn=spawned.append)
    assert spawned == [] and cfedge.start_if_due(s, now=NOW, spawn=spawned.append) and len(spawned) == 1


def test_no_analytics_permission_goes_on_the_connection_and_the_log_once_a_day(env, caplog):
    """(r)"""
    s, c, fake = env
    c.execute("UPDATE cf_conns SET last_error = 'Security Insights: no permission'")
    c.commit()
    fake.on("POST", "/graphql", {"data": None, "errors": [{"message": "zone does not have access to the path"}]})
    with caplog.at_level("WARNING", logger="sentinel.cfedge"):
        for minutes in (0, 15, 30):
            assert cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(minutes=minutes))["failed"] == 1
        assert len([r for r in caplog.records if cfedge.NO_PERMISSION in r.getMessage()]) == 1
        cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(days=1))
        assert len([r for r in caplog.records if cfedge.NO_PERMISSION in r.getMessage()]) == 2
    err = c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
    assert err == f"Security Insights: no permission; {cfedge.NO_PERMISSION}"


def test_full_window_is_marked_truncated_on_the_card(env):
    """(s)"""
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com", minute=m % 50) for m in range(cfedge.LIMIT)]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert cfedge.site_card(c, 1, "alpha.example.com", now=NOW)["truncated"] is True
    assert cfedge.site_card(c, 1, "alpha.example.com", now=NOW + dt.timedelta(days=2))["truncated"] is False
    assert kv_get(c, f"cf_ev_cut:{Z1}") == "2026-12-01T11:55:00+00:00"


def test_query_string_is_cut_before_the_exploit_match(env):
    """(t)"""
    assert cfedge._event({**ev("a.example.com", "/x"), "clientRequestQuery": "class.module.classLoader.x=1"})["cve"]
    far = {**ev("a.example.com", "/x"), "clientRequestQuery": "q=" + "a" * 3000 + "&class.module.classLoader.x=1"}
    assert cfedge._event(far)["cve"] is None


def test_graphql_calls_of_one_token_are_a_second_apart(env):
    """(u): a Pro zone makes two calls per poll; the second waits for GQL_GAP."""
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")], [], enabled=True))
    slept = []
    cfedge.run_poll(s, transport=fake.transport, now=NOW, sleep=slept.append)
    assert len(graphql_calls(fake)) == 2 and len(slept) == 1 and 0.5 < slept[0] <= cfedge.GQL_GAP


def test_mapped_ipv6_addresses_are_stored_and_found_as_ipv4(env):
    """(z)"""
    s, c, fake = env
    from tests.roles_fixture import user
    fake.on("POST", "/graphql", gql([ev("alpha.example.com", ip="::ffff:198.51.100.9")]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert c.execute("SELECT ip FROM cf_events").fetchone()[0] == "198.51.100.9"
    for asked in ("198.51.100.9", "::ffff:198.51.100.9"):
        assert [x["site"] for x in cfedge.ip_lines(c, user(c, "own"), asked, now=NOW)] == ["alpha.example.com"]
    assert cfedge.ip_lines(c, user(c, "own"), "nonsense", now=NOW) == []


def test_ip_lines_link_only_to_existing_site_pages(env):
    """(y): "page" is False when the site has no exposure_sites row (its page would 404)."""
    s, c, fake = env
    from tests.roles_fixture import user
    seed_events(c)
    exposure.save_site(c, 1, "alpha.example.com")
    c.commit()
    lines = {x["site"]: x["page"] for x in cfedge.ip_lines(c, user(c, "own"), "198.51.100.20", now=NOW)}
    assert lines == {"alpha.example.com": True, "gamma.example.com": False}


def test_site_card_counts_and_samples_cover_the_same_whole_hours(env):
    """(z): at 12:30 the card starts at 12:00 yesterday for both the hourly counts and the sampled paths."""
    s, c, fake = env
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
              " VALUES(?, 1, 'alpha.example.com', '2026-11-30T12:10:00+00:00', 'block', 'waf', '198.51.100.20',"
              " 'RO', '/early', 4)", (Z1,))
    c.execute("INSERT INTO cf_counts VALUES(?, 1, 'alpha.example.com', '2026-11-30T12', 'block', 'waf', 'RO', 4, 0)",
              (Z1,))
    c.commit()
    card = cfedge.site_card(c, 1, "alpha.example.com", now=NOW + dt.timedelta(minutes=30))
    assert card["blocked"] == 4 and card["paths"] == [("/early", 4, None)]
    card = cfedge.site_card(c, 1, "alpha.example.com", now=NOW + dt.timedelta(hours=1))
    assert card["blocked"] == 0 and card["paths"] == []


def test_cve_hits_off_with_the_switch_and_indexed(env, monkeypatch):
    """(bb)"""
    s, c, fake = env
    seed_events(c)
    assert cfedge.cve_hits(c, "2026-11-24T12:00:00+00:00")
    plan = " ".join(str(tuple(r)) for r in c.execute(
        "EXPLAIN QUERY PLAN SELECT server_id, cve, MIN(ts) f, MAX(ts) l, SUM(weight) n FROM cf_events"
        " WHERE cve IS NOT NULL AND server_id != 0 AND ts >= ? GROUP BY server_id, cve", ("x",)))
    assert "cf_events_cve" in plan
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "off")
    assert cfedge.cve_hits(c, "2026-11-24T12:00:00+00:00") == []
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "on")
    c.execute("UPDATE cf_conns SET enabled = 0")
    assert cfedge.cve_hits(c, "2026-11-24T12:00:00+00:00") == []


def test_scenario_cuts_a_long_site_name_first(env):
    """(bb): escalate's "Seen at Cloudflare" reads the path after the site; a 250-char site must not eat it."""
    long = "a" * 240 + ".example.com"
    sc = cfedge.scenario(long, "/vendor/phpunit/x")
    assert len(sc) <= 200 and sc.endswith(" /vendor/phpunit/x") and sc.startswith("cloudflare: aaa")
    assert sc[len("cloudflare: "):].partition(" ")[2] == "/vendor/phpunit/x"
    assert cfedge.scenario("alpha.example.com", "/new") == "cloudflare: alpha.example.com /new"


# ---- final review (2026-12-01): I1, M6, N2

def test_poll_of_a_pro_zone_holds_no_write_lock_across_its_graphql_calls(env):
    """I1: both GraphQL calls of a Pro zone (events, then groups, a GQL_GAP apart) come before its first write."""
    import httpx
    from tests.test_cf_daily import other_writer_blocked
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")], [], enabled=True))
    stuck, asked = [], []

    def handler(req):
        asked.append(req.url.path)
        if err := other_writer_blocked(s.db_path):
            stuck.append(err)
        return fake.handler(req)
    cfedge.run_poll(s, transport=httpx.MockTransport(handler), now=NOW)
    assert stuck == [] and len([p for p in asked if p.endswith("/graphql")]) >= 2
    assert c.execute("SELECT groups FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0] == 1


def test_a_refused_token_is_not_called_a_missing_analytics_permission(env, caplog):
    """M6: a 401/403 whose text does not say permission/authorization (a revoked token) shows Cloudflare's own
    (scrubbed) reason; one that does is still "no Analytics Read"."""
    from tests.cf_fake import err
    s, c, fake = env
    fake.on("POST", "/graphql", err(10000, "Authentication error"), status=401)
    with caplog.at_level("WARNING", logger="sentinel.cfedge"):
        assert cfedge.run_poll(s, transport=fake.transport, now=NOW)["failed"] == 1
    last = c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
    assert "edge events: 10000: Authentication error" in last and cfedge.NO_PERMISSION not in last
    assert TOKEN not in last and TOKEN not in caplog.text
    fake.on("POST", "/graphql", err(10000, "authz: the token lacks this permission"), status=403)
    cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(minutes=15))
    assert cfedge.NO_PERMISSION in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


def test_delete_takes_the_poll_cursors(env):
    """N2: kv cf_ev:<zone>, cf_ev_cut:<zone>, cf_ev_perm:<cid> (and the refresh stamp) go with the connection."""
    from sentinel.db import kv_set
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    keys = [f"cf_ev:{Z1}", f"cf_ev_cut:{Z1}", f"cf_ev_perm:{cid}", f"cf_refresh:{cid}"]
    for k in keys[1:]:
        kv_set(c, k, "x")
    c.commit()
    assert all(kv_get(c, k) for k in keys)
    cloudflare.delete(c, cid)
    assert not any(kv_get(c, k) for k in keys)
