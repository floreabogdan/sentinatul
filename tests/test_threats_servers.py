"""logs-part5 Tasks 7–8: one CrowdSec alert row per server it came from; queries per server."""
import datetime as dt

import pytest

from sentinel import mailer, servers, threats
from sentinel.db import connect
from tests.test_phase23 import settings_for

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def ev(slug=None, path="/admin", fqdn="shop.example"):
    meta = [{"key": "http_path", "value": path}, {"key": "target_fqdn", "value": fqdn},
            {"key": "http_verb", "value": "GET"}, {"key": "http_status", "value": "404"}]
    if slug:
        meta.append({"key": "sentinel_server", "value": slug})
    return {"meta": meta}


def alert(uuid, events, scenario="crowdsecurity/http-sqli", ip="203.0.113.5", ago=60, meta=None):
    return {"uuid": uuid, "scenario": scenario, "created_at": (NOW - dt.timedelta(seconds=ago)).isoformat(),
            "source": {"ip": ip, "cn": "NL", "as_name": "AS"}, "events": events, "events_count": len(events),
            "meta": meta or []}


@pytest.fixture
def db(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    servers.add(c, "birch", "Birch", "192.0.2.20", 22)
    off, _ = servers.add(c, "gone", "Gone", "192.0.2.30", 22)
    c.execute("UPDATE servers SET enabled = 0 WHERE id = ?", (off,))
    c.commit()
    return c


def sid(c, slug):
    return c.execute("SELECT id FROM servers WHERE slug = ?", (slug,)).fetchone()[0]


def rows(c):
    return {r["uuid"]: dict(r) for r in c.execute("SELECT * FROM cs_alerts")}


def test_alert_split_per_server(db):
    threats.store(db, [alert("a1", [ev("meridian")] * 9 + [ev("birch")])])
    r = rows(db)
    assert set(r) == {"a1", "a1:birch"}
    assert (r["a1"]["server_id"], r["a1"]["n_events"], r["a1"]["mixed"]) == (sid(db, "meridian"), 9, "birch")
    assert (r["a1:birch"]["server_id"], r["a1:birch"]["n_events"], r["a1:birch"]["mixed"]) == \
        (sid(db, "birch"), 1, "meridian")
    assert r["a1"]["events_count"] == 10


def test_unknown_slug_dropped(db):
    threats.store(db, [alert("g1", [ev("ghost")] * 3), alert("g2", [ev("gone")]),
                       alert("g3", [ev("ghost"), ev("meridian")])])
    r = rows(db)
    assert set(r) == {"g3"} and r["g3"]["server_id"] == sid(db, "meridian") and r["g3"]["mixed"] == ""


def test_untagged_alert_is_local(db):
    threats.store(db, [alert("l1", [ev()]), alert("l2", [], meta=[{"key": "sentinel_server", "value": '["meridian"]'}]),
                       alert("l3", [])])
    r = rows(db)
    assert (r["l1"]["server_id"], r["l2"]["server_id"], r["l3"]["server_id"]) == (1, sid(db, "meridian"), 1)


def test_minor_share_lowers_severity(db):
    threats.store(db, [alert("m1", [ev("meridian")] * 9 + [ev("birch")])])
    r = rows(db)
    assert r["m1"]["severity"] == "high"
    assert r["m1:birch"]["severity"] == "medium"
    ev_rows = db.execute("SELECT server_id, severity FROM events WHERE source = 'crowdsec' ORDER BY server_id").fetchall()
    assert [tuple(x) for x in ev_rows] == [(sid(db, "meridian"), "high"), (sid(db, "birch"), "medium")]


def test_store_idempotent_on_repoll(db):
    a = [alert("r1", [ev("meridian")] * 2 + [ev("birch")] * 2)]
    first = threats.store(db, a)
    assert first == 2 and threats.store(db, a) == 0
    assert len(rows(db)) == 2


def test_events_filed_per_server_and_deduped_per_server(db):
    threats.store(db, [alert("d1", [ev("meridian")])])
    threats.store(db, [alert("d2", [ev("birch")], ago=30)])      # same IP + scenario, other server: own event
    threats.store(db, [alert("d3", [ev("meridian")], ago=10)])        # same server within 6 h: no event
    got = db.execute("SELECT server_id FROM events WHERE source = 'crowdsec' ORDER BY id").fetchall()
    assert [g[0] for g in got] == [sid(db, "meridian"), sid(db, "birch")]


def test_event_mail_subject_uses_server_name(db, tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, *a, **k: sent.append(subject))
    threats.store(db, [alert("s1", [ev("meridian")])])
    row = dict(db.execute("SELECT * FROM events WHERE source = 'crowdsec'").fetchone())
    server = servers.get(db, sid(db, "meridian"))
    subject = mailer._send_event_mail(db, settings_for(tmp_path), "a@b.c", [row], "", server)
    assert subject.startswith(mailer.subject_prefix(server)) and "SQL injection" in subject


# ---- Task 8: queries per server

def test_stats_per_server(db):
    threats.store(db, [alert("q1", [ev("meridian")]), alert("q2", [ev("birch")], ip="198.51.100.1"),
                       alert("q3", [ev()], ip="198.51.100.2")])
    assert threats.stats(db, server_id=sid(db, "meridian"))["total"] == 1
    assert threats.stats(db, server_id=sid(db, "meridian"))["top_ips"][0]["ip"] == "203.0.113.5"
    assert threats.stats(db)["total"] == 3


def test_count_recent_per_server(db):
    threats.store(db, [alert("c1", [ev("meridian")] * 3 + [ev("birch")])])
    assert threats.count_recent(db, server_id=sid(db, "birch")) == 1
    assert threats.count_recent(db, server_id=1) == 0
    assert threats.count_recent(db) == 2


def test_targets_hit_per_server(db):
    threats.store(db, [alert("t1", [ev("meridian", fqdn="m.example")]), alert("t2", [ev("birch", fqdn="b.example")])])
    assert threats.targets_hit(db, server_id=sid(db, "meridian")) == {"m.example": 1}
