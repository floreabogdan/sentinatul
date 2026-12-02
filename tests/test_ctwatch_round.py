"""The daily crt.sh round (next6 plan 03, Task 7): gap, three failures, cursor, scope. Fake get, clock, sleep."""
import datetime as dt
import json

import pytest

from sentinel import ctwatch, exposure, hostaudit
from sentinel.db import kv_get, kv_set

from tests.roles_fixture import make_roles_db

DAY1 = dt.datetime(2026, 11, 30, 3, 5, tzinfo=dt.timezone.utc)
DAY2 = DAY1 + dt.timedelta(days=1)
DAY3 = DAY1 + dt.timedelta(days=2)
A, B, C, D, E = (f"{x}.example.com" for x in "abcde")
SITES = {1: [A, B], 2: [C, D, E]}


@pytest.fixture
def world(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path)
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: list(SITES.get(srv["id"], [])))
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: {A: "alpha"} if sid == 1 else {})
    return s, c


def crt(fail=(), asked=None, sectigo=()):
    """A fake get: 502 for the sites in `fail`; else one Let's Encrypt certificate, and for the sites in
    `sectigo` a second one from Sectigo."""
    def get(url):
        site = url.split("?q=")[1].split("&")[0]
        if asked is not None:
            asked.append(site)
        if site in fail:
            return 502, b"<html><body><h1>502 Bad Gateway</h1></body></html>"
        rows = [{"issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": site, "name_value": site,
                 "serial_number": "0a01", "not_before": "2026-10-11T00:05:44", "not_after": "2027-01-09T00:05:43"}]
        if site in sectigo:
            rows.append({"issuer_name": "C=GB, O=Sectigo Limited, CN=Sectigo RSA DV", "common_name": site,
                         "name_value": site, "serial_number": "0b01", "not_before": "2026-11-29T10:00:00",
                         "not_after": "2027-11-29T10:00:00"})
        return 200, json.dumps(rows).encode()
    return get


def stored(c):
    return [(r[0], r[1]) for r in c.execute("SELECT DISTINCT server_id, site FROM ct_certs ORDER BY server_id, site")]


def events(c):
    return c.execute("SELECT * FROM events WHERE kind = 'ct_new_issuer' ORDER BY id").fetchall()


def test_round_asks_every_site_once_with_a_gap(world):
    s, c = world
    asked, slept = [], []
    out = ctwatch.run_round(s, get=crt(asked=asked), sleep=slept.append, now=DAY1)
    assert asked == [A, B, C, D, E] and slept == [5.0] * 4
    assert out == {"asked": 5, "failed": 0, "events": 0, "stopped": False}
    assert stored(c) == [(1, A), (1, B), (2, C), (2, D), (2, E)]
    r = c.execute("SELECT baseline, first_seen FROM ct_certs WHERE site = ?", (A,)).fetchone()
    assert (r[0], r[1]) == (1, "2026-11-30T03:05:00+00:00")
    assert kv_get(c, "ct_cursor") == "" and events(c) == [] and not ctwatch.running()


def test_three_failures_end_the_round_and_the_cursor_continues(world):
    s, c = world
    asked, slept = [], []
    out = ctwatch.run_round(s, get=crt(fail={B, C, D}, asked=asked), sleep=slept.append, now=DAY1)
    assert asked == [A, B, C, D]                                  # E was not asked
    assert slept == [5.0] * 3
    assert out == {"asked": 4, "failed": 3, "events": 0, "stopped": True}
    assert stored(c) == [(1, A)] and kv_get(c, "ct_cursor") == f"2:{E}"
    asked.clear()
    out = ctwatch.run_round(s, get=crt(asked=asked), sleep=slept.append, now=DAY2)
    assert asked == [E, A, B, C, D]                               # the next day starts after the failed ones
    assert out == {"asked": 5, "failed": 0, "events": 0, "stopped": False}
    assert stored(c) == [(1, A), (1, B), (2, C), (2, D), (2, E)] and kv_get(c, "ct_cursor") == ""
    assert events(c) == []                                        # B, C, D and E got their baseline on day 2
    assert c.execute("SELECT first_seen FROM ct_certs WHERE site = ?", (E,)).fetchone()[0] == "2026-12-01T03:05:00+00:00"


def test_three_failures_at_the_end_wrap_the_cursor(world):
    s, c = world
    out = ctwatch.run_round(s, get=crt(fail={C, D, E}), sleep=lambda n: None, now=DAY1)
    assert out["stopped"] is True and kv_get(c, "ct_cursor") == f"1:{A}"


def test_failures_that_are_not_in_a_row_do_not_end_the_round(world):
    s, c = world
    asked = []
    out = ctwatch.run_round(s, get=crt(fail={A, C, E}, asked=asked), sleep=lambda n: None, now=DAY1)
    assert asked == [A, B, C, D, E]
    assert out == {"asked": 5, "failed": 3, "events": 0, "stopped": False}
    assert stored(c) == [(1, B), (2, D)] and kv_get(c, "ct_cursor") == ""


def test_new_issuer_event_has_the_project_scope(world):
    s, c = world
    ctwatch.run_round(s, get=crt(), sleep=lambda n: None, now=DAY1)
    out = ctwatch.run_round(s, get=crt(sectigo={A, C}), sleep=lambda n: None, now=DAY2)
    assert out["events"] == 2
    got = {e["title"].split(":")[0]: (e["scope"], e["server_id"]) for e in events(c)}
    assert got == {A: ("alpha", 1), C: ("server", 2)}
    assert ctwatch.run_round(s, get=crt(sectigo={A, C}), sleep=lambda n: None, now=DAY3)["events"] == 0
    assert len(events(c)) == 2


def test_paused_and_archived_servers_are_skipped(world):
    s, c = world
    assert ctwatch.targets(c) == [(1, A), (1, B), (2, C), (2, D), (2, E)]
    c.execute("UPDATE servers SET probe_command = 'pause' WHERE id = 2")
    assert (2, C) in ctwatch.targets(c)                           # asked to pause, not paused yet
    c.execute("UPDATE servers SET probe_info = ? WHERE id = 2", (json.dumps({"state": "paused"}),))
    assert ctwatch.targets(c) == [(1, A), (1, B)]
    c.execute("UPDATE servers SET probe_command = NULL, probe_info = '{}', archived_at = '2026-11-01T00:00:00+00:00'"
              " WHERE id = 2")
    assert ctwatch.targets(c) == [(1, A), (1, B)]
    c.rollback()


def test_a_cursor_that_names_no_target_starts_at_the_beginning(world):
    s, c = world
    kv_set(c, "ct_cursor", "9:gone.example.com")
    c.commit()
    asked = []
    ctwatch.run_round(s, get=crt(asked=asked), sleep=lambda n: None, now=DAY1)
    assert asked == [A, B, C, D, E]


def test_one_site_that_cannot_be_stored_does_not_end_the_round(world, monkeypatch):
    s, c = world
    real = ctwatch.store

    def store(conn, server_id, site, certs, scope="server", now=None):
        if site == B:
            raise RuntimeError("boom")
        return real(conn, server_id, site, certs, scope=scope, now=now)
    monkeypatch.setattr(ctwatch, "store", store)
    out = ctwatch.run_round(s, get=crt(), sleep=lambda n: None, now=DAY1)
    assert out["asked"] == 5 and stored(c) == [(1, A), (2, C), (2, D), (2, E)]


def test_one_round_at_a_time(world):
    s, c = world
    asked = []
    assert ctwatch._lock.acquire(blocking=False)
    try:
        assert ctwatch.running()
        assert ctwatch.run_round(s, get=crt(asked=asked), sleep=lambda n: None, now=DAY1) == {}
    finally:
        ctwatch._lock.release()
    assert asked == [] and stored(c) == []
