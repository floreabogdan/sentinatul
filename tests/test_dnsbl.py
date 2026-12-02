"""Spamhaus DQS check of our own addresses (sentinel/dnsbl.py): key format, codes, events. No DNS: a fake resolver."""
import base64
import datetime as dt

from sentinel import dnsbl, status
from sentinel.config import Settings
from sentinel.db import connect

KEY = "abcdefghij0123456789klmnop"          # 26 chars: the DQS key format
TOKEN = base64.b64encode(("x" * 43 + ".1b4e28ba-2fa1-11d2-883f-0016d3cca427").encode()).decode()   # a portal token
NOW = dt.datetime(2026, 11, 26, 12, tzinfo=dt.timezone.utc)


def setup(tmp_path, key):
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False,
                 spamhaus_dqs_key=key)
    c = connect(s.db_path)
    c.execute("UPDATE servers SET address = NULL WHERE id = 1")
    c.execute("INSERT INTO servers(id, slug, name, address, enabled) VALUES(2, 'shop', 'Shop', '8.8.4.4', 1)")
    c.commit()
    return s, c


def test_key_format_and_query_name():
    assert dnsbl.key_state("") == "missing" and dnsbl.key_state(KEY) == "ok"
    assert len(TOKEN) > 100 and dnsbl.key_state(TOKEN) == "bad"
    assert dnsbl.query_name("1.2.3.4", KEY) == f"4.3.2.1.{KEY}.zen.dq.spamhaus.net"
    assert dnsbl.query_name("2001:db8::1", KEY).startswith("1.0.0.0.") and dnsbl.query_name("2001:db8::1", KEY).endswith(
        f".8.b.d.0.1.0.0.2.{KEY}.zen.dq.spamhaus.net")
    assert dnsbl.zones_of(["127.0.0.10", "127.0.0.4", "127.0.0.2"]) == (["SBL", "XBL", "PBL"], False)
    assert dnsbl.zones_of(["127.255.255.254"]) == ([], True)


def test_not_a_dqs_key_queries_nothing_and_says_so(tmp_path):
    s, c = setup(tmp_path, TOKEN)
    asked = []
    assert dnsbl.run(c, s, resolver=asked.append) == {"skipped": "not a DQS key"} and asked == []
    row = status.intel_checks(c, s, NOW)[0]
    assert not row["applies"] and row["note"] == dnsbl.BAD_KEY and TOKEN not in str(row)
    s2 = Settings(db_path=s.db_path, inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    assert dnsbl.run(c, s2) == {"skipped": "not configured"}
    assert status.intel_checks(c, s2, NOW)[0]["note"] == dnsbl.NOT_CONFIGURED


def test_listing_events_pbl_informational_and_no_key_in_text(tmp_path):
    s, c = setup(tmp_path, KEY)
    answers = {"8.8.4.4": ["127.0.0.10"]}
    res = lambda name: answers.get(".".join(reversed(name.split(".")[:4])), [])     # noqa: E731
    assert dnsbl.run(c, s, resolver=res, now_=NOW) == {"checked": 1, "listed": 0, "errors": 0}
    assert [b["zone"] for b in dnsbl.chips(c, 2)] == ["PBL"] and dnsbl.chips(c, 2)[0]["css"] == ""
    assert c.execute("SELECT COUNT(*) FROM events WHERE source = 'dnsbl'").fetchone()[0] == 0
    answers["8.8.4.4"] = ["127.0.0.4", "127.0.0.10"]
    assert dnsbl.run(c, s, resolver=res, now_=NOW)["skipped"]          # daily
    assert dnsbl.run(c, s, resolver=res, now_=NOW + dt.timedelta(days=1))["listed"] == 1
    ev = c.execute("SELECT * FROM events WHERE source = 'dnsbl'").fetchall()
    assert [e["kind"] for e in ev] == ["dnsbl_listed"] and "XBL" in ev[0]["title"] and ev[0]["server_id"] == 2
    assert dnsbl.chips(c, 2)[0]["css"] == "kev"
    answers["8.8.4.4"] = None                                          # lookup error: state kept, no event
    dnsbl.run(c, s, resolver=lambda n: None, now_=NOW + dt.timedelta(days=2))
    assert [b["zone"] for b in dnsbl.chips(c, 2)] == ["XBL", "PBL"]
    answers["8.8.4.4"] = []
    dnsbl.run(c, s, resolver=res, now_=NOW + dt.timedelta(days=3))
    kinds = [r[0] for r in c.execute("SELECT kind FROM events WHERE source = 'dnsbl' ORDER BY id")]
    assert kinds == ["dnsbl_listed", "dnsbl_delisted"] and dnsbl.chips(c, 2) == []
    dump = "\n".join(str(tuple(r)) for t in ("events", "kv", "audit") for r in c.execute(f"SELECT * FROM {t}"))
    assert KEY not in dump
