import json

import pytest
from sentinel import db, trafficdict as td
from tests.roles_fixture import make_roles_db

@pytest.mark.parametrize("kind,value,ok", [
    ("path", "/customer/address_file/upload", True), ("contains", "auto_prepend_file=php://input", True),
    ("path", "/a(.*)b", True),          # a literal: never compiled, "(" and "*" are just characters
    ("path", "/x{1,9}", False), ("path", "/x y", False), ("path", "/X", False), ("path", "ab", False),
    ("path", "/" + "a" * 200, False), ("regex", "/abc", False), ("ua", "Mozlila", False)])
def test_valid(kind, value, ok):
    assert td.valid(kind, value) is ok

def test_every_seed_row_is_valid():
    rows = json.loads(td.SEED.read_text())["rows"]
    assert len(rows) == 54
    for r in rows:
        assert td.valid(r["kind"], r["value"]) and r["family"] in td.FAMILIES and r["severity"] in td.SEVERITIES
    assert {"/.env", "/.git/head", "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php", "/wp-login.php"} <= \
        {r["value"] for r in rows}

def test_seed_loads_once_and_bumps(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert td.ensure_seed(c) == 54 and td.version(c) == 1
    assert td.ensure_seed(c) == 0 and td.version(c) == 1
    assert c.execute("SELECT COUNT(*) FROM traffic_patterns WHERE state = 'approved' AND source = 'seed'").fetchone()[0] == 54

def test_propose_and_decide(tmp_path):
    s, c = make_roles_db(tmp_path)
    pid = td.propose(c, "path", "/evil-upload.php", "webshell", "x\x00y", "ai-article", ref="article:1")
    assert pid and td.propose(c, "path", "/evil-upload.php", "webshell", "again", "nuclei") is None
    assert td.propose(c, "path", "/ok", "nonsense-family", "x", "seed") is None
    v = td.version(c)
    assert td.decide(c, [pid], "approved", "own") == 1 and td.version(c) == v + 1
    assert td.decide(c, [pid], "approved", "own") == 0 and td.version(c) == v + 1
    row = c.execute("SELECT * FROM traffic_patterns WHERE id = ?", (pid,)).fetchone()
    assert row["decided_by"] == "own" and "\x00" not in row["label"] and db.kv_get(c, "dict_rounds") == "1"
    with pytest.raises(ValueError):
        td.decide(c, [pid], "auto", "own")

def test_payload_and_lookup(tmp_path):
    s, c = make_roles_db(tmp_path)
    td.ensure_seed(c)
    ts = db.now()
    for kind, value in [("domain", "skim.test"), ("gtm", "GTM-TST0A1"), ("email", "drop01@mailbox.test"),
                        ("domain", "bad host.test"), ("ipport", "198.18.0.9:4443")]:
        c.execute("INSERT INTO intel_iocs(source, kind, value, first_seen, last_seen) VALUES('t', ?, ?, ?, ?)",
                  (kind, value, ts, ts))
    p = td.payload(c)
    assert set(p) == {"version", "domains", "gtm", "emails", "paths"}
    assert p["domains"] == ["skim.test"] and p["gtm"] == ["GTM-TST0A1"] and p["emails"] == ["drop01@mailbox.test"]
    assert "/.env" in p["paths"] and len(json.dumps(p)) <= td.MAX_BYTES
    assert td.in_dict(c, "host", "cdn.skim.test") and not td.in_dict(c, "host", "test")
    assert td.in_dict(c, "gtm", "gtm-tst0a1") and td.in_dict(c, "ipport", "198.18.0.9:4443")
