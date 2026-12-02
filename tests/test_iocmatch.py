# tests/test_iocmatch.py
import json

from sentinel import datastore, db, indicators, iocmatch, servers
from tests.roles_fixture import make_roles_db

def _world(tmp_path):
    s, c = make_roles_db(tmp_path)
    ts = db.now()
    for kind, value in (("ipport", "198.51.100.9:8443"), ("domain", "skim.test")):
        c.execute("INSERT INTO intel_iocs(source, kind, value, threat, first_seen, last_seen) "
                  "VALUES('threatfox', ?, ?, 'botnet_cc', ?, ?)", (kind, value, ts, ts))
    return s, c

def _events(c, kind):
    return [tuple(r) for r in c.execute("SELECT severity, scope FROM events WHERE kind = ? ORDER BY id", (kind,))]

def _peer(c, ip, port, container=""):
    ts = db.now()
    c.execute("INSERT INTO net_outbound(server_id, container, ip, port, first_seen, last_seen) VALUES(1, ?, ?, ?, ?, ?)",
              (container, ip, port, ts, ts))

def test_outbound_same_port_is_critical_other_port_high(tmp_path):
    s, c = _world(tmp_path)
    _peer(c, "198.51.100.9", 8443)
    _peer(c, "198.51.100.9", 80, container="web1")
    _peer(c, "192.0.2.1", 8443)
    assert iocmatch.outbound(c, 1) == 2
    assert sorted(_events(c, "ioc_outbound")) == [("critical", "server"), ("high", "server")]
    assert iocmatch.outbound(c, 1) == 0                     # 7-day dedupe

def test_script_host_before_allow_list(tmp_path):
    s, c = _world(tmp_path)
    assert iocmatch.scripts(c, 1, [("alpha", "cdn.skim.test"), ("alpha", "ok.test")]) == 1
    assert _events(c, "ioc_script") == [("critical", "alpha")]

def test_datastore_hosts_and_hook(tmp_path):
    s, c = _world(tmp_path)
    cols = ["path", "scope", "length", "sha1", "hosts", "flags"]             # plan 05 catalogue row
    data = {"rows": [["design/head/includes", "default:0", "120", "ab12", ["skim.test", "<bad>", 5], []], "bad-row"],
            "columns": cols, "error": "", "findings": ["watch-list host skim.test in design/head/includes"],
            "target": "shop-db"}
    c.execute("INSERT INTO datastore_results(server_id, project_key, store, check_id, at, status, data) "
              "VALUES(1, 'alpha', 'mysql', 'magento.config_scripts', ?, 'finding', ?)", (db.now(), json.dumps(data)))
    assert iocmatch.datastore_scripts(c, 1) == 1
    assert iocmatch.dict_hook in datastore.DICT_HOOKS
    assert iocmatch.dict_hook(c, "host", "a.skim.test") and not iocmatch.dict_hook(c, "host", "fine.test")
    assert not iocmatch.dict_hook(c, "url", "skim.test")

def test_rematch_after_feed_refresh(tmp_path):
    s, c = _world(tmp_path)
    _peer(c, "198.51.100.9", 8443)
    assert iocmatch.rematch(c) >= 1

def test_hostile_outbound_values_are_ignored(tmp_path):
    s, c = _world(tmp_path)
    ts = db.now()
    for v in ("no-port", ":", "198.51.100.9:", "[::1", "x" * 300):
        c.execute("INSERT INTO intel_iocs(source, kind, value, first_seen, last_seen) VALUES('t', 'ipport', ?, ?, ?)",
                  (v, ts, ts))
    _peer(c, "203.0.113.50", 443)
    assert iocmatch.outbound(c, 1) == 0
