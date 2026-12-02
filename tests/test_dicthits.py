# tests/test_dicthits.py
import json

from sentinel import db, dicthits, servers
from tests.roles_fixture import make_roles_db

def _world(tmp_path):
    s, c = make_roles_db(tmp_path)
    ts = db.now()
    c.execute("INSERT INTO intel_iocs(source, kind, value, first_seen, last_seen) VALUES('sansec', 'domain', 'skim.test', ?, ?)", (ts, ts))
    c.execute("DELETE FROM projects WHERE server_id = 1")
    c.execute("INSERT INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen) "
              "VALUES(1, 'alpha', 'shop', '/srv/shop', 'magento2', '{}', ?, ?)", (ts, ts))
    return s, c

def _run(s, c, tmp_path, doc):
    p = tmp_path / "dicthits.json"
    p.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())
    dicthits.handle(c, s, servers.get(c, 1), p, dicthits.MEMBER, db.now())
    return c.execute("SELECT scope, severity, title FROM events WHERE kind = 'dict_hit'").fetchall()

def test_hit_raises_one_event(tmp_path):
    s, c = _world(tmp_path)
    doc = {"schema": 1, "version": 3, "hits": [{"project": "shop", "file": "/srv/shop/pub/a.js", "line": 2,
                                                "kind": "domain", "value": "skim.test"}]}
    assert [tuple(r)[:2] for r in _run(s, c, tmp_path, doc)] == [("alpha", "critical")]
    assert len(_run(s, c, tmp_path, doc)) == 1                       # same hit again: no second event in 7 days

def test_hostile_member(tmp_path):
    s, c = _world(tmp_path)
    for doc in (b"\x00\xff", b"[]", {"schema": 2, "hits": []},
                {"schema": 1, "hits": [{"kind": "domain", "value": "not-in-dict.test", "project": "shop"}]},
                {"schema": 1, "hits": [{"kind": "url", "value": "skim.test"}, "x", 5, None]},
                {"schema": 1, "hits": [{"kind": "domain", "value": "skim.test<script>", "project": "<b>"}]},
                {"schema": 1, "hits": [{"kind": "gtm", "value": {"a": 1}}] * 5000}):
        assert _run(s, c, tmp_path, doc) == []
