import json

from sentinel import auth, db as sdb
from sentinel.db import connect
from tests.test_sentinel import login, member
from tests.test_servers_web import web  # noqa: F401  (fixture)

URL = "/s/meridian/settings/probe"


def _store(s, meta_doc, errors):
    c = connect(s.db_path)
    if meta_doc is not None:
        sdb.kv_set(c, "probe_meta:meridian", meta_doc)
    sdb.kv_set(c, "meta_errors:meridian", errors)
    c.commit()
    c.close()


def _users(s):
    c = connect(s.db_path)
    auth.create_user(c, "mia", "a-long-enough-password", "viewer", server_ids=(2,))
    member(c, "mia", 2, "manager")
    auth.create_user(c, "dev", "a-long-enough-password", "viewer", server_ids=(2,))
    member(c, "dev", 2, "developer")
    c.commit()
    c.close()


def test_empty_state_names_the_feature_word(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get(URL).text
    assert "Probe parts" in page and 'feature word "meta"' in page


def test_parts_and_problems_per_role(web):
    tc, s = web
    _users(s)
    doc = {"mode": "user", "parts": [{"name": "topology", "group": "collector", "on": True, "status": "partial",
                                      "seconds": 2.5}], "config_problems": ["unknown key 'recipies'"]}
    _store(s, json.dumps(doc), json.dumps([{"member": "meta/topology.json", "msg": "ValueError: bad"}]))
    for who in ("bob", "mia"):
        login(tc, who)
        page = tc.get(URL).text
        assert "Runs as a plain user" in page and "topology" in page and "partial" in page
        assert "unknown key &#39;recipies&#39;" in page and "meta/topology.json" in page
        tc.cookies.clear()
    login(tc, "dev")
    assert tc.get(URL).status_code == 404


def test_parts_section_survives_garbage(web):
    tc, s = web
    login(tc, "bob")
    for meta_doc, errors in (("not json", "{also not"), ("[1, 2]", '{"member": 1}'),
                             (json.dumps({"parts": "x", "config_problems": 5}), json.dumps([1, None, "x"]))):
        _store(s, meta_doc, errors)
        r = tc.get(URL)
        assert r.status_code == 200 and "Probe parts" in r.text
