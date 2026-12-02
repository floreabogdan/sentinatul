# tests/test_data_tab.py
import json

import pytest

from sentinel import datastore, dataview
from tests.roles_fixture import as_user, roles_app
from tests.test_datastore_server import STORES, add_project
from tests.test_logs_tab import BASE, v2


def ready(tmp_path):
    app, s, c = roles_app(tmp_path)
    v2(c, allowed=("tail", "datastore"))
    add_project(c, key="alpha", name="alpha")
    add_project(c, key="beta", name="beta", kind="wordpress", stores=STORES[:1])
    return app, s, c


def tok(tc, key="alpha"):
    return tc.get(f"{BASE}/{key}/data").text.split('name="csrf" value="')[1].split('"')[0]


@pytest.mark.parametrize("who,alpha,beta,forms", [
    ("own", 200, 200, True), ("mm", 200, 200, True), ("dd", 200, 404, False),
    ("vv", 404, 404, False), ("dn", 404, 404, False), ("out", 404, 404, False),
])
def test_data_tab_roles(tmp_path, who, alpha, beta, forms):
    app, s, c = ready(tmp_path)
    tc = as_user(app, who)
    a = tc.get(f"{BASE}/alpha/data")
    assert a.status_code == alpha and tc.get(f"{BASE}/beta/data").status_code == beta
    if alpha == 200:
        assert ('action="/s/redwood-staging/project/alpha/data/plan"' in a.text) is forms
        assert "magento.admins" in a.text and dataview.WRITE_NOTE in a.text.replace("&#39;", "'")


def test_plan_then_run_queues_one_read(tmp_path):
    app, s, c = ready(tmp_path)
    tc = as_user(app, "own")
    r = tc.post(f"{BASE}/alpha/data/plan", data={"csrf": tok(tc), "server_id": 1, "store": "mysql",
                                                  "checks": ["magento.admins", "mysql.version"], "weekly": "1"},
                follow_redirects=False)
    assert r.status_code == 303 and datastore.plan_of(c, 1, "alpha", "mysql")["checks"] == ["mysql.version",
                                                                                          "magento.admins"]
    r = tc.post(f"{BASE}/alpha/data/run", data={"csrf": tok(tc), "store": "mysql"}, follow_redirects=False)
    row = c.execute("SELECT kind, params, project_key, by_user FROM reads").fetchone()
    assert r.status_code == 303 and row["kind"] == "datastore" and row["project_key"] == "alpha"
    assert json.loads(row["params"]) == {"checks": ["mysql.version", "magento.admins"], "project": "alpha",
                                         "store": "mysql"} and row["by_user"] == "own"


def test_plan_hostile_and_forbidden(tmp_path):
    app, s, c = ready(tmp_path)
    own, dd = as_user(app, "own"), as_user(app, "dd")
    for checks in (["DROP TABLE admin_user"], ["wordpress.admins"], ["redis.info"]):
        own.post(f"{BASE}/alpha/data/plan", data={"csrf": tok(own), "store": "mysql", "checks": checks})
    assert datastore.plan_of(c, 1, "alpha", "mysql") is None
    r = dd.post(f"{BASE}/alpha/data/plan", data={"csrf": tok(dd), "store": "mysql", "checks": ["mysql.version"]},
                follow_redirects=False)
    assert r.status_code == 403 and datastore.plan_of(c, 1, "alpha", "mysql") is None
    assert own.post(f"{BASE}/alpha/data/run", data={"store": "mysql"}).status_code in (400, 403)   # no csrf


def test_results_escaped_and_scoped(tmp_path):
    app, s, c = ready(tmp_path)
    for key in ("alpha", "beta"):
        c.execute("INSERT INTO datastore_results VALUES(1, ?, 'mysql', 'mysql.version', '2026-11-27T12:00:00Z',"
                  " 'ok', ?)", (key, json.dumps({"rows": [[f"<b>{key}-ver</b>"]], "error": "", "findings": [],
                                                 "target": "db", "columns": ["version"]})))
    c.commit()
    page = as_user(app, "dd").get(f"{BASE}/alpha/data").text
    assert "&lt;b&gt;alpha-ver&lt;/b&gt;" in page and "<b>alpha-ver" not in page and "beta-ver" not in page


@pytest.mark.parametrize("words,allowed,mode,text", [
    ((), (), "root", "Add \"datastore\" to \"reads\""), (("reads",), ("tail",), "root", "Add \"datastore\""),
    (("reads",), ("datastore",), "user", "runs as a plain user"),
])
def test_data_empty_states(tmp_path, words, allowed, mode, text):
    app, s, c = ready(tmp_path)
    v2(c, words, allowed, mode)
    page = as_user(app, "own").get(f"{BASE}/alpha/data").text.replace("&#34;", '"').replace("&quot;", '"')
    assert text in page and 'action="/s/redwood-staging/project/alpha/data/run"' not in page


def test_no_stores_empty_state(tmp_path):
    app, s, c = ready(tmp_path)
    c.execute("UPDATE projects SET facts = '{\"stores\": []}' WHERE key = 'alpha'")
    c.commit()
    page = as_user(app, "own").get(f"{BASE}/alpha/data").text.replace("&#39;", "'")
    assert dataview.NO_STORES in page and 'data/plan"' not in page
