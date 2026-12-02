# tests/test_logs_tab.py
import datetime as dt
import json
from sentinel import db, logsview, reads, servers
from tests.roles_fixture import as_user, roles_app, user

BASE = "/s/redwood-staging/project"


def v2(c, words=("reads", "again"), allowed=("tail",), mode="root"):
    servers.record_status(c, servers.get(c, 1), status={"commands": list(words), "reads": list(allowed), "mode": mode})


def post(tc, key="alpha", cname="alpha-php", n=200, js=True):
    tok = tc.get(f"{BASE}/{key}/logs").text.split('name="csrf" value="')[1].split('"')[0]
    return tc.post(f"{BASE}/{key}/logs", data={"csrf": tok, "server_id": 1, "c": cname, "n": n},
                   headers={"Accept": "application/json"} if js else {}, follow_redirects=False)


def test_get_never_creates_and_post_queues(tmp_path):
    app, s, c = roles_app(tmp_path); v2(c)
    tc = as_user(app, "own")
    r = tc.get(f"{BASE}/alpha/logs?c=alpha-php&n=200")
    assert r.status_code == 200 and 'data-test="logs-refresh"' in r.text
    assert c.execute("SELECT COUNT(*) FROM reads").fetchone()[0] == 0
    rid = post(tc).json()["rid"]
    row = reads.get(c, 1, rid)
    assert row["params"] == {"container": "alpha-php", "lines": 200} and row["project_key"] == "alpha"
    assert tc.get(f"{BASE}/alpha/logs/data?rid={rid}").json()["state"] == "requested"


def test_finished_lines_render_escaped(tmp_path):
    app, s, c = roles_app(tmp_path); v2(c)
    tc = as_user(app, "own")
    rid = post(tc).json()["rid"]
    reads.pending(c, servers.get(c, 1))
    reads.finish(c, s, servers.get(c, 1), rid, {"ok": True, "data": {"driver": "json-file", "truncated": False,
                 "lines": [{"t": "2026-11-27T12:00:00Z", "s": "e", "m": "<script>alert(1)</script>"}]}})
    page = tc.get(f"{BASE}/alpha/logs?c=alpha-php&n=200").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script>alert" not in page
    assert 'class="ln err"' in page
    assert tc.get(f"{BASE}/alpha/logs/data?rid={rid}").json()["lines"][0]["s"] == "e"


def test_audit_once_per_five_minutes(tmp_path):
    app, s, c = roles_app(tmp_path)
    u, srv = user(c, "own"), servers.get(c, 1)
    assert logsview.audit_read(c, u, srv, "1.2.3.4", "alpha-php", 200) is True
    assert logsview.audit_read(c, u, srv, "1.2.3.4", "alpha-php", 500) is False
    assert logsview.audit_read(c, u, srv, "1.2.3.4", "beta-php", 200) is True
    c.execute("UPDATE audit SET ts = '2000-01-01T00:00:00+00:00' WHERE action = 'log read'")
    assert logsview.audit_read(c, u, srv, "1.2.3.4", "alpha-php", 200) is True


def test_no_js_post_redirects(tmp_path):
    app, s, c = roles_app(tmp_path); v2(c)
    r = post(as_user(app, "own"), js=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/project/alpha/logs?c=alpha-php&n=200")


import pytest


@pytest.mark.parametrize("who,alpha,beta", [("own", 200, 200), ("mm", 200, 200), ("dd", 200, 404),
                                            ("vv", 404, 404), ("dn", 404, 404), ("out", 404, 404)])
def test_logs_tab_roles(tmp_path, who, alpha, beta):
    app, s, c = roles_app(tmp_path); v2(c)
    tc = as_user(app, who)
    assert tc.get(f"{BASE}/alpha/logs").status_code == alpha
    assert tc.get(f"{BASE}/beta/logs").status_code == beta
    tabs = tc.get(f"{BASE}/alpha/containers").text         # next6 plan 05: Logs is a sub-tab of Containers
    assert (f'href="{BASE}/alpha/logs"' in tabs) is (alpha == 200)


def test_logs_cross_project_rid_and_container(tmp_path):
    app, s, c = roles_app(tmp_path); v2(c)
    own, dd = as_user(app, "own"), as_user(app, "dd")
    beta_rid = post(own, "beta", "beta-php").json()["rid"]
    assert post(dd, "alpha", "beta-php").status_code == 403            # container of another project
    assert dd.get(f"{BASE}/alpha/logs/data?rid={beta_rid}").status_code == 404
    assert dd.get(f"{BASE}/beta/logs/data?rid={beta_rid}").status_code == 404
    assert dd.get(f"{BASE}/alpha/logs/data?rid=../../x").status_code == 404
    tok = dd.get(f"{BASE}/alpha/logs").text.split('name="csrf" value="')[1].split('"')[0]
    assert dd.post(f"{BASE}/alpha/logs", data={"csrf": "bad", "server_id": 1, "c": "alpha-php", "n": 200}).status_code == 400  # check_csrf answers 400
    assert dd.post(f"{BASE}/alpha/logs", data={"csrf": tok, "server_id": 1, "c": "alpha-php", "n": 7}).status_code == 400


@pytest.mark.parametrize("words,allowed,mode,text", [
    (("pause",), (), "root", "reads"),                          # probe 1.9: names the feature word
    (("reads", "again"), (), "root", '"tail"'),
    (("reads", "again"), ("tail",), "user", "plain user")])
def test_logs_empty_states(tmp_path, words, allowed, mode, text):
    app, s, c = roles_app(tmp_path); v2(c, words, allowed, mode)
    page = as_user(app, "own").get(f"{BASE}/alpha/logs").text
    assert text in page and 'data-test="logs-refresh"' not in page


def test_logs_script_is_csp_safe():
    js = open("sentinel/static/v2/logs.js").read()
    assert "innerHTML" not in js and "eval(" not in js and "textContent" in js
