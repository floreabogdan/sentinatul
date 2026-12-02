# tests/test_intel_admin.py
import json

from sentinel import db, trafficdict
from tests.roles_fixture import as_user, roles_app
from tests.test_sentinel import csrf

PAGE = "/admin/intel"

def _post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)

def test_owner_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert as_user(app, "own").get(PAGE).status_code == 200
    for name in ("mm", "dd", "vv", "vs", "out"):
        tc = as_user(app, name)                     # one login per user (a second one would ask the OTP again)
        assert tc.get(PAGE).status_code == 403, name
        assert _post(tc, PAGE + "/patterns", ids="1", action="approve").status_code == 403, name

def test_bulk_approve_and_reject_audited(tmp_path):
    app, s, c = roles_app(tmp_path)
    ids = [trafficdict.propose(c, "path", f"/x{i}.php", "scanner", "t", "ai-label") for i in range(3)]
    c.commit()
    own = as_user(app, "own")
    page = own.get(PAGE).text
    assert "/x0.php" in page and 'name="ids"' in page
    v0 = trafficdict.version(c)
    r = own.post(PAGE + "/patterns", data={"csrf": csrf(page), "ids": [str(i) for i in ids[:2]], "action": "approve"},
                 follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("#review")
    states = dict(c.execute("SELECT value, state FROM traffic_patterns WHERE source = 'ai-label'").fetchall())
    assert states == {"/x0.php": "approved", "/x1.php": "approved", "/x2.php": "proposed"}
    assert trafficdict.version(c) == v0 + 1
    a = c.execute("SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert a["action"] == "Intel patterns approved" and a["detail"].startswith("2 rows")
    _post(own, PAGE + "/patterns", ids=str(ids[2]), action="reject")
    assert c.execute("SELECT state FROM traffic_patterns WHERE id = ?", (ids[2],)).fetchone()[0] == "rejected"

def test_post_needs_csrf_and_limits(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    assert own.post(PAGE + "/patterns", data={"ids": "1", "action": "approve"}).status_code in (400, 403)
    r = _post(own, PAGE + "/patterns", ids=[str(i) for i in range(501)], action="approve")
    assert r.status_code == 400
    assert _post(own, PAGE + "/patterns", ids="1", action="delete").status_code == 400

def test_ioc_approval_uses_only_kv_items(tmp_path):
    app, s, c = roles_app(tmp_path)
    aid = c.execute("INSERT INTO intel_articles(source, url, title, body, fetched_at) "
                    "VALUES('sansec', 'https://sansec.io/research/z', '<b>Skim</b>', 'x', ?)", (db.now(),)).lastrowid
    db.kv_set(c, f"article_ai:{aid}", json.dumps({"applies": "yes", "summary": "s", "families": [], "patterns": [],
                                                 "iocs": [{"kind": "domain", "value": "cdn-stat-01.example.ro"}]}))
    c.commit()
    own = as_user(app, "own")
    page = own.get(PAGE).text
    assert "&lt;b&gt;Skim&lt;/b&gt;" in page and "cdn-stat-01.example.ro" in page
    _post(own, PAGE + "/iocs", aid=str(aid), picks=["domain|cdn-stat-01.example.ro", "domain|forged.example.ro"],
          action="approve")
    rows = c.execute("SELECT source, kind, value, threat FROM intel_iocs").fetchall()
    assert [tuple(r) for r in rows] == [("article", "domain", "cdn-stat-01.example.ro", f"article:{aid}")]
    assert json.loads(db.kv_get(c, f"article_ai:{aid}"))["iocs"][0]["state"] == "approved"
    assert _post(own, PAGE + "/iocs", aid="999", picks="domain|x.example.ro", action="approve").status_code == 404

def test_filters_never_reach_sql(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    trafficdict.propose(c, "path", "/y.php", "scanner", "t", "ai-label")
    c.commit()
    r = own.get(PAGE, params={"state": "x' OR 1=1 --", "source": "'; DROP TABLE kv; --", "family": "<script>"})
    assert r.status_code == 200 and "<script>" not in r.text and "/y.php" in r.text    # fell back to "proposed"
    assert c.execute("SELECT name FROM sqlite_master WHERE name = 'kv'").fetchone() is not None

def test_menu_item_for_owner_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert 'href="/admin/intel"' in as_user(app, "own").get("/admin/status").text
    assert 'href="/admin/intel"' not in as_user(app, "mm").get("/admin/users").text
