# tests/test_aiproj_dsplan.py
import json
from sentinel import ai, aiproj
from tests.aiproj_fixture import add_project
from tests.roles_fixture import make_roles_db
from tests.test_phase45 import llm

CAT = [{"id": "mysql.version", "store": "mysql", "kinds": ["*"], "title": "Server version", "why": ""},
       {"id": "magento.admins", "store": "mysql", "kinds": ["magento2"], "title": "Magento admins", "why": ""},
       {"id": "wordpress.admins", "store": "mysql", "kinds": ["wordpress"], "title": "WP admins", "why": ""},
       {"id": "redis.info", "store": "redis", "kinds": ["*"], "title": "Redis info", "why": ""}]


def _db(tmp_path, monkeypatch):
    monkeypatch.setattr(aiproj, "catalogue", lambda: CAT)
    s, c = make_roles_db(tmp_path, ai_url="http://llm:8080")
    add_project(c, 1, "alpha", facts={"kind": "magento2", "kinds": ["magento2"],
                                      "stores": [{"store": "mysql", "role": "db", "name": "magento"}]})
    return s, c


def test_allowed_checks_by_store_and_kind(monkeypatch):
    monkeypatch.setattr(aiproj, "catalogue", lambda: CAT)
    assert [r["id"] for r in aiproj.allowed_checks("magento2", ["magento2"], "mysql")] == ["mysql.version", "magento.admins"]


def test_dsplan_post_drops_ids_of_other_store_and_kind(tmp_path, monkeypatch):
    s, c = _db(tmp_path, monkeypatch)
    key = "dsplan:redwood-staging:alpha:mysql"
    ans = {"checks": ["redis.info", "wordpress.admins", "magento.admins", "mysql.version", "magento.admins"],
           "why": "Admins first."}
    ai.request(c, s, key, "test", force=True)
    ai.process_one(c, s, llm(json.dumps(ans)))
    n = ai.note(c, key)
    assert json.loads(n["structured"])["checks"] == ["magento.admins", "mysql.version"]
    assert "Magento admins" in n["text"] and "WP admins" not in n["text"]


def test_dsplan_all_dropped_is_an_error_and_store_missing_has_no_data(tmp_path, monkeypatch):
    s, c = _db(tmp_path, monkeypatch)
    key = "dsplan:redwood-staging:alpha:mysql"
    ai.request(c, s, key, "test", force=True)
    ai.process_one(c, s, llm(json.dumps({"checks": ["redis.info"], "why": "x"})))
    assert ai.note(c, key)["status"] == "error"
    assert aiproj.dsplan_prompt(c, s, "dsplan:redwood-staging:alpha:redis") is None


def test_dsplan_box_only_for_datastore_permission(tmp_path, monkeypatch):
    from tests.roles_fixture import as_user
    from sentinel.web import create_app
    s, c = _db(tmp_path, monkeypatch)
    app = create_app(s)
    assert "Suggest a plan" in as_user(app, "mm").get("/s/redwood-staging/project/alpha/data").text
    assert "Suggest a plan" not in as_user(app, "dd").get("/s/redwood-staging/project/alpha/data").text


def test_use_this_plan_form_carries_only_validated_ids(tmp_path, monkeypatch):
    from tests.roles_fixture import as_user
    from sentinel.web import create_app
    s, c = _db(tmp_path, monkeypatch)
    key = "dsplan:redwood-staging:alpha:mysql"
    ai.request(c, s, key, "test", force=True)
    ai.process_one(c, s, llm(json.dumps({"checks": ["magento.admins"], "why": "Admins."})))
    page = as_user(create_app(s), "mm").get("/s/redwood-staging/project/alpha/data").text
    assert "Use this plan" in page and 'name="checks" value="magento.admins"' in page
