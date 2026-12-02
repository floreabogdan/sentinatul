# tests/test_aiproj_cfgnote.py
import json
from sentinel import ai, aiproj
from tests.aiproj_fixture import add_project
from tests.roles_fixture import make_roles_db
from tests.test_phase45 import llm

ROWS = [{"rule": "php.memory_limit", "container": "alpha-php", "runtime": "php", "key": "memory_limit",
         "current": "128M", "recommended": "2G", "ok": False, "why": "Magento needs 2G", "severity": "high",
         "source": "https://experienceleague.adobe.com", "origin": "fpm"},
        {"rule": "php.opcache", "container": "alpha-php", "runtime": "php", "key": "opcache.enable",
         "current": "1", "recommended": "1", "ok": True, "why": "", "severity": "medium", "source": "", "origin": "fpm"}]


def _db(tmp_path, monkeypatch, rows=ROWS):
    s, c = make_roles_db(tmp_path, ai_url="http://llm:8080")
    add_project(c, 1, "alpha")
    monkeypatch.setattr(aiproj, "_hub", lambda conn, settings, srv, pkey: object())
    from sentinel import configrules
    keys = ("rule", "container", "runtime", "key", "current", "recommended", "severity", "why")
    failing = [{k: r[k] for k in keys} for r in rows if r["ok"] is False]      # plan 07 facts_for_ai shape
    monkeypatch.setattr(configrules, "facts_for_ai", lambda hub: {
        "kind": "magento2", "env": "", "counts": {"high": len(failing), "medium": 0, "low": 0, "unknown": 0, "env": 0},
        "failing": failing, "unknown": []})
    return s, c


def test_cfgnote_post_keeps_only_failing_rule_ids(tmp_path, monkeypatch):
    s, c = _db(tmp_path, monkeypatch)
    ans = {"summary": "Raise the memory limit first.",
           "items": [{"rule": "php.opcache", "note": "Turn it on."}, {"rule": "bogus.rule", "note": "x"},
                     {"rule": "php.memory_limit", "note": "Set it to 4G for 300 products. Indexing fails without it."},
                     {"rule": "php.memory_limit", "note": "again"}]}
    ai.request(c, s, "cfgnote:redwood-staging:alpha", "test", force=True)
    ai.process_one(c, s, llm(json.dumps(ans)))
    n = ai.note(c, "cfgnote:redwood-staging:alpha")
    st = json.loads(n["structured"])
    assert [i["rule"] for i in st["items"]] == ["php.memory_limit"]
    assert st["items"][0]["current"] == "128M" and st["items"][0]["recommended"] == "2G"
    assert "4G" not in n["text"] and "Indexing fails without it." in n["text"]
    assert "bogus" not in n["text"] and "opcache" not in n["text"]


def test_cfgnote_without_failing_rules_has_no_data(tmp_path, monkeypatch):
    s, c = _db(tmp_path, monkeypatch, rows=[ROWS[1]])
    assert aiproj.cfgnote_prompt(c, s, "cfgnote:redwood-staging:alpha") is None


def test_cfgnote_all_ids_unknown_is_an_error(tmp_path, monkeypatch):
    s, c = _db(tmp_path, monkeypatch)
    ai.request(c, s, "cfgnote:redwood-staging:alpha", "test", force=True)
    ai.process_one(c, s, llm(json.dumps({"summary": "x", "items": [{"rule": "nope", "note": "y"}]})))
    assert ai.note(c, "cfgnote:redwood-staging:alpha")["status"] == "error"


def test_cfgnote_uses_small_role(tmp_path, monkeypatch):
    assert ai.GENS["cfgnote"].role == "small" and ai.GENS["cfgnote"].words == 150


def test_cfgnote_box_on_config_tab_only_with_failing_rules(tmp_path, monkeypatch):
    from tests.roles_fixture import as_user, roles_app
    from sentinel import configrules
    app, s, c = roles_app(tmp_path, ai_url="http://llm:8080")
    add_project(c, 1, "alpha")
    tc = as_user(app, "mm")
    assert "What to fix first" not in tc.get("/s/redwood-staging/project/alpha/config").text
    monkeypatch.setattr(aiproj, "_hub", lambda conn, settings, srv, pkey: object())
    monkeypatch.setattr(configrules, "facts_for_ai", lambda hub: {"failing": [dict(ROWS[0])]})
    monkeypatch.setattr(configrules, "report", lambda hub: {"rows": [], "facts": {"at": "t"}, "env": "",
                                                            "kind": "magento2"})
    monkeypatch.setattr("sentinel.configtab.groups", lambda rows: [{"container": "alpha-php", "runtime": "php",
                        "rows": [], "snippet": "", "id": "cfg-snip-1"}])
    assert "What to fix first" in tc.get("/s/redwood-staging/project/alpha/config").text
