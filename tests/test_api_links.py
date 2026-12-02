from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import user


def tok(c, scopes=("links",)):
    apitokens._hits.clear()
    return {"Authorization": "Bearer " + apitokens.create(c, user(c, "own")["id"], "agent", list(scopes), 90)[1]}


def test_todo_shape(tmp_path):
    app, s, c = links_app(tmp_path)
    r = TestClient(app).get("/api/v1/links/todo", headers=tok(c))
    assert r.status_code == 200
    d = r.json()
    assert set(d) == {"generated_at", "projects"}
    by = {(p["server"], p["project"]): p for p in d["projects"]}
    a = by[("redwood-staging", "alpha")]
    assert set(a) == {"server", "project", "name", "path", "kind", "git_remote", "sites", "known", "missing", "hints"}
    assert a["git_remote"] == "github.com/redwood/alpha-shop" and a["sites"] == ["alpha.example.com"]
    assert a["missing"] == ["owner", "repo_url", "jira_key", "pair", "env"]
    assert a["hints"] == {"authors": ["Ana Secret-Author"], "pair_candidates": [
        {"server": "meridian", "project": "gamma", "why": "same git remote github.com/redwood/alpha-shop"}]}
    assert by[("redwood-staging", "beta")]["hints"]["pair_candidates"] == []


def test_todo_leaves_out_complete_and_archived(tmp_path):
    app, s, c = links_app(tmp_path)
    c.execute("INSERT INTO project_links(server_id, project_key, owner, repo_url, jira_key, pair_server_id, pair_key, env)"
              " VALUES(1, 'beta', 'Bob', 'https://github.com/redwood/beta', 'BET', 2, 'gamma', 'production')")
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    h = tok(c)
    keys = [p["project"] for p in TestClient(app).get("/api/v1/links/todo", headers=h).json()["projects"]]
    assert keys == ["alpha"]
    keys = [p["project"] for p in TestClient(app).get("/api/v1/links/todo?all=1", headers=h).json()["projects"]]
    assert keys == ["alpha", "beta"]


def test_todo_needs_links_scope(tmp_path):
    app, s, c = links_app(tmp_path)
    assert TestClient(app).get("/api/v1/links/todo", headers=tok(c, ("fix",))).status_code == 403


def post(app, h, items):
    return TestClient(app).post("/api/v1/links/suggest", headers=h, json={"suggestions": items})


def rows(c):
    return [tuple(r) for r in c.execute("SELECT project_key, field, value, state FROM link_suggestions ORDER BY id")]


def test_suggest_ok_and_ignored(tmp_path):
    app, s, c = links_app(tmp_path)
    h = tok(c)
    c.execute("INSERT INTO project_links(server_id, project_key, env) VALUES(1, 'alpha', 'staging')")
    c.commit()
    item = {"server": "redwood-staging", "project": "alpha", "field": "jira_key", "value": "SLV2", "evidence": "Jira search"}
    r = post(app, h, [item, dict(item), {**item, "field": "env", "value": "staging"}])
    assert r.status_code == 200 and r.json() == {"accepted": 1, "ignored": 2, "errors": []}
    assert post(app, h, [item]).json()["ignored"] == 1                       # already pending
    assert rows(c) == [("alpha", "jira_key", "SLV2", "pending")]
    a = c.execute("SELECT username, action FROM audit WHERE action = 'link suggested' ORDER BY id").fetchall()
    assert [tuple(x) for x in a] == [("api:agent", "link suggested")] * 2


def test_suggest_hostile(tmp_path):
    app, s, c = links_app(tmp_path)
    h = tok(c)
    base = {"server": "redwood-staging", "project": "alpha"}
    items = ["nope", {**base, "field": "repo_url", "value": "javascript:alert(1)"},
             {**base, "field": "owner", "value": "<script>x</script>"},
             {**base, "field": "notes", "value": "n" * 10000},
             {**base, "field": "pair", "value": "meridian/unknown"},
             {**base, "field": "pair", "value": "redwood-staging/alpha"},
             {**base, "field": "env", "value": ["production"]},
             {"server": "meridian", "project": "../../etc", "field": "env", "value": "dev"},
             {"server": 1, "project": "alpha", "field": "env", "value": "dev"},
             {**base, "field": "owner", "value": "Ana", "evidence": "e" * 301},
             {**base, "field": "token_hash", "value": "x"}]
    r = post(app, h, items)
    assert r.status_code == 200
    d = r.json()
    assert d["accepted"] == 0 and [e["index"] for e in d["errors"]] == list(range(len(items)))
    assert d["errors"][0]["error"] == "Not an object."
    assert d["errors"][5]["error"] == "A project cannot pair with itself."
    assert rows(c) == []
    assert post(app, h, [base] * 501).status_code == 400 and rows(c) == []
    assert TestClient(app).post("/api/v1/links/suggest", headers=h, content=b"{not json").status_code == 400
    assert TestClient(app).post("/api/v1/links/suggest", headers=h, json=[1]).status_code == 400
