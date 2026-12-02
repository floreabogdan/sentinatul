import pytest

from sentinel import projectlinks as pl
from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of


def add(c, key="alpha", field="jira_key", value="SLV2", sid=1, token_id=5):
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id, created_at)"
              " VALUES(?, ?, ?, ?, 'Jira <b>search</b>', ?, '2026-11-28T00:00:00+00:00')", (sid, key, field, value, token_id))
    c.commit()
    return c.execute("SELECT max(id) FROM link_suggestions").fetchone()[0]


@pytest.mark.parametrize("who,status", [("own", 200), ("mm", 403), ("dd", 403), ("vv", 403)])
def test_links_page_roles(tmp_path, who, status):
    app, s, c = links_app(tmp_path)
    add(c)
    r = as_user(app, who).get("/admin/links")
    assert r.status_code == status
    if status == 200:
        assert "SLV2" in r.text and "Jira &lt;b&gt;search&lt;/b&gt;" in r.text and "<b>search</b>" not in r.text


def test_approve_many_and_reject_one(tmp_path):
    app, s, c = links_app(tmp_path)
    a = add(c)
    b = add(c, field="pair", value="meridian/gamma", token_id=pl.AUTO)
    x = add(c, key="beta", field="env", value="dev")
    tc = as_user(app, "own")
    token = csrf_of(tc.get("/admin/links").text)
    assert "auto" in tc.get("/admin/links").text
    r = tc.post("/admin/links/decide", data={"csrf": token, "ids": [a, b], "do": "approve"}, follow_redirects=False)
    assert r.status_code == 303
    link = pl.get(c, 1, "alpha")
    assert (link["jira_key"], link["pair"], link["updated_by"]) == ("SLV2", "meridian/gamma", "own")
    tc.post("/admin/links/decide", data={"csrf": token, "one": f"reject:{x}"})
    states = dict(c.execute("SELECT id, state FROM link_suggestions").fetchall())
    assert states == {a: "approved", b: "approved", x: "rejected"}
    assert pl.get(c, 1, "beta") is None
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'link %' ORDER BY id")]
    assert acts == ["link approved", "link approved", "link rejected"]


def test_approve_rechecks_pair(tmp_path):
    app, s, c = links_app(tmp_path)
    b = add(c, field="pair", value="meridian/gamma")
    c.execute("UPDATE projects SET gone_at = '2026-11-28T00:00:00+00:00' WHERE key = 'gamma'")
    c.commit()
    n, problems = pl.decide(c, [b], True, "own", "-")
    assert n == 0 and problems == ["redwood-staging/alpha pair: Pair must be <server>/<project> of a known project."]
    assert c.execute("SELECT state FROM link_suggestions WHERE id = ?", (b,)).fetchone()[0] == "pending"


def test_csrf_and_server_env(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert tc.post("/admin/links/server-env", data={"csrf": "x", "server_id": 1, "env": "production"}).status_code == 400
    token = csrf_of(tc.get("/admin/links").text)
    tc.post("/admin/links/server-env", data={"csrf": token, "server_id": 1, "env": "production"})
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == "production"
    with pytest.raises(ValueError):
        pl.set_server_env(c, 1, "prod", "own", "-")
