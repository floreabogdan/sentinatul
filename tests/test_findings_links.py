from tests.roles_fixture import as_user, roles_app


def _tid(c, name):
    return c.execute("SELECT id FROM targets WHERE name = ?", (name,)).fetchone()[0]


def test_findings_back_to_project_and_container(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get("/s/redwood-staging/findings?area=alpha&p=4").text
    assert '<a href="/s/redwood-staging/project/alpha">alpha</a>' in html                     # #13 eyebrow + crumb
    assert html.count('href="/s/redwood-staging/project/alpha"') >= 2
    t = tc.get(f"/s/redwood-staging/findings?target={_tid(c, 'alpha-php')}&p=4").text
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in t                # #16 pill label
