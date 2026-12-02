from sentinel import projecthub
from tests.roles_fixture import as_user, roles_app

PAGE = "/s/redwood-staging/project/alpha/container/alpha-php"


def test_container_page_roles(tmp_path):
    app, _, _ = roles_app(tmp_path)
    tcs = {who: as_user(app, who) for who in ("own", "mm", "dd", "vv")}     # one login per user
    for who in ("own", "mm", "dd", "vv"):
        r = tcs[who].get(PAGE)
        assert r.status_code == 200, who
        assert "<b>alpha-php</b>" in r.text
        assert 'href="/s/redwood-staging/project/alpha/containers"' in r.text          # crumb Containers
    assert tcs["vv"].get("/s/redwood-staging/project/beta/container/beta-php").status_code == 404
    assert tcs["own"].get("/s/redwood-staging/project/alpha/container/beta-php").status_code == 404
    assert tcs["own"].get("/s/redwood-staging/project/alpha/container/nope").status_code == 404


def test_containers_tab_names_open_the_page(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/project/alpha/containers").text
    assert f'<a href="{PAGE}">alpha-php</a>' in html
    assert f'data-href="{PAGE}"' in html


def test_parts_registry(tmp_path):
    part = projecthub.Part("zz-part", "Zz", 5, "project/_test_part.html", lambda r, h, c: {"n": 1})
    projecthub.register_part(part)
    try:
        hub = projecthub.Hub(None, None, None, None, None, {"key": "alpha"}, None, None)
        assert part in projecthub.parts(hub)
        try:
            projecthub.register_part(part)
            raise AssertionError("duplicate id accepted")
        except ValueError:
            pass
    finally:
        projecthub._PARTS.pop("zz-part", None)
