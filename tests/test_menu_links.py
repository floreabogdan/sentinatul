from sentinel import nav
from tests.roles_fixture import as_user
from tests.seed_rich import rich_app

S = "/s/redwood-staging"


def test_list_parent():
    assert nav.list_parent("/fixed") == "/findings"
    assert nav.list_parent("/host/exposure?x=1") == "/host"
    assert nav.list_parent("/host/exposure/site/a.example.com") is None
    assert nav.list_parent("/findings") is None


def test_menu_reaches_every_list(tmp_path):
    app, s, c = rich_app(tmp_path)
    own = as_user(app, "own").get(f"{S}/").text
    for path in ("/fixed", "/accepted", "/actions", "/triage", "/report", "/host/exposure"):
        assert f'href="{S}{path}"' in own, path
    vv = as_user(app, "vv").get(f"{S}/").text
    assert f'href="{S}/host/exposure"' not in vv                         # Watch items need host_view


def test_parent_crumbs(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    assert f'<a href="{S}/findings">Vulnerabilities</a><b>' in tc.get(f"{S}/fixed").text
    assert f'<a href="{S}/timeline">Activity</a><b>' in tc.get(f"{S}/actions").text
    assert f'<a href="{S}/host">Hardening</a><b>' in tc.get(f"{S}/host/exposure").text
    assert f'<a href="{S}/">Overview</a><b>' in tc.get(f"{S}/report").text


def test_timeline_links_always_there(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "vv").get(f"{S}/timeline").text
    assert f'href="{S}/triage"' in html and f'href="{S}/fixed"' in html                # #55
