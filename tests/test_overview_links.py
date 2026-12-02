import pytest

from sentinel import projectlinks
from tests.links_fixture import links_app, put_link
from tests.roles_fixture import as_user, make_client

URL = "/s/redwood-staging/project/alpha"
NOW = "2026-11-28T00:00:00+00:00"


def seed(c):
    put_link(c, owner="Ana Owner", jira_key="SLV2", env="staging", notes="Internal seed note",
             pair_server_id=2, pair_key="gamma")
    c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, branch, pr_url,"
              " updated_at) VALUES(1, 'alpha', 'pr_open', '[]', 'own', ?, 'sentinel/fix-1',"
              " 'https://github.com/redwood/alpha-shop/pull-requests/7', ?)", (NOW, NOW))
    c.commit()


@pytest.mark.parametrize("who,staff,pair_link", [("own", True, True), ("mm", True, False), ("dd", True, False),
                                                 ("vv", False, False)])
def test_overview_links_by_role(tmp_path, who, staff, pair_link):
    app, s, c = links_app(tmp_path)
    seed(c)
    if not staff:
        make_client(c, who)
    t = as_user(app, who).get(URL).text
    assert 'href="https://github.com/redwood/alpha-shop"' in t
    assert f'href="{projectlinks.jira_base()}/browse/SLV2"' in t
    assert 'href="https://github.com/redwood/alpha-shop/pull-requests/7"' in t and 'data-test="fix-pr"' in t
    assert ("Ana Owner" in t) is staff and ("Internal seed note" in t) is staff
    assert ('data-test="links-updated"' in t) is staff and ('data-test="links-pair"' in t) is staff
    assert ('href="/s/meridian/project/gamma"' in t) is pair_link
    if not staff:
        assert "meridian" not in t and "MERIDIAN corp" not in t


def test_no_links_empty_state(tmp_path):
    app, s, c = links_app(tmp_path)
    t = as_user(app, "dd").get("/s/redwood-staging/project/beta").text
    assert 'data-test="links"' in t and "No links yet" in t and 'data-test="fix-pr"' not in t
