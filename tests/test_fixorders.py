import pytest

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import links_app, links_db, put_link
from tests.roles_fixture import as_user, user

NOW = "2026-11-28T00:00:00+00:00"


def order(c, key="alpha", sid=1, state="open"):
    cur = c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, updated_at)"
                    " VALUES(?, ?, ?, '[]', 'own', ?, ?)", (sid, key, state, NOW, NOW))
    c.commit()
    return cur.lastrowid


@pytest.mark.parametrize("who,want", [("own", True), ("mm", True), ("dd", True), ("dn", False), ("vv", False),
                                      ("vs", False), ("out", False)])
def test_who_may_order(tmp_path, who, want):
    s, c = links_db(tmp_path)
    assert fixorders.may_order(c, user(c, who), servers.get(c, 1), "alpha") is want


def test_developer_only_for_assigned_projects(tmp_path):
    s, c = links_db(tmp_path)
    assert fixorders.may_order(c, user(c, "dd"), servers.get(c, 1), "beta") is False
    assert fixorders.may_order(c, user(c, "mm"), servers.get(c, 1), "beta") is True


def test_archived_server_never_orders(tmp_path):
    s, c = links_db(tmp_path)
    c.execute("UPDATE servers SET archived_at = ? WHERE id = 1", (NOW,))
    c.commit()
    assert fixorders.may_order(c, user(c, "own"), servers.get(c, 1), "alpha") is False


def test_latest_and_view(tmp_path):
    s, c = links_db(tmp_path)
    srv = servers.get(c, 1)
    assert fixorders.view(c, user(c, "dd"), srv, "alpha", None) == {"order": None, "may": True, "repo": False}
    order(c, state="closed")
    b = order(c)
    order(c, key="gamma", sid=2)
    put_link(c)
    links = pl.view(c, user(c, "dd"), srv, "alpha")
    v = fixorders.view(c, user(c, "dd"), srv, "alpha", links)
    assert v["order"]["id"] == b and v["may"] is True and v["repo"] is True
    assert fixorders.latest(c, 1, "beta") is None
    assert fixorders.STATES == ("open", "claimed", "pr_open", "merged", "closed")
    assert fixorders.LIVE == ("open", "claimed", "pr_open")


def test_pair_open_only_when_the_pair_opens(tmp_path):
    s, c = links_db(tmp_path)
    put_link(c, pair_server_id=2, pair_key="gamma")
    srv = servers.get(c, 1)
    assert pl.view(c, user(c, "own"), srv, "alpha")["pair_open"] is True
    assert pl.view(c, user(c, "mm"), srv, "alpha")["pair_open"] is False       # not a member of meridian
    assert pl.view(c, user(c, "own"), srv, "beta") is None


def test_project_page_never_writes_into_the_snapshot(tmp_path):
    app, s, c = links_app(tmp_path)
    put_link(c, owner="Ana Owner")
    for who in ("own", "mm", "dd", "vv"):
        assert as_user(app, who).get("/s/redwood-staging/project/alpha").status_code == 200, who
    assert insights.snapshot(c, 1).areas_by_key["alpha"].get("links") is None
