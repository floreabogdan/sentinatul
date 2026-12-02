"""Saved views (sentinel/views.py): which URLs can be saved, ownership of rename/delete/share, shared views reach
staff only, and a view disappears for someone who no longer sees its server."""
import re

import pytest

from sentinel import access, views
from tests.roles_fixture import as_user, make_client, make_roles_db, roles_app, user


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def test_clean_keeps_filters_only():
    assert views.clean("/s/meridian/findings?p=2&pkg=openssl&xsev=LOW&page=3&csrf=x") == \
        ("meridian", "findings", "p=2&pkg=openssl&xsev=LOW")
    assert views.clean("/urgent?kind=p1&xpkg=a&xpkg=b") == (None, "urgent", "kind=p1&xpkg=a&xpkg=b")
    assert views.clean("/s/meridian/threats?days=7&ip=1.2.3.4&scope=all") == ("meridian", "threats", "days=7&ip=1.2.3.4")
    for bad in ("https://evil.example/s/meridian/findings", "//evil/urgent", "/s/meridian/settings", "/admin/users",
                "/findings?p=1", "/s/meridian/vuln/CVE-1", "", "urgent"):
        assert views.clean(bad) is None, bad
    assert views.clean("/s/meridian/findings?Bad-Key=1&q=" + "x" * 200) == ("meridian", "findings", "")


def test_save_overwrite_and_server_check(rc):
    _, c = rc
    dd = user(c, "dd")
    vid = views.save(c, dd, "/s/redwood-staging/findings?p=1", "  My   P1 ")
    assert views.save(c, dd, "/s/redwood-staging/findings?p=2", "My P1") == vid       # same name: overwritten
    got = views.listing(c, dd)
    assert [(v["name"], v["url"]) for v in got] == [("My P1", "/s/redwood-staging/findings?p=2")]
    with pytest.raises(ValueError):
        views.save(c, dd, "/s/meridian/findings", "not mine")                             # dd is not on meridian
    with pytest.raises(ValueError):
        views.save(c, dd, "/s/redwood-staging/settings", "x")
    assert views.save(c, dd, "/urgent", "")                                          # default name: the page
    assert {v["name"] for v in views.listing(c, dd)} == {"My P1", "Urgent"}


def test_only_the_author_renames_or_deletes(rc):
    _, c = rc
    vid = views.save(c, user(c, "dd"), "/s/redwood-staging/findings", "dd view")
    mm = user(c, "mm")
    assert not views.rename(c, mm, vid, "taken") and not views.delete(c, mm, vid)
    assert not views.share(c, mm, vid, True)                             # only the author shares
    assert views.listing(c, mm) == []                                     # personal
    assert views.rename(c, user(c, "dd"), vid, "renamed") and views.listing(c, user(c, "dd"))[0]["name"] == "renamed"
    assert views.delete(c, user(c, "dd"), vid) and views.listing(c, user(c, "dd")) == []


def test_shared_views_reach_staff_who_see_the_server(rc):
    _, c = rc
    own = user(c, "own")
    v1 = views.save(c, own, "/s/redwood-staging/threats?days=7", "Attacks this week")
    v2 = views.save(c, own, "/s/meridian/findings?p=1", "MERIDIAN P1")
    assert views.share(c, own, v1, True) and views.share(c, own, v2, True)
    mm = views.listing(c, user(c, "mm"))
    assert [(v["name"], v["mine"], v["by"]) for v in mm] == [("Attacks this week", False, "own")]   # no meridian
    assert not views.rename(c, user(c, "mm"), v1, "x") and not views.delete(c, user(c, "mm"), v1)
    make_client(c, "vv")
    assert views.listing(c, user(c, "vv")) == []                          # a client never sees shared views
    make_client(c, "out")
    assert views.listing(c, user(c, "out")) == []


def test_any_staff_author_shares_a_client_never(rc):
    _, c = rc
    dd = user(c, "dd")
    vid = views.save(c, dd, "/s/redwood-staging/findings?p=1", "dd P1")
    assert views.share(c, dd, vid, True)
    assert [v["name"] for v in views.listing(c, user(c, "mm"))] == ["dd P1"]
    make_client(c, "vv")
    vv = user(c, "vv")
    own = views.save(c, vv, "/s/redwood-staging/findings?p=1", "vv P1")
    assert not views.share(c, vv, own, True) and [v["name"] for v in views.listing(c, vv)] == ["vv P1"]


def test_view_disappears_when_access_goes(rc):
    _, c = rc
    vv = user(c, "vv")
    views.save(c, vv, "/s/redwood-staging/findings?p=1", "mine")
    assert len(views.listing(c, vv)) == 1
    access.remove_member(c, vv["id"], 1)
    c.commit()
    assert views.listing(c, user(c, "vv")) == []
    assert views.for_space([{"server_id": 1}, {"server_id": None}], None) == [{"server_id": None}]


def test_pages_save_list_and_sidebar(tmp_path):
    app, _, c = roles_app(tmp_path)
    dd = as_user(app, "dd")
    page = dd.get("/s/redwood-staging/findings?p=2&pkg=pkg-a").text
    assert 'data-test="save-view"' in page
    tok = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = dd.post("/views/save", data={"csrf": tok, "url": "/s/redwood-staging/findings?p=2&pkg=pkg-a&page=2",
                                     "name": "pkg-a"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/redwood-staging/findings?p=2&pkg=pkg-a"
    side = dd.get("/s/redwood-staging/findings?p=2&pkg=pkg-a").text
    assert 'aria-label="Saved views"' in side and ">pkg-a</span>" in side
    assert 'aria-label="Saved views"' not in dd.get("/").text.split('class="main"')[0]   # Urgent views only at home
    assert "pkg-a" in dd.get("/").text and "pkg-a" in dd.get("/views").text          # Today card + manage page
    vid = c.execute("SELECT id FROM saved_views").fetchone()[0]
    mm = as_user(app, "mm")
    assert mm.post(f"/views/{vid}/delete", data={"csrf": re.search(r'name="csrf" value="([^"]+)"',
                   mm.get("/views").text).group(1)}, follow_redirects=False).status_code == 404
    assert dd.post(f"/views/{vid}/delete", data={"csrf": tok}, follow_redirects=False).status_code == 303
    assert c.execute("SELECT COUNT(*) FROM saved_views").fetchone()[0] == 0
