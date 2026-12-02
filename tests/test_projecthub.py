import pytest

from sentinel import projecthub
from sentinel.projecthub import Hub, Tab


def _build(request, hub):
    return {}


def test_register_get_order():
    a = Tab("zz-b", "B", "box", 900, build=_build, template="project/x.html")
    b = Tab("zz-a", "A", "box", 900, build=_build, template="project/x.html")
    try:
        projecthub.register_tab(a)
        projecthub.register_tab(b)
        assert projecthub.get("zz-a") is b and projecthub.get("nope") is None
        ids = [t.id for t in projecthub.ordered()]
        assert ids.index("zz-a") < ids.index("zz-b")
        with pytest.raises(ValueError, match="already registered"):
            projecthub.register_tab(a)
    finally:
        projecthub._TABS.pop("zz-a", None)
        projecthub._TABS.pop("zz-b", None)


@pytest.mark.parametrize("bad", [
    Tab("Bad", "x", "box", 1, build=_build, template="t.html"),
    Tab("a/b", "x", "box", 1, build=_build, template="t.html"),
    Tab("container", "x", "box", 1, build=_build, template="t.html"),
    Tab("zz-c", "x", "box", 1, template="t.html"),
    Tab("zz-d", "x", "box", 1, build=_build),
])
def test_register_rejects(bad):
    with pytest.raises(ValueError):
        projecthub.register_tab(bad)
    assert projecthub.get(bad.id) is None or bad.id == ""


def test_visible_and_memo(tmp_path):
    from tests.roles_fixture import make_roles_db, user
    s, c = make_roles_db(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    t = Tab("zz-host", "H", "host", 950, perm="host_view", build=_build, template="project/x.html")
    projecthub.register_tab(t)
    try:
        own = Hub(c, s, user(c, "own"), srv, None, {"key": "alpha"})
        dev = Hub(c, s, user(c, "vv"), srv, None, {"key": "alpha"})   # dd has host_view in the fixture
        assert t in projecthub.visible(own) and t not in projecthub.visible(dev)
        calls = []
        assert projecthub.memo(own, "x", lambda: calls.append(1) or 5) == 5
        assert projecthub.memo(own, "x", lambda: calls.append(1) or 6) == 5 and calls == [1]
    finally:
        projecthub._TABS.pop("zz-host", None)


# ---- next6 plan 05: parents ----
PARENTS = {"logs": "containers", "traffic": "sites", "data": "config", "git": "more", "actions": "more",
           "reports": "more", "history": "more", "people": "more"}
MAIN = ["", "map", "containers", "sites", "fix", "vulns", "config"]


def test_fifteen_tabs_seven_main_and_eight_children():
    import sentinel.web  # noqa: F401  (importing the app registers every tab)
    tabs = projecthub.ordered()
    assert len(tabs) == 15
    assert {t.id: t.parent for t in tabs if t.parent} == PARENTS
    assert [t.id for t in tabs if not t.parent] == MAIN
    assert projecthub.get("sites").order == 35
    assert projecthub.MORE == "more" and projecthub.RESERVED == ("container", "more")


@pytest.mark.parametrize("bad, msg", [
    (Tab("zz-e", "x", "box", 1, build=_build, template="t.html", parent="Bad Parent"), "bad tab parent"),
    (Tab("zz-f", "x", "box", 1, build=_build, template="t.html", parent="zz-f"), "its own parent"),
    (Tab("more", "x", "box", 1, build=_build, template="t.html"), "reserved tab id"),
])
def test_register_rejects_a_bad_parent(bad, msg):
    with pytest.raises(ValueError, match=msg):
        projecthub.register_tab(bad)
    assert projecthub.get(bad.id) is None


def test_tabs_nest_one_level_only():
    def tab(tid, parent=""):
        return Tab(tid, tid, "box", 900, build=_build, template="project/x.html", parent=parent)
    try:
        projecthub.register_tab(tab("zz-p"))
        projecthub.register_tab(tab("zz-k", "zz-p"))
        with pytest.raises(ValueError, match="one level only"):       # the parent is itself a child
            projecthub.register_tab(tab("zz-g", "zz-k"))
        projecthub.register_tab(tab("zz-k2", "zz-q"))                  # the parent may be registered later
        with pytest.raises(ValueError, match="one level only"):       # ... but then it cannot have a parent
            projecthub.register_tab(tab("zz-q", "zz-p"))
        projecthub.register_tab(tab("zz-q"))
        assert projecthub.get("zz-g") is None and projecthub.get("zz-q").parent == ""
    finally:
        for tid in ("zz-p", "zz-k", "zz-g", "zz-k2", "zz-q"):
            projecthub._TABS.pop(tid, None)
