"""The project tab bar (next6 plan 05): 15 tabs shown as 8 entries, children under a parent or under More."""
import re

import pytest

from sentinel import projecthub
from sentinel.projecthub import Hub, Tab
from tests.roles_fixture import make_roles_db, user
from tests.test_probe2_pages import client, project_url, rich  # noqa: F401  (rich is a fixture)


def _build(request, hub):
    return {}


def T(tid, label, order, perm="", parent="", badge=None):
    return Tab(tid, label, "box", order, perm=perm, build=_build, template="project/x.html", badge=badge,
               parent=parent)


REAL = [T("", "Overview", 0), T("map", "Map", 10), T("containers", "Containers", 20, badge=lambda hub: 3),
        T("logs", "Logs", 30, perm="logs", parent="containers"), T("sites", "Sites", 35),
        T("traffic", "Traffic", 40, parent="sites"), T("fix", "Fix", 50), T("vulns", "Vulnerabilities", 60),
        T("config", "Config", 70), T("data", "Data", 80, perm="logs", parent="config"),
        T("git", "Git", 90, parent="more", badge=lambda hub: "4"), T("actions", "Actions", 100, parent="more"),
        T("reports", "Reports", 110, parent="more"), T("history", "History", 120, parent="more"),
        T("people", "People", 140, parent="more")]


@pytest.fixture
def hubs(tmp_path, monkeypatch):
    """hub(name, tabs) -> a Hub of project alpha for one fixture user, with `tabs` as the only registered tabs.
    own = owner (every permission); vv = viewer of alpha (no `logs` permission)."""
    s, c = make_roles_db(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()

    def hub(name, tabs=REAL):
        monkeypatch.setattr(projecthub, "_TABS", {t.id: t for t in tabs})
        return Hub(c, s, user(c, name), srv, None, {"key": "alpha"})
    return hub


def ids(entries):
    return [e["id"] for e in entries]


def kids(entries):
    return {e["id"]: ids(e["children"]) for e in entries if e["children"]}


def on(entries):
    """ids of the active entries and of the active children, in bar order."""
    return [x["id"] for e in entries for x in [e, *e["children"]] if x["active"]]


EIGHT = ["", "map", "containers", "sites", "fix", "vulns", "config", "more"]
MORE5 = ["git", "actions", "reports", "history", "people"]


@pytest.mark.parametrize("who, active, want_ids, want_kids, want_on, more_label", [
    ("own", "", EIGHT, {"containers": ["logs"], "sites": ["traffic"], "config": ["data"], "more": MORE5},
     [""], "More"),
    ("own", "logs", EIGHT, {"containers": ["logs"], "sites": ["traffic"], "config": ["data"], "more": MORE5},
     ["containers", "logs"], "More"),
    ("own", "history", EIGHT, {"containers": ["logs"], "sites": ["traffic"], "config": ["data"], "more": MORE5},
     ["more", "history"], "More: History"),
    ("vv", "containers", EIGHT, {"sites": ["traffic"], "more": MORE5}, ["containers"], "More"),
    ("vv", "config", EIGHT, {"sites": ["traffic"], "more": MORE5}, ["config"], "More"),
])
def test_bar_table(hubs, who, active, want_ids, want_kids, want_on, more_label):
    bar = projecthub.bar(hubs(who), active)
    assert ids(bar) == want_ids
    assert kids(bar) == want_kids
    assert on(bar) == want_on
    assert bar[-1]["label"] == more_label and bar[-1]["url"] == "" and bar[-1]["icon"] == "more"
    assert set(bar[0]) == {"id", "label", "icon", "url", "active", "badge", "children"}
    assert bar[0]["url"] == "/s/redwood-staging/project/alpha"
    assert bar[2]["url"] == "/s/redwood-staging/project/alpha/containers"


def test_sub_of(hubs):
    h = hubs("own")
    assert projecthub.sub_of(projecthub.bar(h, "")) is None                  # Overview has no children
    assert projecthub.sub_of(projecthub.bar(h, "containers"))["id"] == "containers"
    assert projecthub.sub_of(projecthub.bar(h, "logs"))["id"] == "containers"   # a child is open: the parent's row
    assert projecthub.sub_of(projecthub.bar(h, "history")) is None           # More is a menu, not a sub-row
    assert projecthub.sub_of(projecthub.bar(hubs("vv"), "containers")) is None   # no visible child, no row


def test_a_visible_child_takes_the_place_of_a_hidden_parent(hubs):
    tabs = [T("", "Overview", 0), T("map", "Map", 10), T("zz-p", "Parent", 20, perm="logs"),
            T("zz-a", "First", 30, parent="zz-p"), T("zz-b", "Second", 31, parent="zz-p"), T("fix", "Fix", 50),
            T("zz-o", "Orphan", 5, parent="zz-none")]
    own = projecthub.bar(hubs("own", tabs), "zz-b")
    assert ids(own) == ["", "zz-o", "map", "zz-p", "fix"] and kids(own) == {"zz-p": ["zz-a", "zz-b"]}
    assert on(own) == ["zz-p", "zz-b"]
    vv = projecthub.bar(hubs("vv", tabs), "zz-b")                 # vv has no `logs`: zz-p is hidden
    assert ids(vv) == ["", "zz-o", "map", "zz-a", "fix"]          # zz-a sits in the slot of zz-p (order 20)
    assert kids(vv) == {"zz-a": ["zz-b"]} and on(vv) == ["zz-a", "zz-b"]
    assert projecthub.sub_of(vv)["id"] == "zz-a"
    assert "more" not in ids(vv)                                  # no child of More: no More entry


def test_no_more_entry_when_its_only_child_is_hidden(hubs):
    tabs = [T("", "Overview", 0), T("git", "Git", 90, perm="logs", parent="more")]
    assert ids(projecthub.bar(hubs("vv", tabs))) == [""]
    assert ids(projecthub.bar(hubs("own", tabs))) == ["", "more"]


@pytest.mark.parametrize("own_badge, child_badges, want", [
    (3, [None], 3),                    # nothing to add: the own badge unchanged (still an int)
    (3, ["1,200", None], "1,203"),
    (None, [2], "2"),
    ("7", [1, "2"], "10"),
    ("new", [2], "new"),               # a text badge stays as it is
    (None, ["", None], None),
    (0, [0], 0),
])
def test_badge_sum(hubs, own_badge, child_badges, want):
    tabs = [T("zz-p", "Parent", 20, badge=lambda hub: own_badge)]
    tabs += [T(f"zz-c{i}", f"C{i}", 30 + i, parent="zz-p", badge=lambda hub, b=b: b)
             for i, b in enumerate(child_badges)]
    assert projecthub.bar(hubs("own", tabs), "zz-p")[0]["badge"] == want


def test_real_badges_and_one_call_per_request(hubs):
    calls = []
    tabs = [T("", "Overview", 0), T("git", "Git", 90, parent="more", badge=lambda hub: calls.append(1) or "4")]
    h = hubs("own", tabs)
    bar = projecthub.bar(h, "")
    assert bar[-1]["badge"] == "4" and bar[-1]["children"][0]["badge"] == "4"   # the child's badge shows on More
    assert projecthub.badge_of(h, tabs[1]) == "4" and projecthub.bar(h, "git") and calls == [1]


# ---- the page (Task 3) ----
def nav(html):
    """The tab bar of a project page."""
    return html.split('data-test="hub-tabs"', 1)[1].split("</nav>", 1)[0]


def subrow(html):
    """The sub-row under the bar ("" when the page has none)."""
    return html.split('data-test="hub-sub"', 1)[1].split("</nav>", 1)[0] if 'data-test="hub-sub"' in html else ""


def hrefs(part, base):
    """Tab ids linked in a piece of HTML, in order ("" = the Overview)."""
    return re.findall(r'href="' + re.escape(base) + r'(?:/([a-z][a-z0-9-]*))?"', part)


def test_owner_sees_eight_entries(rich):
    app, s, c = rich
    base = project_url(c, "alpha")
    html = client(app, "own").get(base).text
    bar = nav(html)
    head, menu = bar.split("<details", 1)
    assert hrefs(head, base) == ["", "map", "containers", "sites", "fix", "vulns", "config"]
    assert hrefs(menu, base) == ["git", "actions", "reports", "history", "people"]
    assert '<details class="tab-more" data-test="hub-more">' in bar          # closed, not pinned
    summary = menu.split("<summary", 1)[1].split("</summary>", 1)[0]
    assert "More" in summary and "More:" not in summary and 'class="on"' not in summary
    assert re.search(rf'<a href="{base}" class="on" aria-current="page">', head)
    assert (bar + subrow(html)).count('aria-current="page"') == 1
    assert subrow(html) == "" and 'role="tablist"' not in bar
    assert f'data-hub-base="{base}"' in html                                  # app.js maps old #tab= links with it
    assert 'style="' not in html and "<script>" not in html and "onclick" not in bar


def test_sub_row_of_a_parent_and_of_its_child(rich):
    app, s, c = rich
    base = project_url(c, "alpha")
    own = client(app, "own")
    for parent, child in (("containers", "logs"), ("sites", "traffic"), ("config", "data")):
        page = own.get(f"{base}/{parent}").text
        assert hrefs(subrow(page), base) == [parent, child], parent
        assert re.search(rf'<a href="{base}/{parent}" class="on" aria-current="page">', nav(page)), parent
        assert re.search(rf'<a href="{base}/{parent}" class="on" aria-current="page">', subrow(page)), parent
        assert (nav(page) + subrow(page)).count('aria-current="page"') == 2, parent   # the bar and its own row
        page = own.get(f"{base}/{child}").text
        assert hrefs(subrow(page), base) == [parent, child], child
        assert re.search(rf'<a href="{base}/{parent}" class="on">', nav(page)), child      # parent marked, not current
        assert re.search(rf'<a href="{base}/{child}" class="on" aria-current="page">', subrow(page)), child
        assert (nav(page) + subrow(page)).count('aria-current="page"') == 1, child
    assert subrow(own.get(f"{base}/fix").text) == ""                          # a tab without children: no row


def test_more_is_open_on_one_of_its_children(rich):
    app, s, c = rich
    base = project_url(c, "alpha")
    page = client(app, "own").get(f"{base}/history").text
    bar = nav(page)
    assert '<details class="tab-more pin" data-test="hub-more" open>' in bar
    summary = bar.split("<summary", 1)[1].split("</summary>", 1)[0]
    assert summary.startswith(' class="on">') and "More: History" in summary
    assert re.search(rf'<a href="{base}/history" class="on" aria-current="page">', bar)
    assert bar.count('aria-current="page"') == 1 and subrow(page) == ""


@pytest.mark.parametrize("role, logs", [("own", True), ("dd", True), ("vv", False)])
def test_children_follow_the_role(rich, role, logs):
    """own = owner, dd = developer of alpha, vv = viewer of alpha (no `logs` permission: no Logs, no Data)."""
    app, s, c = rich
    base = project_url(c, "alpha")
    tc = client(app, role)
    page = tc.get(f"{base}/containers").text
    assert (f'href="{base}/logs"' in nav(page) + subrow(page)) is logs
    assert (subrow(page) != "") is logs
    cfg = tc.get(f"{base}/config").text
    assert (f'href="{base}/data"' in nav(cfg) + subrow(cfg)) is logs
    assert tc.get(f"{base}/logs").status_code == (200 if logs else 404)
    assert tc.get(f"{base}/data").status_code == (200 if logs else 404)
    over = nav(tc.get(base).text)
    assert f'href="{base}/logs"' not in over and f'href="{base}/data"' not in over   # children: only on the parent


def test_viewer_of_alpha_gets_no_bar_of_beta(rich):
    app, s, c = rich
    r = client(app, "vv").get(project_url(c, "beta"))
    assert r.status_code == 404 and 'data-test="hub-tabs"' not in r.text


def test_all_fifteen_tab_urls_still_answer_for_the_owner(rich):
    app, s, c = rich
    base = project_url(c, "alpha")
    own = client(app, "own")
    tabs = projecthub.ordered()
    assert len(tabs) == 15
    for t in tabs:
        r = own.get(base + (f"/{t.id}" if t.id else ""))
        assert r.status_code == 200, t.id
        url = re.escape(base + (f"/{t.id}" if t.id else ""))
        marks = re.findall(rf'<a href="{url}" class="on" aria-current="page">', nav(r.text) + subrow(r.text))
        # the open tab is marked once; a parent with a sub-row is marked in the bar and in its own row
        assert len(marks) == (2 if t.id in ("containers", "sites", "config") else 1), t.id
        assert (nav(r.text) + subrow(r.text)).count('aria-current="page"') == len(marks), t.id


# ---- the styles (Task 4) ----
def test_bar_styles():
    from pathlib import Path
    css = (Path(__file__).parent.parent / "sentinel" / "static" / "v2" / "project.css").read_text()
    assert re.search(r"\.tabs\.hub\s*{[^}]*flex-wrap: wrap;[^}]*overflow: visible;[^}]*position: relative;", css)
    assert re.search(r"\.tab-more-menu\s*{[^}]*position: absolute;", css)
    assert re.search(r"\.tab-more\.pin\[open\]\s*{[^}]*flex: 1 0 100%;", css)
    assert re.search(r"\.tab-more\.pin\[open\] > \.tab-more-menu\s*{[^}]*position: static;", css)
    assert re.search(r"\.tab-more > summary::-webkit-details-marker\s*{[^}]*display: none;", css)
    block = css.split("/* ---- the tab bar", 1)[1]
    assert "!important" not in block and "outline: none" not in block and "outline: 0" not in block


# ---- README (Task 10) ----
def test_readme_says_where_each_tab_is():
    from pathlib import Path
    from tests.test_docs_2_0 import MAIN_HEAD, section
    sec = " ".join(section(Path(__file__).resolve().parent.parent / "README.md", MAIN_HEAD).split())
    assert "eight entries: Overview, Map, Containers, Sites, Fix, Vulnerabilities, Config and More." in sec
    assert "Logs opens under Containers, Traffic under Sites and Data under Config" in sec
    assert "Git, Actions, Reports, History and People are under More" in sec
    by = {t.id: t for t in projecthub.ordered()}
    for t in by.values():                                         # the README names the real parent of every child
        if t.parent and t.parent != projecthub.MORE:
            assert f"{t.label} under {by[t.parent].label}" in sec.replace("opens under", "under"), t.id
    assert "start with one sentence that says what the page concludes" in sec
