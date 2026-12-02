# Next six — Project tabs 15 → 8 and the verdict line (plan 05) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The project page shows 8 entries in its bar instead of 15 (the other 7 tabs move under a parent or under
"More", no URL changes), and four pages start with one plain sentence that says what the page concludes.

**Architecture:** `projecthub.Tab` gains `parent`; a new pure function `projecthub.bar(hub, active)` turns the
registered tabs the user may see into the bar structure (main entries, children, badges, active marks) and
`project/_base.html` renders it: one `<nav>` for the bar, a `<details>` for "More", a second `<nav>` for sub-tabs.
The verdict sentences are pure functions in `sentinel/verdict.py` that take plain values (numbers, words, booleans);
each route passes values it already loaded and the partial `_verdict.html` prints the sentence.

**Tech Stack:** Python 3.12, FastAPI, Jinja2, SQLite, pytest. No new dependency, no JavaScript.

**Spec:** `docs/superpowers/specs/2026-11-30-next-six-design.md` §1 (rules), §6 (this plan), §8 (contracts).
Intent: `docs/audits/2026-11-30-ui-review.md` lines 132–145. Base commit `bb48e76`, branch `next6`.

### Consumes from earlier plans

| Name | Defining plan | What this plan does with it |
|---|---|---|
| `sentinel/verdict.py` with `site(...)`, `TONES`, `_RANK`, `MAX_FACTS`, `NOTHING`, `_n(n: int, word: str) -> str`, `_join(parts: list[str]) -> str`, `_verdict(facts: list[tuple[str, str]]) -> dict` | 04 | Task 5 appends `ip`; Tasks 7–9 append `project`, `check`/`_day`, `days_since`/`vuln`. If the file is missing (plan 04 skipped) Task 5 creates it with the helpers. |
| `sentinel/templates/_verdict.html` (reads the template variable `verdict`, prints `<p class="vline vline-<tone>" data-test="verdict">`) | 04 | Included on four pages. If missing, Task 5 creates it. |
| CSS `.vline`, `.vline-bad`, `.vline-warn`, `.vline-ok`, `.vline-info` at the end of `sentinel/static/v2/app.css` | 04 | Used as it is. If missing, Task 5 appends it. |

Nothing else of plans 01–04 is used. Plan 04 changes `links.site` and the Sites tab content; this plan does not
touch either.

### Produces for later plans

| Name | Exact form | Used by |
|---|---|---|
| `projecthub.Tab.parent` | `parent: str = ""` (keyword field, last in the dataclass); `""` = a main entry, `"more"` = under More, else the id of a main tab | — |
| `projecthub.MORE` | `"more"`; also in `projecthub.RESERVED` | — |
| `projecthub.bar` | `bar(hub: Hub, active: str = "") -> list[dict]`, entry keys `id, label, icon, url, active, badge, children` (Task 2) | — |
| `projecthub.badge_of` | `badge_of(hub: Hub, tab: Tab)` — one tab's badge, memoized per request (Task 2) | — |
| `projecthub.sub_of` | `sub_of(entries: list[dict]) -> dict \| None` — the entry whose sub-row is shown (Task 2) | — |
| Template variables of every project tab | `bar` (the list above) and `sub` (the entry whose sub-row is shown, or `None`); `tabs` stays | — |
| `verdict.ip`, `verdict.project`, `verdict.check` | signatures in Tasks 5, 7, 8 | — |
| `verdict._day`, `verdict.days_since` | `_day(value) -> datetime.date \| None` (Task 8); `days_since(value, today: datetime.date \| None = None) -> int \| None` (Task 9) | — |
| `verdict.vuln` | signature in Task 9. **Not in the design**: added by ruling of the lead (the check page has no age and no fix version; the vulnerability page has both) | — |
| `verdict_lines` | the name of `sentinel.verdict` inside `sentinel/web.py` (`from . import verdict as verdict_lines`, Task 6; Tasks 8, 9 use it) | — |

## Global Constraints

- R1. No new Python dependency (`requirements.txt` unchanged). No JS library. This plan adds no JavaScript at all.
- R2. Nothing changes in `probe/`, `PROBE_VERSION` or what a probe may do.
- R3. CSP `script-src 'self'; style-src 'self'`: no inline `<script>`, no `style=""`, no `on*=` attribute
  (`tests/test_style.py`). Icons only from `sentinel/static/v2/icons.svg`.
- R4. Every page works without JavaScript. The "More" menu is a `<details>` element: the browser opens it on click,
  Enter or Space.
- R7. A user sees only what `sentinel/access.py` lets him see. Rule S14: a non-staff user (`auth.is_staff(user)`
  false) never sees owner / pair / updated_by fields. A verdict sentence never holds a fact the user's role may not
  see.
- R10. UI text: English, short plain sentences, the same words as the neighbouring pages.
- R11. Shared files get ADDED lines only: `sentinel/db.py`, `sentinel/web.py`, `sentinel/watch.py`,
  `sentinel/menu.py`, `sentinel/access.py`, `sentinel/links.py`, `tests/seed_rich.py`, `tests/test_links_crawl.py`,
  `README.md`. In `sentinel/web.py` this plan adds only: the import line `from . import verdict as verdict_lines`,
  and in `ip_page`, `check_page` and `vuln` the lines that compute `vline` before the `return render(...)` plus one
  keyword line `verdict=vline,` inside that call. No existing line of `sentinel/web.py` changes. In `README.md`:
  six added lines (Task 10).
- R12. The suite stays green and Sentinel stays deployable after every task.
- No URL, permission or template of a tab changes. All 15 tab routes answer exactly as before; only the bar differs.
- No new table, no new column, no new route, no new setting.
- Verdict wording rule (§6.2): at most three facts, the worst first, numbers as digits, ends with a full stop.
- Tests: run ONLY the file or function a step names, with
  `.venv/bin/python -m pytest <target> -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  from `/home/alix/web/sentinel`. Never run the whole suite (about 105 minutes).
- One commit per task, message `feat(tabs-verdict): <what>`. Do not push, do not deploy.
- Earlier plans move line numbers: every edit is anchored to a NAME; a line number is a hint "at commit bb48e76".
- When a helper named here does not match the file (renamed, different return), keep the assertions and adapt the
  call. Never weaken an assertion.
- The screenshots and the presentation are not updated by this plan.

## Review Focus

1. **A verdict that tells a role more than its page does.** A viewer, a client (not staff, S14) or a viewer of one
   project must read the same sentence as the owner where the facts are the same, and never a count that includes
   targets, people or projects outside his scope. Pinned by `test_project_takes_only_numbers` and
   `test_project_line_on_the_overview_only_and_the_same_for_a_client` (Task 7),
   `test_vuln_page_line_counts_only_the_users_targets` (Task 9), `test_ip_page_line_and_roles` and
   `test_check_page_not_for_a_user_without_the_host_pages` (Tasks 6, 8).
2. **A hidden parent with a visible child, or a child the role may not open.** The child takes the parent's slot,
   a hidden child is never linked, and its URL still answers 404 for that role. Pinned by
   `test_a_visible_child_takes_the_place_of_a_hidden_parent`, `test_no_more_entry_when_its_only_child_is_hidden`
   (Task 2) and `test_children_follow_the_role` (Task 3).
3. **The More menu without JavaScript and with the keyboard.** It must be a real `<details>`/`<summary>` (no
   `onclick`, no `role="tablist"`), closed on the Overview, open and labelled "More: <child>" on its children, and
   no focus ring removed. Pinned by `test_owner_sees_eight_entries`, `test_more_is_open_on_one_of_its_children`
   (Task 3), `test_bar_styles` (Task 4); the look and the keys by Alix in Task 11 Steps 3–4.
4. **A badge sum over mixed badges.** `3` + `"1,200"` must give `"1,203"`, a text badge ("new") must stay text, `0`
   and `""` must not show a stray number, and a badge must be computed once per request. Pinned by
   `test_badge_sum` and `test_real_badges_and_one_call_per_request` (Task 2).
5. **Hostile or odd input reaching a sentence.** A fix version from the scanner such as `<b>9.9`, an address such as
   `%3Cscript%3E` or `999.1.1.1`, an unknown list kind, a mute date that is not a date, and an address Sentinel never
   blocks (private or documentation ranges: `actions.protected`) must give an escaped sentence, a 404, an ignored
   fact, or "never blocked (protected)". Pinned by `test_vuln_page_escapes_the_fix_version` (Task 9),
   `test_ip_page_hostile_address`, `test_ip_page_line_and_roles` (Task 6), the hostile rows of `test_ip_sentences`
   (Task 5) and `test_check_sentences` (Task 8).

---

## Task list

1. `Tab.parent`, the reserved id `more`, the eight children and the new place of Sites
2. `projecthub.bar(hub, active)` — the structure of the bar
3. The bar, the sub-row and the More menu in `project/_base.html`
4. CSS of the bar in `sentinel/static/v2/project.css`
5. `sentinel/verdict.py`, `_verdict.html`, the `.vline` CSS (create or extend) and `verdict.ip`
6. The verdict line on the IP page
7. `verdict.project` and the line on the project Overview
8. `verdict.check` and the line on the check page
9. `verdict.vuln` and the line on the vulnerability page
10. README: the bar in words
11. MANUAL (Alix): look at the bar on a wide screen, on a phone and with the keyboard
12. Guard tests

---

## Task 1: `Tab.parent`, the reserved id `more`, the eight children and the new place of Sites

After this task the 15 tabs know their parent. The bar on the page does not change yet (the template still lists
every tab), only the Sites tab moves between Containers and Fix.

**Files:**
- Modify: `sentinel/projecthub.py` (class `Tab`, `RESERVED`, `register_tab`)
- Modify: `sentinel/routes/project.py` (the block under `# ---- project tabs ----`, near line 186 at commit bb48e76)
- Modify: `sentinel/projreports.py` (the `TAB = projecthub.Tab(id="reports", …)` statement, near line 472)
- Modify: `sentinel/projectactions.py` (the `TAB = projecthub.Tab(id="actions", …)` statement, last line of the file)
- Test: `tests/test_projecthub.py`

**Interfaces:**
- Consumes: nothing from other plans.
- Produces: `Tab.parent: str = ""`; `projecthub.MORE = "more"`; `projecthub.RESERVED = ("container", MORE)`;
  `register_tab` raises `ValueError` with the texts `bad tab parent`, `tab is its own parent`,
  `tabs nest one level only`.

- [ ] **Step 1: Write the failing tests.** Append at the END of `tests/test_projecthub.py`:

```python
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
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_projecthub.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: an error at collection, `TypeError: Tab.__init__() got an unexpected keyword argument 'parent'`.

- [ ] **Step 3: Add the field and the checks in `sentinel/projecthub.py`.**

  a) In `class Tab`, after the line `    badge: Callable = None     # badge(hub) -> str | None, shown next to the label`
  add this line (it must be the LAST field, so every existing positional call keeps working):

```python
    parent: str = ""           # "" = an entry of the bar; "more" = under More; else the id of a main tab (one level)
```

  b) Replace the line `RESERVED = ("container",)                          # /project/{key}/container/{name} is the container page`
  with these two lines:

```python
MORE = "more"                                      # the last entry of the bar: a menu, not a tab with a page
RESERVED = ("container", MORE)                     # /project/{key}/container/{name} is the container page
```

  c) In `def register_tab(tab: Tab) -> None:`, between the two lines
  `        raise ValueError(f"tab without template: {tab.id}")` and `    _TABS[tab.id] = tab`, add:

```python
    if tab.parent:
        if tab.parent != MORE and not TAB_ID.match(tab.parent):
            raise ValueError(f"bad tab parent: {tab.parent!r}")
        if tab.parent == tab.id:
            raise ValueError(f"tab is its own parent: {tab.id}")
        if (tab.parent in _TABS and _TABS[tab.parent].parent) or any(t.parent == tab.id for t in _TABS.values()):
            raise ValueError(f"tabs nest one level only: {tab.id} under {tab.parent}")
```

  A parent id that no tab registers is allowed: `bar` (Task 2) then treats the parent as hidden.

- [ ] **Step 4: Give the eight children their parent and move Sites.** Each edit adds one keyword to one existing
  statement; nothing else on the statement changes.

  In `sentinel/routes/project.py`, under `# ---- project tabs ----`:

  | Statement that starts with | Change |
  |---|---|
  | `projecthub.register_tab(projecthub.Tab("git", "Git", "git", 90,` | `badge=projectview.git_badge))` becomes `badge=projectview.git_badge, parent="more"))` |
  | `projecthub.register_tab(Tab("history", "History", "history", 120,` | `template="project/history.html"))` becomes `template="project/history.html", parent="more"))` |
  | `projecthub.register_tab(Tab("sites", "Sites", "globe", 130,` | the number `130` becomes `35` (nothing else) |
  | `projecthub.register_tab(Tab("people", "People", "users", 140,` | `template="project/people.html"))` becomes `template="project/people.html", parent="more"))` |
  | `projecthub.register_tab(projecthub.Tab("logs", "Logs", "terminal", 30,` | `template="project/logs.html"))` becomes `template="project/logs.html", parent="containers"))` |
  | `projecthub.register_tab(Tab("data", "Data", "database", 80,` | `template="project/data.html"))` becomes `template="project/data.html", parent="config"))` |
  | `projecthub.register_tab(projecthub.Tab("traffic", "Traffic", "activity", 40,` | `template="project/traffic.html"))` becomes `template="project/traffic.html", parent="sites"))` (keep the comment `# plan 09` after it) |

  In `sentinel/projreports.py`, in the statement `TAB = projecthub.Tab(id="reports", label="Reports", …)`:
  `template="project/reports.html")` becomes `template="project/reports.html", parent="more")`.

  In `sentinel/projectactions.py`, in the statement `TAB = projecthub.Tab(id="actions", label="Actions", …)`:
  `template="project/actions.html")` becomes `template="project/actions.html", parent="more")`.

  `sentinel/configtab.py` does not change (Config stays a main tab).

- [ ] **Step 5: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_projecthub.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `12 passed` (7 old cases + 5 new; every parametrized case counts as one).
  If `test_fifteen_tabs_seven_main_and_eight_children` reports 16 tabs or more, an earlier plan registered a tab the
  design does not know: do not change the assertion, stop and report the extra tab id.

- [ ] **Step 6: The tabs still answer.**
  `.venv/bin/python -m pytest tests/test_probe2_pages.py tests/test_project_routes.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (the template still lists every tab; only the order of Sites changed).

- [ ] **Step 7: Commit.**
  `git add sentinel/projecthub.py sentinel/routes/project.py sentinel/projreports.py sentinel/projectactions.py tests/test_projecthub.py && git commit -m "feat(tabs-verdict): Tab.parent, eight children, Sites after Containers"`

---

## Task 2: `projecthub.bar(hub, active)` — the structure of the bar

A pure function over the registered tabs: which entries the bar has for this user, which children each has, which
is active, and the badge of each. No template changes in this task.

**Files:**
- Modify: `sentinel/projecthub.py` (import line; new functions at the END of the file)
- Create: `tests/test_project_bar.py`

**Interfaces:**
- Consumes: `Tab.parent`, `projecthub.MORE` (Task 1); existing `projecthub.visible(hub) -> list[Tab]` (tabs the user
  may see, sorted by `(order, id)`), `projecthub.memo(hub, name, fn)`, `links.project(slug, key, tab="") -> str`.
- Produces:
  - `projecthub.badge_of(hub: Hub, tab: Tab)` — the badge of one tab, computed once per request.
  - `projecthub.bar(hub: Hub, active: str = "") -> list[dict]`. `active` is the id of the tab being shown
    (`""` = Overview). Each entry is
    `{"id": str, "label": str, "icon": str, "url": str, "active": bool, "badge": int | str | None, "children": list[dict]}`;
    a child is the same dict with `children == []`. The design writes `bar(hub)`; the second argument is needed
    because `Hub` does not know which tab is open.
  - `projecthub.sub_of(entries: list[dict]) -> dict | None` — the entry whose sub-row is shown.

**Rules of `bar` (design §6.1), all of them tested in Step 1:**

| # | Rule |
|---|---|
| 1 | Only tabs of `visible(hub)` appear. |
| 2 | A tab with `parent == ""` is a main entry; its `children` are the visible tabs that name it as parent, by `(order, id)`. |
| 3 | A group of visible children whose parent is not visible (or not registered): the first child takes the parent's place in the bar (sorted by the PARENT's `order`; by its own `order` when the parent is not registered); the other children of the group become its `children`. |
| 4 | The visible children of `"more"` form the last entry: `id "more"`, `label "More"`, `icon "more"`, `url ""`. No visible child: no More entry. |
| 5 | `active` of a main entry is true when the entry itself or one of its children is the open tab. `active` of a child is true only for the open tab. |
| 6 | When a child of More is open, the label of More is `"More: <child label>"`. |
| 7 | Badge of an entry = its own badge plus the numeric badges of its children. `7`, `"7"` and `"1,234"` are numbers; `None`, `""` and other text are not. No child adds a number: the entry's own badge is returned unchanged. The own badge is text: it stays as it is. A sum is returned as text with thousands separators (`"1,203"`). |

- [ ] **Step 1: Write the failing test.** Create `tests/test_project_bar.py` with exactly:

```python
"""The project tab bar (next6 plan 05): 15 tabs shown as 8 entries, children under a parent or under More."""
import pytest

from sentinel import projecthub
from sentinel.projecthub import Hub, Tab
from tests.roles_fixture import make_roles_db, user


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
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_project_bar.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AttributeError: module 'sentinel.projecthub' has no attribute 'bar'`.

- [ ] **Step 3: Implement.** In `sentinel/projecthub.py`:

  a) Replace the line `from . import access` with `from . import access, links`
  (`sentinel/links.py` imports only `access`, `auth` and `nav`, so there is no import cycle).

  b) Append at the END of the file:

```python
# ---------------------------------------------------------------- the tab bar (next6 design §6.1)

def badge_of(hub: Hub, tab: Tab):
    """The badge of one tab, computed once per request (the bar and the old `tabs` list both read it)."""
    return memo(hub, f"badge:{tab.id}", lambda: tab.badge(hub) if tab.badge else None)


def _num(badge) -> int | None:
    """A badge as a number: 7, "7" and "1,234" count; None, "", True and other text do not."""
    if badge is None or isinstance(badge, bool):
        return None
    if isinstance(badge, int):
        return badge
    text = str(badge).replace(",", "")
    return int(text) if text.isdigit() else None


def _sum(own, children: list):
    """The badge of a bar entry: its own plus the numeric badges of its children."""
    add = [n for n in map(_num, children) if n]
    if not add:
        return own
    if own not in (None, "") and _num(own) is None:
        return own                                   # a text badge stays as it is
    return "{:,}".format((_num(own) or 0) + sum(add))


def bar(hub: Hub, active: str = "") -> list[dict]:
    """The entries of the tab bar for this user, in order; `active` is the id of the open tab ("" = Overview).
    Entry: {"id", "label", "icon", "url", "active", "badge", "children"}; a child is the same dict without
    children. The children of MORE form the last entry (a menu: url ""). A group of children whose parent the
    user may not see: its first child takes the parent's place."""
    ...  # body: the rules 1–7 of the table above, with the details below


def sub_of(entries: list[dict]) -> dict | None:
    """The entry of bar() whose sub-row is shown: an active one with children, never More (a menu)."""
    return next((e for e in entries if e["active"] and e["children"] and e["id"] != MORE), None)
```

  The body of `bar` applies the rules 1–7 of the table above. Details the table does not fix: the entry of tab `t`
  is `{"id": t.id, "label": t.label, "icon": t.icon, "url": links.project(hub.srv["slug"], hub.area["key"], t.id),
  "active": t.id == active, "badge": badge_of(hub, t), "children": []}`; slots sort by `(order, id)`; the More entry
  starts with `"active": False, "badge": None`; one last pass over the entries sets `active`, the More label and
  `e["badge"] = _sum(e["badge"], [k["badge"] for k in e["children"]])`.

- [ ] **Step 4: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_project_bar.py tests/test_projecthub.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `28 passed` (16 in `tests/test_project_bar.py`, 12 in `tests/test_projecthub.py`).
  If a role assertion fails because the fixture user `vv` does have the `logs` permission, read
  `tests/roles_fixture.py` and use the fixture user that is a viewer of project `alpha` without `logs`; keep every
  assertion.

- [ ] **Step 5: Commit.**
  `git add sentinel/projecthub.py tests/test_project_bar.py && git commit -m "feat(tabs-verdict): projecthub.bar, the structure of the 8-entry bar"`

---

## Task 3: The bar, the sub-row and the More menu in `project/_base.html`

The page now shows the 8 entries. No URL, permission or tab template changes.

**Files:**
- Modify: `sentinel/routes/project.py` (`def tab_context`, near line 87 at commit bb48e76)
- Modify: `sentinel/templates/project/_base.html` (the block `tabbar`, lines 29–31 at commit bb48e76)
- Modify: `tests/test_probe2_pages.py` (`test_every_tab_for_every_role`)
- Modify: `tests/test_logs_tab.py` (`test_logs_tab_roles`)
- Test: `tests/test_project_bar.py` (append)

**Interfaces:**
- Consumes: `projecthub.bar(hub, active) -> list[dict]` with entry keys
  `id, label, icon, url, active, badge, children`; `projecthub.sub_of(entries) -> dict | None`;
  `projecthub.badge_of(hub, tab)` (all Task 2). Test helpers of `tests/test_probe2_pages.py`:
  fixture `rich` → `(app, settings, conn)` of `tests.seed_rich.rich_app`, `client(app, role)` → logged-in
  `TestClient` (roles `own`, `mm`, `dd`, `vv`), `project_url(conn, key)` → `/s/redwood-staging/project/<key>`.
- Produces: template variables `bar` and `sub` on every project tab (`tabs` stays: `project/actions.html` reads it).

**The exact HTML.** One `<nav>` for the bar; inside it one `<a>` per main entry and, last, one `<details>` for More;
under it, only when `sub` is set, a second `<nav>` with the parent first and then its children.

| State | HTML |
|---|---|
| main entry, its own page open | `<a href="URL" class="on" aria-current="page">` |
| main entry, one of its children open | `<a href="URL" class="on">` |
| More, no child open | `<details class="tab-more" data-test="hub-more"><summary>… More</summary>` |
| More, a child open | `<details class="tab-more pin" data-test="hub-more" open><summary class="on">… More: History</summary>` |
| the open tab inside More or inside the sub-row | `<a href="URL" class="on" aria-current="page">` |

`role="tablist"` is removed from the `<nav>`: the entries are links, not ARIA tabs, and a `<details>` is not allowed
inside a tablist. The `<details>` element needs no script: the browser opens and closes it on click, Enter and
Space, and its links cannot be reached with Tab while it is closed.

- [ ] **Step 1: Write the failing tests.** In `tests/test_project_bar.py`:

  a) Replace the line `import pytest` (near the top) with:

```python
import re

import pytest
```

  b) After the line `from tests.roles_fixture import make_roles_db, user` add:

```python
from tests.test_probe2_pages import client, project_url, rich  # noqa: F401  (rich is a fixture)
```

  c) Append at the END of the file:

```python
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
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_project_bar.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `test_owner_sees_eight_entries` fails with `ValueError: not enough values to unpack` (the bar has no
  `<details>` yet).

- [ ] **Step 3: Pass the bar to the templates.** In `sentinel/routes/project.py`, inside
  `def tab_context(request: Request, hub, tab: Tab) -> dict:`

  a) after the line `    a, key, srv = hub.area, hub.area["key"], hub.srv` add:

```python
    bar = projecthub.bar(hub, tab.id)          # next6 plan 05: the 8 entries; `tabs` stays for project/actions.html
```

  b) replace the line
  `            "tabs": [(t, t.badge(hub) if t.badge else None) for t in projecthub.visible(hub)],` with:

```python
            "tabs": [(t, projecthub.badge_of(hub, t)) for t in projecthub.visible(hub)],
            "bar": bar, "sub": projecthub.sub_of(bar),
```

  The container page (`/project/{key}/container/{name}`) calls `tab_context` with the Containers tab, so it gets
  the bar with Containers marked and the sub-row "Containers, Logs" without any other change.

- [ ] **Step 4: Render it.** In `sentinel/templates/project/_base.html` replace the whole block `tabbar` — the three
  lines from `{% block tabbar %}` to the `{% endblock %}` right after the `<nav class="tabs" role="tablist" …>` line —
  with exactly:

```jinja
{% block tabbar %}
<nav class="tabs hub" data-test="hub-tabs" data-hub-base="{{ L.project(slug, key) }}" aria-label="Project sections">
{%- for e in bar %}
{%- if e.id == 'more' %}
<details class="tab-more{{ ' pin' if e.active }}" data-test="hub-more"{% if e.active %} open{% endif %}><summary{% if e.active %} class="on"{% endif %}>{{ ic(e.icon) }} {{ e.label }}{% if e.badge %} <span class="n">{{ e.badge }}</span>{% endif %}</summary>
<div class="tab-more-menu">{% for k in e.children %}<a href="{{ k.url }}"{% if k.active %} class="on" aria-current="page"{% endif %}>{{ ic(k.icon) }} {{ k.label }}{% if k.badge %} <span class="n">{{ k.badge }}</span>{% endif %}</a>{% endfor %}</div></details>
{%- else %}
<a href="{{ e.url }}"{% if e.id == tab.id %} class="on" aria-current="page"{% elif e.active %} class="on"{% endif %}>{{ ic(e.icon) }} {{ e.label }}{% if e.badge %} <span class="n{{ ' hot' if e.id == 'fix' and urgent }}">{{ e.badge }}</span>{% endif %}</a>
{%- endif %}
{%- endfor %}
</nav>
{% if sub %}<nav class="tabs sub hub-sub" data-test="hub-sub" aria-label="{{ sub.label }}">{% for k in [sub] + sub.children %}<a href="{{ k.url }}"{% if k.id == tab.id %} class="on" aria-current="page"{% endif %}>{{ ic(k.icon) }} {{ k.label }}{% if not loop.first and k.badge %} <span class="n">{{ k.badge }}</span>{% endif %}</a>{% endfor %}</nav>{% endif %}
{% endblock %}
```

  The line `{% block tab %}{% endblock %}` after it stays. Notes for the implementer:
  - `ic` is already imported at the top of this template. The icon of More is `more` (`<symbol id="i-more">` exists
    in `sentinel/static/v2/icons.svg`).
  - In the sub-row the first link is the parent itself; its badge is not repeated there (it is on the bar).

- [ ] **Step 5: Run the new tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_project_bar.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `24 passed`.

- [ ] **Step 6: Two old tests read the tab links from the Overview page; a sub-tab is now linked from its parent's
  page.** The assertions keep their strength; only the page they read changes.

  a) In `tests/test_probe2_pages.py`, inside `def test_every_tab_for_every_role(rich, role):`, after the line
  `    links = linked_tabs(over.text, base)` add:

```python
    for parent in ("containers", "sites", "config"):       # next6 plan 05: a sub-tab is linked on its parent's page
        if parent in links:
            links |= linked_tabs(tc.get(f"{base}/{parent}").text, base)
```

  b) In `tests/test_logs_tab.py`, inside `def test_logs_tab_roles(tmp_path, who, alpha, beta):`, replace the line
  `    tabs = tc.get(f"{BASE}/alpha").text` with:

```python
    tabs = tc.get(f"{BASE}/alpha/containers").text         # next6 plan 05: Logs is a sub-tab of Containers
```

- [ ] **Step 7: Run the tests that read the bar, expect PASS.**
  `.venv/bin/python -m pytest tests/test_probe2_pages.py tests/test_logs_tab.py tests/test_project_routes.py tests/test_project_actions_tab.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass. A failure that names a link `…/alpha/logs`, `…/alpha/traffic` or `…/alpha/data` expected on a
  page other than its parent's page is the same case as Step 6: make the test read the parent's page
  (`containers`, `sites`, `config`) and keep the assertion.

- [ ] **Step 8: Commit.**
  `git add sentinel/routes/project.py sentinel/templates/project/_base.html tests/test_project_bar.py tests/test_probe2_pages.py tests/test_logs_tab.py && git commit -m "feat(tabs-verdict): the project bar shows 8 entries, sub-row and More menu"`

---

## Task 4: CSS of the bar in `sentinel/static/v2/project.css`

**Files:**
- Modify: `sentinel/static/v2/project.css` (append at the END)
- Test: `tests/test_project_bar.py` (append)

**Interfaces:**
- Consumes: the classes of Task 3 (`tabs hub`, `tab-more`, `pin`, `tab-more-menu`, `hub-sub`); existing rules of
  `sentinel/static/v2/app.css`: `.tabs`, `.tabs a`, `.tabs .on`, `.tabs .n`, `.tabs.sub`, `.tabs.sub a`,
  `.tabs.sub a.on` (lines 255–268 at commit bb48e76), `.tabs.more-l` / `.tabs.more-r` (the fade that
  `sentinel/static/v2/app.js` `fitTabs()` puts on a row that scrolls), `:focus-visible` (line 37); CSS variables
  `--line`, `--line2`, `--muted`, `--brand`, `--brand2`, `--panel2`, `--shadow`.
- Produces: nothing for other plans.

**What the rules do.**
- `.tabs.hub`: the bar wraps on a narrow screen instead of scrolling sideways (8 entries are two or three rows on a
  phone), so nothing is off-screen and the menu of More is not cut by `overflow`.
- More closed or opened by the user: the menu is a small panel under the bar, at its right end.
- More with one of its children open (`pin`): More becomes a row of its own under the bar — "More: History" first,
  then its links as chips — the same look as the sub-row of a parent. It is part of the page flow, so it never
  covers the content.
- `.hub-sub`: the sub-row uses the existing `.tabs.sub` chip style; only the distance to the bar is set.

- [ ] **Step 1: Write the failing test.** Append at the END of `tests/test_project_bar.py`:

```python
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
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_project_bar.py::test_bar_styles -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AssertionError` on the first `re.search`.

- [ ] **Step 3: Append at the END of `sentinel/static/v2/project.css`** exactly:

```css
/* ---- the tab bar: 8 entries, the More menu, the sub-row (next6 plan 05) ---- */
.tabs.hub { flex-wrap: wrap; overflow: visible; position: relative; }
.tabs.hub.more-l, .tabs.hub.more-r { -webkit-mask-image: none; mask-image: none; }
.tab-more { margin-bottom: -1px; }
.tab-more > summary { list-style: none; cursor: pointer; display: flex; align-items: center; gap: 8px; padding: 10px 14px; font-size: 13.5px; font-weight: 550; color: var(--muted); border-bottom: 2px solid transparent; white-space: nowrap; }
.tab-more > summary::-webkit-details-marker { display: none; }
.tab-more > summary:hover, .tab-more[open] > summary { color: #fff; }
.tab-more-menu { position: absolute; right: 0; top: 100%; z-index: 30; display: grid; gap: 2px; min-width: 190px; margin-top: 4px; padding: 6px; background: var(--panel2); border: 1px solid var(--line2); border-radius: 10px; box-shadow: var(--shadow); }
.tabs.hub .tab-more-menu a { margin: 0; padding: 8px 10px; border-bottom: 0; border-radius: 7px; }
.tabs.hub .tab-more-menu a:hover { background: rgba(255,255,255,.05); }
.tabs.hub .tab-more-menu a.on { background: rgba(237,65,66,.1); }
/* a child of More is the open page: More is a row of its own under the bar, like the sub-row of a parent */
.tab-more.pin[open] { flex: 1 0 100%; margin-bottom: 0; padding: 8px 0 10px; border-top: 1px solid var(--line); }
.tab-more.pin[open] > summary { float: left; padding: 6px 12px 6px 0; border-bottom: 0; }
.tab-more.pin[open] > .tab-more-menu { position: static; display: flex; flex-wrap: wrap; gap: 6px; min-width: 0; margin: 0; padding: 0; background: none; border: 0; border-radius: 0; box-shadow: none; }
.tabs.hub .tab-more.pin[open] > .tab-more-menu a { padding: 6px 11px; font-size: 13px; border: 1px solid var(--line2); border-radius: 9px; background: rgba(255,255,255,.02); }
.tabs.hub .tab-more.pin[open] > .tab-more-menu a.on { border-color: rgba(237,65,66,.55); background: rgba(237,65,66,.1); }
.tabs.hub + .tabs.hub-sub { margin-top: -8px; }
```

  Do not add `outline: none` anywhere: the keyboard focus ring of `<summary>` and of the links comes from the
  existing rule `:focus-visible` in `app.css` and must stay visible. The white text, the red underline and the badge
  of an active `<summary class="on">` come from the existing rules `.tabs .on`, `.tabs .on svg.i` and `.tabs .n` of
  `app.css` (the `<summary>` is inside `.tabs`), so they are not repeated here.

- [ ] **Step 4: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_project_bar.py tests/test_style.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (`tests/test_style.py` checks that no template has inline style or script and that every
  `ic('…')` icon is in the sprite).

- [ ] **Step 5: Commit.**
  `git add sentinel/static/v2/project.css tests/test_project_bar.py && git commit -m "feat(tabs-verdict): styles of the bar, the More menu and the sub-row"`

  The look in a real browser is checked by Alix in Task 11; a rule that looks wrong there is fixed in this file only.

---

## Task 5: `sentinel/verdict.py`, `_verdict.html`, the `.vline` CSS (create or extend) and `verdict.ip`

Plan 04 creates the module, the partial and the CSS. This task works in both cases: plan 04 done, or plan 04 skipped.

**Files:**
- Create or modify: `sentinel/verdict.py`
- Create if missing: `sentinel/templates/_verdict.html`
- Modify if the rule is missing: `sentinel/static/v2/app.css` (append at the END)
- Create: `tests/test_verdict_lines.py` (plan 04 owns `tests/test_verdict.py`; do not touch that file)

**Interfaces:**
- Consumes (plan 04, or created here): `verdict._n(n: int, word: str) -> str` ("1 finding", "3 findings");
  `verdict._RANK = {"bad": 0, "warn": 1, "info": 2, "ok": 3}`; `verdict.MAX_FACTS = 3`; the partial
  `_verdict.html`, which prints the template variable `verdict` as
  `<p class="vline vline-<tone>" data-test="verdict">text</p>`.
- Produces: `verdict.ip(*, kinds=(), alerts: int = 0, failed: int = 0, scans: int = 0, blocked: bool | None = None, protected: bool = False) -> dict`
  returning `{"tone": "bad" | "warn" | "ok" | "info", "text": str}`.

The class is `vline`, not `verdict`: `.verdict` already exists in `sentinel/static/v2/app.css` (a pill used by
`sentinel/templates/action.html`).

**Rule table of `verdict.ip`.** `kinds` holds the kind of every public list the address is on (`"bad"`, `"anon"`,
`"scan"`, `"good"`, `"cdn"`; any other value is ignored). Facts are taken top to bottom; the first 3 are kept.

| # | Condition | Sentence part | Tone |
|---|---|---|---|
| 1 | `"bad"` in `kinds` | `listed attacker` | bad |
| 2 | `alerts > 0` | `<alerts> CrowdSec alert(s)` | bad |
| 3 | `failed > 0` | `<failed> failed SSH sign-in(s) in 7 days` | warn |
| 4 | `"anon"` in `kinds` and no `"bad"` | `Tor exit node` | warn |
| 5 | `"scan"` in `kinds` and no `"bad"` | `scanner` | warn |
| 6 | `scans > 0` | `<scans> automated scan(s) in 30 days` | warn |
| 7 | at least one kind among `bad`, `anon`, `scan` | `on <count> public list(s)` | info |
| 8 | `"good"` in `kinds` | `known good service` | ok |
| 9 | `"cdn"` in `kinds` | `CDN address` | info |
| – | no fact at all | `nothing recorded about this address` | info |

After the kept facts comes the block state (it is not one of the three facts):

| Condition (first that matches) | State part | Tone of the whole sentence |
|---|---|---|
| `protected` | `never blocked (protected)` | info |
| `blocked is True` | `blocked now` | ok |
| `blocked is False` | `not blocked` | the worst tone of the kept facts (`info` when there is none) |
| `blocked is None` (no host audit: not known) | nothing is added | the worst tone of the kept facts (`info` when there is none) |

The parts are joined with `", "`, the first letter is made upper case, a full stop ends the sentence.

- [ ] **Step 1: See what plan 04 left.** Run:
  `for f in sentinel/verdict.py sentinel/templates/_verdict.html; do test -f $f && echo "HAVE $f" || echo "MISSING $f"; done; grep -c "^\.vline " sentinel/static/v2/app.css`
  Write down the three answers (the last line is `1` when the CSS exists, `0` when not).

- [ ] **Step 2: Write the failing test.** Create `tests/test_verdict_lines.py` with exactly:

```python
"""The verdict sentences of plan 05 (next6 design §6.2): IP page, project Overview, check page, vulnerability page."""
import pytest

from sentinel import verdict


@pytest.mark.parametrize("kw, tone, text", [
    (dict(kinds=["scan", "scan"], alerts=14, blocked=False),
     "bad", "14 CrowdSec alerts, scanner, on 2 public lists, not blocked."),
    (dict(kinds=["bad"], alerts=1, failed=3, scans=2, blocked=False),
     "bad", "Listed attacker, 1 CrowdSec alert, 3 failed SSH sign-ins in 7 days, not blocked."),
    (dict(kinds=["bad", "anon"], blocked=True), "ok", "Listed attacker, on 2 public lists, blocked now."),
    (dict(kinds=["anon"], blocked=False), "warn", "Tor exit node, on 1 public list, not blocked."),
    (dict(failed=1), "warn", "1 failed SSH sign-in in 7 days."),
    (dict(blocked=False), "info", "Nothing recorded about this address, not blocked."),
    (dict(), "info", "Nothing recorded about this address."),
    (dict(kinds=["good"], blocked=False), "ok", "Known good service, not blocked."),
    (dict(kinds=["cdn"], blocked=False), "info", "CDN address, not blocked."),
    (dict(alerts=2, blocked=False, protected=True), "info", "2 CrowdSec alerts, never blocked (protected)."),
    (dict(scans=5, blocked=False), "warn", "5 automated scans in 30 days, not blocked."),
    (dict(kinds=["scan"], failed=2, scans=1, blocked=False),
     "warn", "2 failed SSH sign-ins in 7 days, scanner, 1 automated scan in 30 days, not blocked."),
    (dict(kinds=["<b>x", "", None]), "info", "Nothing recorded about this address."),      # unknown kinds: ignored
])
def test_ip_sentences(kw, tone, text):
    v = verdict.ip(**kw)
    assert v == {"tone": tone, "text": text}
    assert v["text"].endswith(".") and v["text"].count(", ") <= 3       # at most three facts and the block state


def test_partial_and_styles_exist():
    from pathlib import Path
    root = Path(__file__).parent.parent / "sentinel"
    assert (root / "templates" / "_verdict.html").read_text().strip() == (
        '{% if verdict %}<p class="vline vline-{{ verdict.tone }}" data-test="verdict">{{ verdict.text }}</p>'
        '{% endif %}')
    css = (root / "static" / "v2" / "app.css").read_text()
    for cls in (".vline ", ".vline-bad ", ".vline-warn ", ".vline-ok ", ".vline-info "):
        assert css.count("\n" + cls + "{") == 1, cls
```

- [ ] **Step 3: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `ImportError: cannot import name 'verdict'` when the module is missing, else
  `AttributeError: module 'sentinel.verdict' has no attribute 'ip'`.

- [ ] **Step 4: The module.**

  **Case `MISSING sentinel/verdict.py`** — create it with exactly the first part of the module block of plan 04
  (`docs/superpowers/plans/2026-11-30-next6-04-site-page.md`, Task 4 Step 3): from its docstring
  `"""One sentence that says what matters about a thing …` down to the end of `def _verdict`, without `def site`.
  That part defines `TONES`, `_RANK = {"bad": 0, "warn": 1, "info": 2, "ok": 3}`, `MAX_FACTS = 3`,
  `NOTHING = "Nothing urgent."`, `_n` (`"1 finding"`, `"3 findings"`), `_join` (keeps the first `MAX_FACTS` non-empty
  parts, `NOTHING` when none, else `", "`-joined, first letter upper case, full stop) and `_verdict` (facts are
  `(tone, text)` pairs worst first; no fact → `{"tone": "ok", "text": NOTHING}`; else the worst tone by `_RANK` of
  the kept facts and `_join` of their texts). Then go to the "both cases" part.

  **Case `HAVE sentinel/verdict.py`** — do not change anything that is in the file. Check that it defines `_n`,
  `_join`, `_verdict`, `_RANK` and `MAX_FACTS`:
  `grep -nE "^(def _n|def _join|def _verdict|_RANK|MAX_FACTS)\b" sentinel/verdict.py` must print 5 lines. A name that
  is missing: add its definition from that plan 04 block at the END of the file (never a second definition of a name
  that exists).

  **Both cases** — append at the END of `sentinel/verdict.py`:

```python


# ---------------------------------------------------------------- next6 plan 05: ip, project, check, vuln

def ip(*, kinds=(), alerts: int = 0, failed: int = 0, scans: int = 0, blocked: bool | None = None,
       protected: bool = False) -> dict:
    """The verdict of one IP page. kinds: the kind ("bad", "anon", "scan", "good", "cdn") of every public list
    the address is on. blocked: None when the server has no host audit (not known). The block state closes the
    sentence and is not one of the three facts."""
    ...  # body: the two rule tables above, in their order
```

  Notes on the body: `listed` counts the kinds among `bad`, `anon`, `scan` (with repeats: `["scan", "scan"]` is
  "on 2 public lists"); the "worst tone of the kept facts" is the `min` by `_RANK`; with no kept fact the only part
  is `nothing recorded about this address`; the block-state part, when there is one, is appended after the facts
  and before the full stop. `_join` is not used here (it would cut the state as a fourth part).

- [ ] **Step 5: The partial.** Only when Step 1 printed `MISSING sentinel/templates/_verdict.html`: create that file
  with exactly this one line (a final newline is fine):

```html
{% if verdict %}<p class="vline vline-{{ verdict.tone }}" data-test="verdict">{{ verdict.text }}</p>{% endif %}
```

  It is used as `{% include "_verdict.html" %}`; the route passes the dict in the template variable `verdict`; a
  page without that variable prints nothing.

- [ ] **Step 6: The styles.** Only when Step 1 printed `0` for the CSS: append at the END of
  `sentinel/static/v2/app.css` exactly:

```css
/* next6: the one-sentence verdict under a page title (_verdict.html) */
.vline { margin: 8px 0 0; padding: 8px 12px; border-radius: 10px; border: 1px solid var(--line2); font-size: 14px; font-weight: 550; color: #c8d2e6; background: rgba(255,255,255,.03); }
.vline-bad { color: #ff9aa4; border-color: rgba(255,77,94,.4); background: rgba(255,77,94,.08); }
.vline-warn { color: #ffbd80; border-color: rgba(255,154,60,.4); background: rgba(255,154,60,.08); }
.vline-ok { color: #6fe6c6; border-color: rgba(45,212,167,.4); background: rgba(45,212,167,.07); }
.vline-info { color: #a8c5ff; border-color: rgba(138,180,255,.35); background: rgba(138,180,255,.07); }
```

- [ ] **Step 7: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `14 passed`. When plan 04 was done, also run its file and expect it green:
  `test -f tests/test_verdict.py && .venv/bin/python -m pytest tests/test_verdict.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 5 /tmp/t.log`

- [ ] **Step 8: Commit.**
  `git add sentinel/verdict.py sentinel/templates/_verdict.html sentinel/static/v2/app.css tests/test_verdict_lines.py && git commit -m "feat(tabs-verdict): verdict.ip (and the verdict module when plan 04 was skipped)"`

---

## Task 6: The verdict line on the IP page

**Files:**
- Modify: `sentinel/web.py` (one import line; `def ip_page`, near line 1562 at commit bb48e76) — ADDED lines only
- Modify: `sentinel/templates/ip.html` (one added line)
- Test: `tests/test_verdict_lines.py` (append)

**Interfaces:**
- Consumes: `verdict.ip(*, kinds=(), alerts=0, failed=0, scans=0, blocked=None, protected=False) -> dict` (Task 5);
  in `ip_page` the dict `d = ipdossier.build(...)` with the keys `local: bool`, `n_alerts: int`, `failed_7d: int`,
  `scans: list`, `blocked: dict | None`, `audit: bool`, `protected` (a text, empty when not protected);
  `intel.lookup(conn, ip) -> list[Hit]`, `Hit.shown("in") -> bool`, `Hit.info.kind` (one of `bad`, `anon`, `scan`,
  `good`, `cdn`).
- Produces: in `sentinel/web.py` the module name `verdict_lines` (Tasks 8 and 9 use it).

Every fact of the sentence is already on the page for the same user: the five number cards and the "On public
lists" chips. The page is behind `need_host`, so a user without the host pages gets no page and no sentence.
The only extra database work is `intel.lookup`, the same lookup the chips of the page already do.

The test uses a **public** Tor exit of the fixture (`171.25.193.25`). `192.0.2.9` is in the fixture too, but it
is a documentation address: `actions.protected()` says "private or special address" for it, so the page says
"never blocked (protected)" with tone `info`. The test keeps that address as a separate assertion. For the same
reason the "nothing known" address is the public `45.9.8.7`, not `203.0.113.77`.

- [ ] **Step 1: Write the failing test.** In `tests/test_verdict_lines.py`:

  a) replace the line `import pytest` with:

```python
import datetime as dt
import re

import pytest
```

  b) after the line `from sentinel import verdict` add:

```python
from tests.roles_fixture import as_user, roles_app

SRV = "/s/redwood-staging"


def line(html):
    """(tone, text) of the verdict line of a page, or None."""
    m = re.search(r'<p class="vline vline-(bad|warn|ok|info)" data-test="verdict">([^<]*)</p>', html)
    return (m.group(1), m.group(2)) if m else None
```

  c) append at the END of the file:

```python
# ---- the IP page (Task 6) ----
def test_ip_page_line_and_roles(tmp_path):
    from tests.test_intel import load          # loads the public lists from tests/fixtures/intel, no network
    app, s, c = roles_app(tmp_path)
    load(c, tmp_path / "f", {"intel-tor"})     # 171.25.193.25 is a Tor exit node in the fixture
    c.commit()
    own = as_user(app, "own")
    page = own.get(f"{SRV}/ip/171.25.193.25").text
    tone, text = line(page)
    assert tone == "warn" and re.fullmatch(r"Tor exit node, on 1 public list(, not blocked)?\.", text)
    assert page.index('data-test="verdict"') < page.index('data-test="ip-facts"')      # first thing under the title
    tone, text = line(own.get(f"{SRV}/ip/192.0.2.9").text)     # also Tor in the fixture, but a documentation address
    assert (tone, text) == ("info", "Tor exit node, on 1 public list, never blocked (protected).")
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id) VALUES('u1', ?,"
              " 'crowdsecurity/ssh-bf', 'SSH brute force', 'high', '171.25.193.25', 1)",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    c.commit()
    tone, text = line(own.get(f"{SRV}/ip/171.25.193.25").text)
    assert tone == "bad" and text.startswith("1 CrowdSec alert, Tor exit node, on 1 public list")
    assert line(as_user(app, "vh").get(f"{SRV}/ip/171.25.193.25").text) == (tone, text)    # viewer with the host pages
    r = as_user(app, "vv").get(f"{SRV}/ip/171.25.193.25")                                  # viewer of project alpha only
    assert r.status_code in (403, 404) and line(r.text) is None


def test_ip_page_hostile_address(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    for bad in ("%3Cscript%3E", "1.2.3.4%22%3E%3Cb%3E", "999.1.1.1"):
        r = own.get(f"{SRV}/ip/{bad}")
        assert r.status_code == 404 and line(r.text) is None, bad
    tone, text = line(own.get(f"{SRV}/ip/45.9.8.7").text)              # a public address nothing is known about
    assert tone == "info" and re.fullmatch(r"Nothing recorded about this address(, not blocked)?\.", text)
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `TypeError: cannot unpack non-iterable NoneType object` in `test_ip_page_line_and_roles` (no line yet).

- [ ] **Step 3: The route.** `sentinel/web.py` is a shared file: ADD these lines, change no existing line.

  a) After the import line `from . import links` (near line 60) add:

```python
from . import verdict as verdict_lines  # next6 plan 05 (this name: no clash with a local "verdict")
```

  b) Inside `def ip_page(`, immediately BEFORE the line that starts with
  `        return render(request, "ip.html", user, conn=conn, srv=srv, d=d, fleet=intel.sightings(conn, ip, hosts),`
  add:

```python
        # next6 plan 05: the verdict line, from what the page shows (the cards and the public-list chips)
        vline = verdict_lines.ip(
            kinds=[h.info.kind for h in intel.lookup(conn, ip) if h.shown("in")],
            alerts=d["n_alerts"] if d["local"] else 0, failed=d["failed_7d"], scans=len(d["scans"]),
            blocked=bool(d["blocked"]) if d["audit"] else None, protected=bool(d["protected"]))
```

  c) Immediately AFTER that same `return render(request, "ip.html", …` line (it ends with a comma; the call goes on
  on the next lines) add this line:

```python
                      verdict=vline,
```

- [ ] **Step 4: The template.** In `sentinel/templates/ip.html`, after the line
  `    <h1 class="mono-h">{{ d.ip|ip }}</h1>` add:

```jinja
    {% include "_verdict.html" %}
```

- [ ] **Step 5: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py tests/test_intel.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (`16 passed` in `tests/test_verdict_lines.py`). If the fixture user `vh` is not "viewer with the
  host pages" any more, read `tests/roles_fixture.py`, take the user that is, and keep the assertion.

- [ ] **Step 6: Commit.**
  `git add sentinel/web.py sentinel/templates/ip.html tests/test_verdict_lines.py && git commit -m "feat(tabs-verdict): verdict line on the IP page"`

---

## Task 7: `verdict.project` and the line on the project Overview

**Files:**
- Modify: `sentinel/verdict.py` (append at the END)
- Modify: `sentinel/routes/project.py` (one import line; `def _overview`, near line 112 at commit bb48e76)
- Modify: `sentinel/templates/project/_base.html` (one added line in the block `head`)
- Test: `tests/test_verdict_lines.py` (append)

**Interfaces:**
- Consumes: `verdict._n`, `verdict._verdict(facts: list[tuple[str, str]]) -> dict` (keeps the first 3 facts, tone =
  the worst kept, no fact → `{"tone": "ok", "text": "Nothing urgent."}`); in `_overview(request, hub)`:
  `hub.area["counts"]` (a dict `{1: n, 2: n, 3: n, 4: n}` of open findings per priority),
  `livepages.strip(hub) -> dict` with keys `on: bool, sites_up, sites_total, up, total, errors` (memoized per
  request under `"live_strip"`; the Overview template calls it again through the global `live_strip` at no cost),
  `fix_data(hub)["upd_pkgs"]` (list of packages to update; memoized under `"fix"`, the Fix badge of the bar already
  computes it on every tab).
- Produces: `verdict.project(*, p1: int = 0, p2: int = 0, sites_down: int = 0, containers_down: int = 0, new_errors: int = 0, updates: int = 0) -> dict`.

**Rule table of `verdict.project`** (top to bottom, the first 3 facts are kept; the tone is the worst kept):

| # | Condition | Sentence part | Tone |
|---|---|---|---|
| 1 | `sites_down > 0` | `<n> site(s) down` | bad |
| 2 | `p1 > 0` | `<n> P1 finding(s) to fix now` | bad |
| 3 | `containers_down > 0` | `<n> container(s) not running` | warn |
| 4 | `p2 > 0` | `<n> P2 finding(s) to fix this week` | warn |
| 5 | `new_errors > 0` | `<n> new error(s)` | warn |
| 6 | `updates > 0` | `<n> package(s) to update` | info |
| – | no fact | `Nothing urgent.` | ok |

S14: the function takes six numbers and nothing else. Owner, pair and "updated by" (the staff-only facts of a
project) cannot reach the sentence. Every number is already shown to every user who may open the project: the live
strip, the "Project risk" card and the Fix badge of the Overview.

- [ ] **Step 1: Write the failing tests.** Append at the END of `tests/test_verdict_lines.py`:

```python
# ---- the project Overview (Task 7) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(), "ok", "Nothing urgent."),
    (dict(updates=1), "info", "1 package to update."),
    (dict(p2=3, updates=4), "warn", "3 P2 findings to fix this week, 4 packages to update."),
    (dict(p1=2, containers_down=1), "bad", "2 P1 findings to fix now, 1 container not running."),
    (dict(sites_down=1, p1=1, containers_down=2, p2=9, new_errors=5, updates=7),
     "bad", "1 site down, 1 P1 finding to fix now, 2 containers not running."),
    (dict(new_errors=1), "warn", "1 new error."),
    (dict(containers_down=1, new_errors=2, updates=3), "warn", "1 container not running, 2 new errors, 3 packages to update."),
])
def test_project_sentences(kw, tone, text):
    assert verdict.project(**kw) == {"tone": tone, "text": text}


def test_project_takes_only_numbers():
    """S14: no owner, pair or updated-by can be passed in, so none can be printed."""
    import inspect
    assert set(inspect.signature(verdict.project).parameters) == {
        "p1", "p2", "sites_down", "containers_down", "new_errors", "updates"}


def test_project_line_on_the_overview_only_and_the_same_for_a_client(tmp_path):
    from tests.roles_fixture import make_client
    from tests.seed_rich import rich_app
    app, s, c = rich_app(tmp_path)
    base = f"{SRV}/project/alpha"
    own = as_user(app, "own")
    page = own.get(base).text
    tone, text = line(page)
    assert text.endswith(".") and text.count(", ") <= 2
    assert page.index('data-test="verdict"') < page.index('data-test="hub-tabs"')      # under the title
    assert line(own.get(f"{base}/fix").text) is None                    # the other tabs have no line
    assert line(as_user(app, "dd").get(base).text) == (tone, text)      # developer of alpha: the same facts
    make_client(c, "vv")                                                # vv: viewer of alpha, now not staff (S14)
    vv = as_user(app, "vv")
    assert line(vv.get(base).text) == (tone, text)
    for (name,) in c.execute("SELECT username FROM users").fetchall():
        assert not re.search(rf"\b{re.escape(name)}\b", text), name     # no person in the sentence
    r = vv.get(f"{SRV}/project/beta")                                   # a project he is not on
    assert r.status_code == 404 and line(r.text) is None
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AttributeError: module 'sentinel.verdict' has no attribute 'project'`.

- [ ] **Step 3: The function.** Append at the END of `sentinel/verdict.py`:

```python


def project(*, p1: int = 0, p2: int = 0, sites_down: int = 0, containers_down: int = 0, new_errors: int = 0,
            updates: int = 0) -> dict:
    """The verdict of a project Overview. Only numbers every user of the project sees on that page (S14: no
    owner, pair or updated-by)."""
    ...  # body: one (tone, part) fact per row of the rule table, in its order, then `return _verdict(facts)`
```

- [ ] **Step 4: The route.** In `sentinel/routes/project.py`:

  a) after the import line `from .. import aiproj` add:

```python
from .. import livepages, verdict  # next6 plan 05: the verdict line of the Overview
```

  b) inside `def _overview(request, hub) -> dict:`, after the line `    a, snap = hub.area, hub.snap` add:

```python
    live = livepages.strip(hub)            # memoized: the template's live_strip(hub) reads the same dict
```

  c) in the dict that `_overview` returns, replace the last line `            "sheet": aiproj.sheet_box(hub)}` with:

```python
            "sheet": aiproj.sheet_box(hub),
            "verdict": verdict.project(
                p1=a["counts"][1] or 0, p2=a["counts"][2] or 0,
                sites_down=live["sites_total"] - live["sites_up"] if live["on"] else 0,
                containers_down=live["total"] - live["up"] if live["on"] else 0,
                new_errors=live["errors"] if live["on"] else 0,
                updates=len(fix_data(hub)["upd_pkgs"]))}
```

  No new query: `a["counts"]` is in the snapshot, `livepages.strip` and `fix_data` are the two memoized calls the
  Overview and the bar already make.

- [ ] **Step 5: The template.** In `sentinel/templates/project/_base.html`, inside `{% block head %}`, after the line
  that starts with `    <h1>{{ a.name }}{% if a.exposed %}` add:

```jinja
    {% include "_verdict.html" %}
```

  Only the Overview passes `verdict`, so the other 14 tabs and the container page print nothing there.

- [ ] **Step 6: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py tests/test_project_routes.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (`25 passed` in `tests/test_verdict_lines.py`).

- [ ] **Step 7: Commit.**
  `git add sentinel/verdict.py sentinel/routes/project.py sentinel/templates/project/_base.html tests/test_verdict_lines.py && git commit -m "feat(tabs-verdict): verdict line on the project Overview"`

---

## Task 8: `verdict.check` and the line on the check page

The design's example for this page ("Open for 12 days, a fix exists: update to 2.4.7-p3.") cannot be built here:
`/check/{key}` is a HOST check (`sentinel/web.py` `check_page`), and nothing stores when a check turned bad or
which version fixes it. By ruling of the lead the check page says only what it loads (level, mute, written fix or
not) and the "open for N days, a fix exists" sentence goes on the vulnerability page (Task 9). No table or column
is added to record when a check turned bad.

**Files:**
- Modify: `sentinel/verdict.py` (one import line; append at the END)
- Modify: `sentinel/web.py` (`def check_page`, near line 1498 at commit bb48e76) — ADDED lines only
- Modify: `sentinel/templates/check.html` (one added line)
- Test: `tests/test_verdict_lines.py` (append)

**Interfaces:**
- Consumes: in `check_page`: `c` (a dict with `level` = `"bad"`, `"warn"` or `"good"`, and `muted` = the active
  mute row as a dict with the key `expires`, set by `hostaudit.checks` → `mutes.mark_checks`; the key is absent
  when the check is not muted); `parent` (`"/access"` or `"/host"`; `check.html` writes "See the AI suggestions on
  Hardening" for `"/host"` and "No written fix yet" for `"/access"`); the module name `verdict_lines` in
  `sentinel/web.py` (Task 6). Test helpers of `tests/test_phase23.py`: fixture `client2` → `(TestClient, settings)`
  with one admin user, `login(tc)`, `audit(**over)` → host audit data, `write_audit(settings, data)`.
- Produces: `verdict.check(*, level: str, muted_until: str = "", hint: bool = False) -> dict`;
  `verdict._day(value) -> datetime.date | None` (Task 9 uses it).

**Rule table of `verdict.check`** (first row that matches):

| Condition | Sentence | Tone |
|---|---|---|
| `level == "good"` | `This check passes.` | ok |
| `muted_until` starts with a valid date `YYYY-MM-DD`, level `bad` | `A problem, muted until <date>.` | info |
| the same, any other level | `A warning, muted until <date>.` | info |
| level `bad`, `hint` | `A problem, see the AI suggestions on Hardening.` | bad |
| level `bad`, no `hint` | `A problem, no written fix yet.` | bad |
| any other level, `hint` | `A warning, see the AI suggestions on Hardening.` | warn |
| any other level, no `hint` | `A warning, no written fix yet.` | warn |

- [ ] **Step 1: Write the failing tests.** In `tests/test_verdict_lines.py`:

  a) after the line `from tests.roles_fixture import as_user, roles_app` add:

```python
from tests.test_phase23 import audit, client2, login, write_audit  # noqa: F401  (client2 is a fixture)
```

  b) append at the END of the file:

```python
# ---- the check page (Task 8) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(level="good"), "ok", "This check passes."),
    (dict(level="good", muted_until="2026-12-20", hint=True), "ok", "This check passes."),
    (dict(level="bad", hint=True), "bad", "A problem, see the AI suggestions on Hardening."),
    (dict(level="bad"), "bad", "A problem, no written fix yet."),
    (dict(level="warn", hint=True), "warn", "A warning, see the AI suggestions on Hardening."),
    (dict(level="warn"), "warn", "A warning, no written fix yet."),
    (dict(level="bad", muted_until="2026-12-20", hint=True), "info", "A problem, muted until 2026-12-20."),
    (dict(level="warn", muted_until="2026-12-20T10:00:00+00:00"), "info", "A warning, muted until 2026-12-20."),
    (dict(level="<b>"), "warn", "A warning, no written fix yet."),                       # unknown level: a warning
    (dict(level="bad", muted_until="<script>"), "bad", "A problem, no written fix yet."),    # not a date: ignored
])
def test_check_sentences(kw, tone, text):
    assert verdict.check(**kw) == {"tone": tone, "text": text}


def test_check_page_line(client2):
    from tests.test_posture_ui import POSTURE
    tc, s = client2
    login(tc)
    write_audit(s, audit(posture=POSTURE))
    keys = set(re.findall(r'href="/s/redwood-staging/check/([^"]+)"', tc.get("/access").text + tc.get("/host").text))
    assert keys
    for k in sorted(keys | {"docker-privileged"}):
        page = tc.get(f"/s/redwood-staging/check/{k}").text
        tone, text = line(page)
        chip = re.search(r'<span class="chip (bad|warn|good)">', page).group(1)       # the level the page shows
        if chip == "good":
            assert (tone, text) == ("ok", "This check passes."), k
            continue
        assert tone in (chip, "info") and text.startswith("A problem, " if chip == "bad" else "A warning, "), k
        if tone != "info":                                                          # same words as "How to fix"
            assert text.endswith("no written fix yet.") is ("No written fix yet;" in page), k
            assert text.endswith("see the AI suggestions on Hardening.") is ("No written fix yet;" not in page), k
        assert page.index('data-test="verdict"') < page.index("What is checked"), k
    r = tc.get("/check/nope-not-a-check")
    assert r.status_code == 404 and line(r.text) is None


def test_check_page_not_for_a_user_without_the_host_pages(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "vv").get(f"{SRV}/check/docker-privileged")       # viewer of project alpha only
    assert r.status_code in (403, 404) and line(r.text) is None
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AttributeError: module 'sentinel.verdict' has no attribute 'check'`.

- [ ] **Step 3: The function.** In `sentinel/verdict.py`:

  a) run `grep -n "^import datetime as dt" sentinel/verdict.py`. When it prints nothing, add the line
  `import datetime as dt` right after the line `from __future__ import annotations` (with one empty line between
  them, as in the other modules).

  b) append at the END of the file:

```python


def _day(value) -> dt.date | None:
    """The date of an ISO date or timestamp; None when it cannot be read."""
    try:
        return dt.date.fromisoformat(str(value or "")[:10])
    except ValueError:
        return None


def check(*, level: str, muted_until: str = "", hint: bool = False) -> dict:
    """The verdict of one host check page. level: "bad", "warn" or "good" (anything else reads as a warning);
    muted_until: the `expires` of the active mute, "" when not muted; hint: the page points to the AI suggestions
    on Hardening (checks listed on Host). Nothing stores when a check turned bad, so no age is said."""
    ...  # body: the rule table above, first row that matches; the date is `_day(muted_until).isoformat()`
```

- [ ] **Step 4: The route.** In `sentinel/web.py` (ADDED lines only), inside `def check_page(`:

  a) immediately BEFORE the line that starts with
  `        return render(request, "check.html", user, conn=conn, srv=srv, c=c, area_name=area_name, what=what,` add:

```python
        vline = verdict_lines.check(level=c["level"], hint=parent == "/host",      # next6 plan 05
                                    muted_until=str((c.get("muted") or {}).get("expires") or ""))
```

  b) immediately AFTER that same `return render(request, "check.html", …` line add:

```python
                      verdict=vline,
```

  No new query: `c["muted"]` is already on the check (`hostaudit.checks` marks muted checks).

- [ ] **Step 5: The template.** In `sentinel/templates/check.html`, after the line `    <h1>{{ c.title }}</h1>` add:

```jinja
    {% include "_verdict.html" %}
```

- [ ] **Step 6: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py tests/test_posture_ui.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (`37 passed` in `tests/test_verdict_lines.py`).

- [ ] **Step 7: Commit.**
  `git add sentinel/verdict.py sentinel/web.py sentinel/templates/check.html tests/test_verdict_lines.py && git commit -m "feat(tabs-verdict): verdict line on the check page"`

---

## Task 9: `verdict.vuln` and the line on the vulnerability page

`verdict.vuln` is not in the design; the lead added it (see Task 8). The page `/vuln/{vuln_id}` already loads the
open findings of the user's scope with `first_seen`, `installed`, `fixed` and `priority`.

**Files:**
- Modify: `sentinel/verdict.py` (append at the END)
- Modify: `sentinel/web.py` (`def vuln`, near line 1062 at commit bb48e76) — ADDED lines only
- Modify: `sentinel/templates/vuln.html` (one added line)
- Test: `tests/test_verdict_lines.py` (append)

**Interfaces:**
- Consumes: `verdict._n`, `verdict._join(parts) -> str`, `verdict._day(value)` (Task 8); in the route `vuln`:
  `rows` (rows of the view `v_findings` for this vulnerability, this server and the user's scope, with the columns
  `target_id`, `installed`, `fixed`, `first_seen`), `tids` (`{r["target_id"] for r in rows}`), `p` (the lowest
  `priority` of the rows, 1 = act now … 4 = backlog, `None` when there is no row), `resolved` (list of resolved
  findings of the user's scope); `fixplan.needed_fix(installed: str, fixed: str) -> str` (the version to update to,
  `""` when there is none); the module name `verdict_lines` in `sentinel/web.py` (Task 6).
  Test constants of `tests/roles_fixture.py`: `A_CVE` (open on target `alpha-php`), `M_CVE` (open only on the other
  server `meridian`).
- Produces: `verdict.days_since(value, today: datetime.date | None = None) -> int | None`;
  `verdict.vuln(*, targets: int = 0, days_open: int | None = None, fixes=(), priority: int | None = None, resolved: bool = False) -> dict`.

**Rule table of `verdict.vuln`.**

| Condition | Sentence | Tone |
|---|---|---|
| `targets <= 0` and `resolved` | `Resolved on every target you can see.` | ok |
| `targets <= 0`, not `resolved` | `Not open on this server.` | info |
| `targets > 0` | `<open part>, <fix part>.` | `priority` 1 → bad, 2 → warn, else info |

| Open part | When |
|---|---|
| `Open on <targets> target(s)` | `days_open is None` |
| `Open since today on <targets> target(s)` | `days_open == 0` |
| `Open for <days_open> day(s) on <targets> target(s)` | `days_open > 0` |

| Fix part | When (`fixes` = the distinct non-empty versions, each cut to 40 characters) |
|---|---|
| `a fix exists: update to <version>` | exactly one version |
| `a fix exists (the version differs by target)` | two or more versions |
| `no fix yet` | none |

- [ ] **Step 1: Write the failing tests.** In `tests/test_verdict_lines.py`:

  a) replace the line `from tests.roles_fixture import as_user, roles_app` with:

```python
from tests.roles_fixture import A_CVE, M_CVE, as_user, roles_app
```

  b) append at the END of the file:

```python
# ---- the vulnerability page (Task 9) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(targets=3, days_open=12, fixes=["2.4.7-p3"], priority=1),
     "bad", "Open for 12 days on 3 targets, a fix exists: update to 2.4.7-p3."),
    (dict(targets=1, days_open=1, fixes=[], priority=2), "warn", "Open for 1 day on 1 target, no fix yet."),
    (dict(targets=2, days_open=0, fixes=["1.1", "3.0", "1.1", ""], priority=3),
     "info", "Open since today on 2 targets, a fix exists (the version differs by target)."),
    (dict(targets=1, fixes=["9" * 60], priority=4), "info", "Open on 1 target, a fix exists: update to " + "9" * 40 + "."),
    (dict(targets=1, days_open=400), "info", "Open for 400 days on 1 target, no fix yet."),
    (dict(targets=0, resolved=True), "ok", "Resolved on every target you can see."),
    (dict(targets=0), "info", "Not open on this server."),
    (dict(), "info", "Not open on this server."),
])
def test_vuln_sentences(kw, tone, text):
    assert verdict.vuln(**kw) == {"tone": tone, "text": text}


@pytest.mark.parametrize("value, want", [
    ("2026-11-18T09:00:00+00:00", 12), ("2026-11-30", 0), ("2026-12-05", 0), ("", None), (None, None),
    ("<script>", None), ("2026-13-40", None),
])
def test_days_since(value, want):
    assert verdict.days_since(value, dt.date(2026, 11, 30)) == want


def test_vuln_page_line_counts_only_the_users_targets(tmp_path):
    app, s, c = roles_app(tmp_path)
    beta = c.execute("SELECT id FROM targets WHERE name = 'beta-php'").fetchone()[0]
    c.execute("INSERT OR IGNORE INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, title, first_seen,"
              " last_seen) SELECT ?, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen"
              " FROM findings WHERE vuln_id = ? LIMIT 1", (beta, A_CVE))
    c.commit()
    shape = r"Open (for \d+ days?|since today) on (\d+) targets?, (a fix exists.*|no fix yet)\."
    own = as_user(app, "own")                  # one login per user and app: keep the client, never log in twice
    page = own.get(f"{SRV}/vuln/{A_CVE}").text
    tone, text = line(page)
    own_n = int(re.fullmatch(shape, text).group(2))
    assert page.index('data-test="verdict"') < page.index('class="grid g5 vu-facts"')
    _, text = line(as_user(app, "dd").get(f"{SRV}/vuln/{A_CVE}").text)        # developer: every project of the server
    assert re.fullmatch(shape, text)
    _, text = line(as_user(app, "vv").get(f"{SRV}/vuln/{A_CVE}").text)        # viewer of alpha only
    vv_n = int(re.fullmatch(shape, text).group(2))
    assert 1 <= vv_n < own_n                                                  # beta-php is not counted for him
    assert line(own.get(f"{SRV}/vuln/{M_CVE}").text) == ("info", "Not open on this server.")
    r = as_user(app, "v0").get(f"{SRV}/vuln/{A_CVE}")                         # no project at all: no page
    assert r.status_code in (403, 404) and line(r.text) is None


def test_vuln_page_escapes_the_fix_version(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE findings SET fixed = '<b>9.9' WHERE vuln_id = ?", (A_CVE,))     # the scanner's text: outside input
    c.commit()
    page = as_user(app, "own").get(f"{SRV}/vuln/{A_CVE}").text
    assert "update to &lt;b&gt;9.9." in line(page)[1] and "<b>9.9" not in page
```

  `as_user(app, name)` enrolls 2FA at the first login, so it is called ONCE per user and app in every test above;
  a new test in this file must do the same (keep the client in a variable).

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AttributeError: module 'sentinel.verdict' has no attribute 'vuln'`.

- [ ] **Step 3: The functions.** Append at the END of `sentinel/verdict.py`:

```python


def days_since(value, today: dt.date | None = None) -> int | None:
    """Whole days from an ISO date or timestamp (UTC) to today; None when it cannot be read; never negative."""
    day = _day(value)
    if day is None:
        return None
    return max(0, ((today or dt.datetime.now(dt.timezone.utc).date()) - day).days)


def vuln(*, targets: int = 0, days_open: int | None = None, fixes=(), priority: int | None = None,
         resolved: bool = False) -> dict:
    """The verdict of one vulnerability page. targets: open targets in the user's scope; days_open: days since the
    oldest first_seen of those; fixes: the version to update to on each (any order, repeats and "" allowed);
    priority: the worst (lowest) priority of the open findings; resolved: resolved findings exist in his scope."""
    ...  # body: the three rule tables above
```

  Notes on the body of `vuln`: the open part and the fix part are passed in lower case to `_join([opened, fix])`,
  which capitalises the first letter and adds the full stop; the versions are `sorted({str(f)[:40] for f in fixes
  if f})`; the tone is `{1: "bad", 2: "warn"}.get(priority, "info")`.

- [ ] **Step 4: The route.** In `sentinel/web.py` (ADDED lines only), inside `def vuln(`:

  a) immediately BEFORE the line that starts with
  `        return render(request, "vuln.html", user, conn=conn, srv=srv, vuln_id=vuln_id, rows=rows, meta=meta, info=info,`
  add:

```python
        # next6 plan 05: the verdict line, from the rows of the user's scope loaded above
        seen = [r["first_seen"] for r in rows if r["first_seen"]]
        vline = verdict_lines.vuln(
            targets=len(tids), days_open=verdict_lines.days_since(min(seen)) if seen else None,
            fixes=[fixplan.needed_fix(r["installed"] or "", r["fixed"] or "") for r in rows],
            priority=p, resolved=bool(resolved))
```

  b) immediately AFTER that same `return render(request, "vuln.html", …` line add:

```python
                      verdict=vline,
```

  `fixplan` is already imported in `sentinel/web.py`. No new query. `rows` and `resolved` hold only targets the
  user may open, so the number of targets in the sentence is his own number.

- [ ] **Step 5: The template.** In `sentinel/templates/vuln.html`, after the line
  `    <h1 class="mono-h">{{ vuln_id }}</h1>` add:

```jinja
    {% include "_verdict.html" %}
```

- [ ] **Step 6: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_verdict_lines.py tests/test_vuln_links.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass (`54 passed` in `tests/test_verdict_lines.py`).

- [ ] **Step 7: Commit.**
  `git add sentinel/verdict.py sentinel/web.py sentinel/templates/vuln.html tests/test_verdict_lines.py && git commit -m "feat(tabs-verdict): verdict.vuln and the verdict line on the vulnerability page"`

---

## Task 10: README: the bar in words

`README.md` is a shared file: ADDED lines only. The sentence that lists the 15 tabs stays as it is
(`tests/test_docs_2_0.py` `test_main_readme_lists_tabs_pages_actions_reads` reads every tab label from that section).

**Files:**
- Modify: `README.md` (section `## Probe 2.0 and the project pages`, near line 249 at commit bb48e76) — two added bullets
- Test: `tests/test_project_bar.py` (append)

**Interfaces:**
- Consumes: `projecthub.ordered()`, `projecthub.MORE` (Task 1); `section(path: Path, head: str) -> str` and
  `MAIN_HEAD` of `tests/test_docs_2_0.py` (the text of one README section).
- Produces: nothing for other tasks.

- [ ] **Step 1: Write the failing test.** Append at the END of `tests/test_project_bar.py`:

```python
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
```

- [ ] **Step 2: Run it, expect FAIL.**
  `.venv/bin/python -m pytest tests/test_project_bar.py::test_readme_says_where_each_tab_is -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: `AssertionError` on the first `assert`.

- [ ] **Step 3: The text.** In `README.md`, in the section `## Probe 2.0 and the project pages`, immediately AFTER
  the line `  whose role allows it.` (the end of the bullet that starts with `- Each project has one page,`) add
  exactly these six lines:

```markdown
- The bar of the project page shows eight entries: Overview, Map, Containers, Sites, Fix, Vulnerabilities, Config
  and More. Logs opens under Containers, Traffic under Sites and Data under Config, as a second row under the bar;
  Git, Actions, Reports, History and People are under More. No address changed.
- The IP page, the project Overview, a check page and a vulnerability page start with one sentence that says what
  the page concludes, for example "14 CrowdSec alerts, scanner, on 2 public lists, not blocked." or
  "Nothing urgent.".
```

- [ ] **Step 4: Run the tests, expect PASS.**
  `.venv/bin/python -m pytest tests/test_project_bar.py::test_readme_says_where_each_tab_is tests/test_docs_2_0.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: all pass.

- [ ] **Step 5: Commit.**
  `git add README.md tests/test_project_bar.py && git commit -m "feat(tabs-verdict): README names the eight entries and the verdict line"`

---

## Task 11: MANUAL (Alix): look at the bar on a wide screen, on a phone and with the keyboard

The tests pin the HTML and the names of the CSS rules, not the look. The CSS of Task 4 was written without a
browser. An executor does NOT do this task and does not wait for it; Task 12 runs without it.

**Files:** none.

- [ ] **Step 1.** Start Sentinel locally, open a project with many tabs as an owner, window 1400 px wide. Expected:
  one row with Overview, Map, Containers, Sites, Fix, Vulnerabilities, Config, More; no horizontal scroll bar.
- [ ] **Step 2.** Click Containers, then Logs. Expected: a second row "Containers · Logs" under the bar, the open
  one marked; Containers stays marked in the bar on the Logs page.
- [ ] **Step 3.** Click More. Expected: a small menu under More with Git, Actions, Reports, History, People, above
  the page content, not cut by the bar. Click History. Expected: the bar reads "More: History" and the five links
  show as a row of chips under the bar, History marked.
- [ ] **Step 4.** Keyboard only: Tab to More, press Enter (and Space on a second try). Expected: the menu opens,
  the next Tab goes to Git, the focus ring is visible on every entry.
- [ ] **Step 5.** Window 380 px wide (phone). Expected: the bar wraps on two or three rows, nothing is off screen,
  the More menu stays inside the screen.
- [ ] **Step 6.** Open one IP page, one project Overview, one check page and one vulnerability page. Expected: the
  verdict sentence is under the title, and what it says is true for that page.
- [ ] **Step 7.** Anything that looks wrong: write it down with the page address and the window width. The fix is
  CSS only, in the block `/* ---- the tab bar: 8 entries, the More menu, the sub-row (next6 plan 05) ---- */` of
  `sentinel/static/v2/project.css`; the HTML and the class names stay, the tests of Tasks 3 and 4 must still pass.

---

## Task 12: Guard tests

Cross-cutting tests that read the pages this plan changed. Run each file, read the report, fix the cause.

**Files:**
- Modify: only what a failing guard test names, inside the files this plan already changed
- Test: the files listed in Step 1

**Interfaces:**
- Consumes: everything Tasks 1–10 produced.
- Produces: nothing new.

- [ ] **Step 1: Run the guard files, one command per line** (each is one file; none is the whole suite):

```
.venv/bin/python -m pytest tests/test_style.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_projecthub.py tests/test_project_bar.py tests/test_verdict_lines.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_project_routes.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_probe2_pages.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_logs_tab.py tests/test_data_tab.py tests/test_configtab.py tests/test_project_actions_tab.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_traffic_pages.py tests/test_traffic_scope_leaks.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_links_crawl.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_docs_2_0.py tests/test_ui1b.py tests/test_posture_ui.py tests/test_vuln_links.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
```

  When plan 04 ran, also:
  `.venv/bin/python -m pytest tests/test_verdict.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected for every line: all pass.

- [ ] **Step 2: Fix what they report.** The causes this plan can produce, and the fix of each:

| Report | Cause | Fix |
|---|---|---|
| `tests/test_style.py`: inline style or script | a `style="…"` or `<script>` typed into a template of Tasks 3, 6–9 | remove it; the look comes from the classes of Task 4 and from `.vline` |
| `tests/test_style.py` `test_every_icon_used_is_in_the_sprite` | an icon name that is not in `sentinel/static/v2/icons.svg` | the More entry uses the icon `more` (id `i-more` in the sprite); do not add an icon |
| a test looks for `href="…/project/<key>/logs"` (or `/traffic`, `/data`) in the Overview page | that link now shows on the parent page (Containers, Sites, Config), by design §6.1 | make the test read the parent page too, exactly as Task 3 Step 6 did for `tests/test_probe2_pages.py` and `tests/test_logs_tab.py`; keep every other assertion |
| a test looks for `role="tablist"` on the project bar | the bar is a `<nav aria-label="Project sections">` now (links, not ARIA tabs) | change that one expected string to `data-test="hub-tabs"` |
| `tests/test_links_crawl.py`: a link of the bar answers 404 | `bar()` built a url for an entry without a page | the More entry has `url == ""` and the template prints it as `<summary>`, never as `<a>`; restore the template of Task 3 |
| `tests/test_docs_2_0.py`: a tab label is missing from the README | a line of the README was changed instead of added | restore the changed line (`git diff README.md`), keep only the six added lines of Task 10 |
| a test of a page with a verdict line counts `<p>` elements or reads the first `<p>` under the title | the line `{% include "_verdict.html" %}` adds one `<p class="vline …">` | make the test skip the element with `data-test="verdict"`; do not move the include |

  A failure that is not in this table and is in a file this plan did not change: run the same test on the commit
  before Task 1 (`git stash` is not needed: `git worktree add /tmp/before <commit before Task 1>` and run it
  there). When it fails there too it is not caused by this plan: write it in the task report and leave it.

- [ ] **Step 3: Run the lines of Step 1 again.** Expected: all pass.

- [ ] **Step 4: Commit** (only when Step 2 changed a file).
  `git add -A sentinel tests README.md && git commit -m "feat(tabs-verdict): guard tests green"`

---

## Self-review

Run on the finished plan.

**Design item → task.**

| Design item | Task |
|---|---|
| §6.1 `Tab` gains `parent: str = ""` | 1 |
| §6.1 the eight children and their parents; `sites` moves to order 35 | 1 |
| §6.1 `more` is not a tab with a page | 1 (reserved id), 2 (entry with `url == ""`), 3 (`<details>`) |
| §6.1 `projecthub.bar(hub) -> list[dict]` with `id, label, icon, url, active, badge, children` | 2 |
| §6.1 a child the user may not see is not listed; a hidden parent with a visible child | 2 (`test_bar_table`, `test_a_visible_child_takes_the_place_of_a_hidden_parent`), 3 (`test_children_follow_the_role`) |
| §6.1 a badge on a child adds to its parent's badge | 2 (`test_badge_sum`) |
| §6.1 More is a `<details class="tab-more">`, open on its children, "More: <child label>" | 3 (`test_more_is_open_on_one_of_its_children`) |
| §6.1 the sub-row: parent first, then children, on the parent and on a child | 3 (`test_sub_row_of_a_parent_and_of_its_child`) |
| §6.1 no URL changes | 3 (`test_all_fifteen_tab_urls_still_answer_for_the_owner`) |
| §6.1 CSS in `sentinel/static/v2/project.css` | 4 |
| §6.2 `sentinel/verdict.py`, `_verdict.html` | 5 (create or extend) |
| §6.2 `verdict.ip` on the IP page | 5, 6 |
| §6.2 `verdict.project` on the project Overview | 7 |
| §6.2 `verdict.check` on the check page | 8 (and 9: the sentence of the design's example lives on the vulnerability page) |
| §6.2 wording rule: three facts, worst first, digits, full stop, no fact the role may not see | 5, 7, 8, 9 (the sentence tables); 6, 7, 9 (role tests) |
| §8 plan 05 produces `Tab.parent`, `projecthub.bar`, `verdict.ip/project/check` | 1, 2, 5, 7, 8 |
| R3 no inline script or style, R4 works without JS | 3, 4, 12 |
| R11 shared files get added lines only | 6, 8, 9 (`sentinel/web.py`), 10 (`README.md`) |

**Checked by running it.** Tasks 1–10 were applied exactly as written to a scratch worktree of `bb48e76` (plan 04
not applied, so Task 5 ran its "MISSING" case for the module, the partial and the CSS), with the commands of each
step. Results: Task 1 `12 passed` (+ `tests/test_probe2_pages.py tests/test_project_routes.py` 18 passed); Task 2
`28 passed`; Task 3 `24 passed` (+ the four files of Step 7, 41 passed); Task 4 `34 passed`; Task 5 `14 passed`;
Task 6 `16 passed` (+ `tests/test_intel.py` 31 passed); Task 7 `25 passed` (+ `tests/test_project_routes.py` 13);
Task 8 `37 passed` (+ `tests/test_posture_ui.py`); Task 9 `54 passed` (+ `tests/test_vuln_links.py` 2); Task 10
green with `tests/test_docs_2_0.py`. Task 12 guard lines on that copy, all green: `tests/test_style.py` 9;
the three plan files 92; `tests/test_project_routes.py` 13; `tests/test_probe2_pages.py` 5; the four tab files 50;
the two traffic files 27; `tests/test_links_crawl.py` 7; the four docs/UI files 41 (Step 2 had nothing to fix).
Not run: the "HAVE" case of Task 5 (plan 04 done first) and Task 11 (manual).

**The one failure found, and its fix (Task 6).** The first version of `test_ip_page_line_and_roles` used the Tor
exit `192.0.2.9` of `tests/fixtures/intel/tor-exits.txt` and expected tone `warn`; the page said
`("info", "Tor exit node, on 1 public list, never blocked (protected).")`. Cause: wrong seed data, not wrong code.
`192.0.2.9` is a documentation address (TEST-NET-1); `ipdossier.build` sets `protected` from `actions.protected()`,
which answers "private or special address" for it, and the rule table of Task 5 (protected → info) is right. The
test now uses the public Tor exit `171.25.193.25` of the same fixture, and asserts the protected sentence for
`192.0.2.9` as an extra case. In `test_ip_page_hostile_address` the "nothing known" address `203.0.113.77`
(TEST-NET-3, protected too) became the public `45.9.8.7`, and `startswith(...)` became a `re.fullmatch` (stronger).
No assertion was weakened anywhere.

**Other corrections in this pass.** The README example of Task 10 now has the order `verdict.ip` really prints
("14 CrowdSec alerts, scanner, …"). The header lists every produced name (`badge_of`, `sub_of`, `_day`,
`days_since`, `verdict_lines`) and the exact lines added to `sentinel/web.py`.

**Bodies left out on purpose.** The bodies of `bar`, `verdict.ip`, `verdict.project`, `verdict.check` and
`verdict.vuln`, and the copy of plan 04's helpers in Task 5, are replaced by the signature, the rule tables and
the notes under each block: those, with the tests, fix the result. What stays written out: tests, templates, CSS,
the README text, the exact `sentinel/web.py` and `sentinel/routes/project.py` lines, `badge_of`, `_num`, `_sum`,
`sub_of`, `_day`, `days_since`, every anchor and every UI string.

**Length.** The file is about 1,800 lines, over the 1,400 target: about 550 lines are test code (the assertions are
the spec of the bar and of the sentences) and about 60 are the template and CSS, which no test fully pins. Cutting
more would remove assertions, so it was not done.

**Placeholder words.** Searched the file for "TBD", "TODO", "handle edge cases", "similar to task", "as needed"
and the abbreviation of "et cetera": none. The five `...  # body:` lines point at a rule table in the same task.

**Environment note.** The scratch run used the project venv, which is Python 3.14; the header says 3.12 (the
deployed version). Nothing in the plan depends on the difference.

**Names, the same in every task.** `projecthub.MORE`, `projecthub.bar(hub, active)`, `projecthub.badge_of(hub, tab)`,
`projecthub.sub_of(entries)`; template variables `bar`, `sub`, `tabs`, `verdict`; `data-test` values `hub-tabs`,
`hub-more`, `hub-sub`, `verdict`; CSS classes `tabs hub`, `tab-more`, `tab-more-menu`, `pin`, `hub-sub`,
`vline vline-<tone>`; the module is `sentinel.verdict`, imported in `sentinel/web.py` as `verdict_lines` and in
`sentinel/routes/project.py` as `verdict`; test files `tests/test_projecthub.py`, `tests/test_project_bar.py`,
`tests/test_verdict_lines.py`.

**Where this plan differs from the design, and why.**
- `bar(hub, active="")`, not `bar(hub)`: a `Hub` does not know which tab is open.
- The partial's classes are `vline vline-<tone>`, not `verdict verdict-<tone>`: `.verdict` is already a pill in
  `sentinel/static/v2/app.css` (used by `sentinel/templates/action.html`). Agreed with the writer of plan 04.
- `verdict.vuln` is new and `verdict.check` says no age and no version: `/check/{key}` is a host check and stores
  neither. Ruling of the lead.
- `verdict.ip` says "N CrowdSec alerts", not "N alerts in 7 days": the page loads the count of all stored alerts.
- `verdict.project` says "P1 findings" and "containers not running", the facts the Overview already loads.
- The Overview page no longer links Logs, Traffic and Data (they show on the parent's page), so two old tests read
  the parent pages too (Task 3 Step 6).

<!-- progress: complete -->
