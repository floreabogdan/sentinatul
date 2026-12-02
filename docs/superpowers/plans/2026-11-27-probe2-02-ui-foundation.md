# Probe 2.0 — UI Foundation (plan 02) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every entity in the Sentinel UI one URL built in one place (`sentinel/links.py`), fix the 64 link
findings of the UI recon, prove it with a crawler that clicks every link as every role, and turn the project page
into a hub of server-side path tabs that later plans extend with one line each.

**Architecture:** `sentinel/links.py` holds one pure function per entity and is the Jinja global `L`. Templates and
the Python modules that build URLs call it instead of writing strings. The project page moves out of
`sentinel/web.py` into `sentinel/routes/project.py`; its tabs come from a registry in `sentinel/projecthub.py`
(`Tab`, `Hub`, `register_tab`) and only the requested tab is rendered, so each tab is a real link that works
without JavaScript. A rich seed (`tests/seed_rich.py`) feeds a breadth-first crawler (`tests/test_links_crawl.py`)
that every later plan reuses.

**Tech Stack:** Python 3.12, FastAPI, Jinja2, SQLite, pytest. Vanilla JS in `sentinel/static/v2/app.js`. No new
dependency.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` §9.1 (links), §9.2 (hub), §10 (who sees what),
§16 row 02, §17. Rulings: `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` (S1, S7, S10, S11, S14 — this file
wins over the spec). Findings: `.superpowers/sdd/2026-11-27-probe2/recon-ui.md` §4.1 (#1–#64), §4.3 (canonical
URLs), §6.4 (crawler recipe), §7.1 (hub). Repo HEAD at planning time: `3efb823`.

### Consumes from earlier plans

| Name | Defining plan | Design section |
|---|---|---|
| — (plan 02 needs no other plan, §16) | — | — |

### Produces for later plans

| Name | Exact form | Used by |
|---|---|---|
| `sentinel.links` (Jinja global `L`) | `server(slug)`, `project(slug, key, tab="")`, `container(slug, key, name)`, `image(slug, image)`, `cve(slug, vid)`, `pkg(slug, pkg, tid=None)`, `ip(slug, addr)`, `site(slug, site)`, `target(slug, tid)`, `event(slug, e)`, `action(slug, aid)`, `user(viewer, who)`, `report(slug, key, period)`, `server_report(slug, month="")`, `check(slug, key)`, `sshkey(slug, fp)`, `remedy(slug, rid)`, `cert(slug)`, `findings(slug, **params)`, `fix_ref(slug, ref)`; `Viewer`, `viewer(conn, user)`, `ANON` | 03–10 |
| `sentinel.projecthub.Tab` | `Tab(id, label, icon, order, perm="", build=None, template="", badge=None)` frozen dataclass | 03–09 |
| `sentinel.projecthub.Hub` | dataclass `Hub(conn, settings, user, srv, snap, area, project=None, links=None, cache={})` | 03–10 |
| `sentinel.projecthub.register_tab(tab) -> None`, `get(tab_id) -> Tab \| None`, `ordered() -> list[Tab]`, `visible(hub) -> list[Tab]`, `may(hub, perm) -> bool`, `memo(hub, name, fn)`, `TAB_ID` | functions | 03–09 |
| `sentinel.routes.project` helpers | `hub_for(request, key, user, conn, srv) -> Hub` (404 when not visible), `area_rows(hub) -> list`, `fix_data(hub) -> dict` | 03–09 |
| Tab registration block | the lines under `# ---- project tabs ----` in `sentinel/routes/project.py` | 03–09 |
| Templates | `project/_base.html` blocks `title`, `crumbs`, `head`, `notes`, `tabbar`, `tab`; `project/container.html` blocks `facts`, `live`, `logs`, `cactions` | 03–06 |
| Tab context | every tab template gets `hub`, `a`, `key`, `tab`, `tabs` (list of `(Tab, badge)`), `slug`, `ind`, `exp`, plus the dict returned by `Tab.build(request, hub)` | 03–09 |
| `tests/seed_rich.py` | `rich_app(tmp_path, **kw) -> (app, settings, conn)`, `seed_rich(c, s) -> dict` (ids: `event_alpha`, `event_host`, `action_alpha`, `remedy`, `fp`, `site_alpha`, `exposure_fid`, `indicator`), constants `ROLES = ("own", "mm", "dd", "vv")`, `ALPHA_SITE = "alpha.example.com"` | 03–11 |
| `tests/test_links_crawl.py` | `crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]`, `Page(status, url, html)`, `links_of(html) -> list[str]`, `SKIP`, `ROUTE_ALLOW: dict[str, str]`, `KNOWN: list[str]` (empty at the end of this plan), `CAP = 2000`, `PER_PATH = 6` | 03–11 |
| `_otp.html` | `{% from "_otp.html" import otp with context %}`, macro `otp(id="", big=false)` | 06, 10 |
| Menu items | server menu keys `report`, `accepted`, `fixed`, `exposure`, `actions`, `triage` | — |
| `sentinel.links` extra forms | `target(slug, tid, q="")`; `cve(None, vid)` = fleet `/urgent?q=<vid>` | 03–10 |
| Container page parts | `projecthub.Part(id, label, order, template, build, perm=None)` frozen dataclass, `register_part(part) -> None`, `parts(hub) -> list[Part]`; route `GET /s/<slug>/project/{key}/container/{name}`; `sentinel.routes.project.container_of(hub, name) -> dict \| None` (Task 13) | 03–06 |
| `projecthub.homes(snap) -> dict[int, tuple[str, str]]` | target id → (project key, container name or "") (Task 14) | 03–10 |
| `projecthub.port_owner(snap, port: int) -> tuple[str, str] \| None` | (project key, container name) (Task 19) | 03, 09 |
| Macros | `_m2.html`: `person(name, role="")` (client rule), `account(name, cls="")`, `login_key(k, method="")`, `events_feed(..., slug=none)`; `_timeline.html`: `tl_rows(rows)`; `project/_macros.html`: `no_scan(a, project)` | 03–10 |
| `nav.LIST_PARENT: dict[str, str]`, `nav.list_parent(tail) -> str \| None` | parent list of a list page, for the crumb (Task 21) | 03–10 |
| Tab ids taken / free | taken: `""` 0, `containers` 20, `fix` 50, `vulns` 60, `history` 120, `sites` 130, `people` 140; free orders for later plans: `map` 10, `logs` 30, `traffic` 40, `config` 70, `data` 80, `git` 90, `actions` 100, `reports` 110 | 03–09 |

## Global Constraints

- Run the whole suite with `.venv/bin/python -m pytest -q`. It is green at the end of every task, before the commit.
  One commit per task. Do not push, do not deploy. `PROBE_VERSION` stays `1.9.0`; no probe file changes in this plan.
- CSP: `script-src 'self'; style-src 'self'`. No inline `<script>`, no `style="…"`, no `on*=` handler
  (`tests/test_style.py`). Every page works without JavaScript; JS only enhances. Icons must exist in
  `sentinel/static/v2/icons.svg` (there is no `report` icon: use `file-text`). Charts are server-side SVG. No new
  Python dependency, no JS library.
- English UI text only, short plain sentences, as the neighbouring templates are written.
- Every URL that works today keeps working: `/s/<slug>/project/<key>`, `/project/<key>` (legacy 307), `/areas/<key>`,
  and the old `#tab=overview|fix|vulns|work|sites|people` hashes. POST URLs do not change.
- Every form POST carries `csrf` and calls `check_csrf`. This plan adds no POST route.
- Every per-project datum is filtered through the access scopes (`Snapshot.restrict`, `access.perm_scope`,
  `access.view_scope`, `access.sees_event`). A viewer opens only assigned projects; a developer opens any project of
  his server and its view tabs (S10). Logs, Data and actions tabs are not in this plan.
- Client rule: a non-staff account (`auth.is_staff(user)` false) never sees another person's name or another
  client's server name. `L.user` returns `""` when the viewer may not open the person's page; the template then prints
  plain text, and for a non-staff viewer it prints no other person's name at all.
- One entity, one destination: an entity name in a table or sentence is an `<a href="{{ L.… }}">` unless `L` returns
  `""`. Never `href="#"`. A `#fragment` must exist on the target page as `id="…"` or `data-panel="…"`.
- `sentinel/web.py`, `sentinel/projecthub.py`, `tests/seed_rich.py`, `tests/test_links_crawl.py` are shared with later
  plans: change them by adding lines. The single removal in `sentinel/web.py` is the old `area` handler moved in
  Task 7 (FastAPI serves the first matching route, so it cannot stay).
- Anchor every edit to a NAME (function, macro, block, template). Line numbers are hints "near line N at 3efb823"
  or, for templates, the recon line (recon was made at `0509bbb`; the line may have moved a little).
- When a test helper named here does not match the file (renamed, different return), keep the assertions and adapt
  the call. Never weaken an assertion to make it pass. An existing test that fails because a link or menu changed on
  purpose is updated in the same commit and the commit message says so.

## Review Focus

- `L.user` never yields a link the viewer cannot open and non-staff never see another person's name
  (Task 1 `test_user_link_rules`, Task 10 `test_people_tab_client_sees_no_names`).
- A viewer cannot reach any tab of a project he is not assigned to, and a developer reaches every view tab of his
  server's projects (Task 25 `test_hub_scope_leaks`, Task 7 `test_tab_roles`).
- Old URLs and hashes keep working (Task 7 `test_old_project_urls_still_open`, Task 12 `test_hash_map_in_app_js`).
- The crawler finds no broken link, no dead fragment, no `href="#"`, no server path outside `/s/` for owner,
  manager, developer and viewer, and its `KNOWN` list is empty (Task 25 `test_known_list_is_empty`).
- No template keeps a hand-built TOTP input (Task 5 `test_one_otp_macro`).

---

## Task list

1. `sentinel/links.py` — one URL function per entity
2. `L` and `viewer` in every template
3. Rich seed `tests/seed_rich.py`
4. Crawler `tests/test_links_crawl.py` with the `KNOWN` list
5. `_otp.html` replaces six TOTP copies
6. Tab registry `sentinel/projecthub.py`
7. `sentinel/routes/project.py`: Overview tab and path tabs
8. Fix and Vulnerabilities tabs
9. Containers tab ("What runs")
10. Sites and People tabs
11. History tab
12. Old `#tab=` hashes and the AI poll prefix in `app.js`
13. Container page shell
14. Project Overview links and the findings back-link
15. Shared macros: event feed and vulnerability table
16. Vulnerability and Urgent pages
17. Fix plan, fix plan item and update pages
18. Inventory, End of life and Software pages
19. Host, Fleet, Access, IP and Threats pages
20. Action, user, audit, accepted and timeline pages
21. Menus and parent crumbs
22. Report links and the settings back-links
23. Python modules build URLs with `links`
24. Ctrl+K: containers, images, domains; palette server fixes
25. Close-out: leak test, empty `KNOWN`, sprite check for sub-folders

---
### Task 1: `sentinel/links.py` — one URL function per entity

**Files:**
- Create: `sentinel/links.py`
- Test: `tests/test_links.py`

**Interfaces:**
- Consumes: `nav.server_path(slug, path) -> str` (`sentinel/nav.py`), `members.admin_users(conn, user)`
  (`sentinel/routes/members.py`), `access.is_manager_anywhere(conn, user)`, `auth.is_staff(user)`.
- Produces: every function in the "Produces" table row `sentinel.links`, with these exact signatures:

```python
def server(slug: str) -> str
def project(slug: str, key: str, tab: str = "") -> str
def container(slug: str, key: str, name: str) -> str
def image(slug: str, image: str) -> str
def cve(slug: str | None, vid: str) -> str
def pkg(slug: str, pkg: str, tid: int | None = None) -> str
def ip(slug: str, addr: str) -> str
def site(slug: str, site: str) -> str
def target(slug: str, tid: int, q: str = "") -> str
def findings(slug: str, **params) -> str
def event(slug: str, e) -> str                  # e: int, or a row/dict with "id"
def action(slug: str, aid) -> str
def report(slug: str, key: str, period: str) -> str
def server_report(slug: str, month: str = "") -> str
def check(slug: str, key: str) -> str
def sshkey(slug: str, fp: str) -> str
def remedy(slug: str, rid) -> str
def cert(slug: str) -> str
def fix_ref(slug: str, ref: str | None) -> str
@dataclass(frozen=True)
class Viewer:
    uid: int | None
    username: str
    staff: bool
    may: frozenset[int]        # user ids whose /admin/users/<id> page this viewer may open
    ids: dict                  # username -> id, for the names the pages print
def viewer(conn, user) -> Viewer
ANON: Viewer                   # Viewer(None, "", False, frozenset(), {})
def user(viewer: Viewer, who: int | str | None) -> str
```

- [ ] **Step 1: Write the failing test** `tests/test_links.py`:

```python
from sentinel import links
from sentinel.links import Viewer
from tests.roles_fixture import make_client, make_roles_db, user


def test_entity_urls():
    assert links.server("meridian") == "/s/meridian/"
    assert links.project("meridian", "alpha") == "/s/meridian/project/alpha"
    assert links.project("meridian", "alpha", "fix") == "/s/meridian/project/alpha/fix"
    assert links.project("meridian", "a b") == "/s/meridian/project/a%20b"
    assert links.container("meridian", "alpha", "alpha-php") == "/s/meridian/project/alpha/container/alpha-php"
    assert links.container("meridian", "", "lonely") == "/s/meridian/discovery#c-lonely"
    assert links.image("meridian", "php:8.2-fpm") == "/software?q=php%3A8.2-fpm&on=meridian"
    assert links.cve("meridian", "CVE-2099-0001") == "/s/meridian/vuln/CVE-2099-0001"
    assert links.cve(None, "CVE-2099-0001") == "/urgent?q=CVE-2099-0001"
    assert links.pkg("meridian", "openssl") == "/s/meridian/update?pkg=openssl"
    assert links.pkg("meridian", "openssl", 7) == "/s/meridian/update?pkg=openssl&target=7"
    assert links.ip("meridian", "2001:db8::1") == "/s/meridian/ip/2001:db8::1"
    assert links.site("meridian", "alpha.example.com") == "/s/meridian/host/exposure/site/alpha.example.com"
    assert links.target("meridian", 7) == "/s/meridian/findings?target=7"
    assert links.target("meridian", 7, q="CVE-2099-0001") == "/s/meridian/findings?target=7&q=CVE-2099-0001"
    assert links.findings("meridian", area="alpha", p=4, kind="") == "/s/meridian/findings?area=alpha&p=4"
    assert links.findings("meridian") == "/s/meridian/findings"
    assert links.event("meridian", 12) == "/s/meridian/triage/event/12"
    assert links.event("meridian", {"id": 12, "ref": "/vuln/X"}) == "/s/meridian/triage/event/12"
    assert links.action("meridian", "a1") == "/s/meridian/actions/a1"
    assert links.report("meridian", "alpha", "M2026-11") == "/s/meridian/project/alpha/reports?period=M2026-11"
    assert links.server_report("meridian") == "/s/meridian/report"
    assert links.server_report("meridian", "2026-11") == "/s/meridian/report?month=2026-11"
    assert links.check("meridian", "ssh_keys") == "/s/meridian/check/ssh_keys"
    assert links.sshkey("meridian", "SHA256:a+b/c") == "/s/meridian/access/key?fp=SHA256%3Aa%2Bb%2Fc"
    assert links.remedy("meridian", 5) == "/s/meridian/fixplan/5"
    assert links.cert("meridian") == "/s/meridian/host#certs"


def test_fix_ref_prefixes_old_rows():
    assert links.fix_ref("meridian", "/vuln/CVE-1") == "/s/meridian/vuln/CVE-1"
    assert links.fix_ref("meridian", "/s/meridian/vuln/CVE-1") == "/s/meridian/vuln/CVE-1"
    assert links.fix_ref("meridian", "https://example.com/x") == "https://example.com/x"
    assert links.fix_ref("meridian", "") == "" and links.fix_ref("meridian", None) == ""
    assert links.fix_ref("meridian", "#") == ""


def test_user_link_rules(tmp_path):
    s, c = make_roles_db(tmp_path)
    own, mm, dd, vv, out = (user(c, n) for n in ("own", "mm", "dd", "vv", "out"))
    v_own, v_mm, v_dd = links.viewer(c, own), links.viewer(c, mm), links.viewer(c, dd)
    assert links.user(v_own, out["id"]) == f"/admin/users/{out['id']}"
    assert links.user(v_mm, dd["id"]) == f"/admin/users/{dd['id']}"       # a member of his server
    assert links.user(v_mm, "dd") == f"/admin/users/{dd['id']}"           # by username too
    assert links.user(v_mm, out["id"]) == ""                              # meridian only: not his
    assert links.user(v_dd, vv["id"]) == ""                               # a developer opens no one
    assert links.user(v_dd, dd["id"]) == "/me" and links.user(v_dd, "dd") == "/me"
    assert links.user(links.ANON, dd["id"]) == ""
    assert links.user(v_own, None) == "" and links.user(v_own, "nobody-such") == ""
    assert v_dd.staff is True and v_own.staff is True                     # fixture users are Redwood staff
    make_client(c, "vv")                                                  # users.staff = 0
    assert links.viewer(c, user(c, "vv")).staff is False
```

(`make_client` is imported from `tests.roles_fixture` with `make_roles_db, user`.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_links.py` — expected FAIL
  (`ModuleNotFoundError: No module named 'sentinel.links'`).

- [ ] **Step 3: Implement** `sentinel/links.py`. Rules:
  - `_q(v) = urllib.parse.quote(str(v), safe="")` for path segments; `ip()` uses `quote(addr, safe=":")`.
  - Query strings with `urllib.parse.urlencode` (so `+`, `/`, `:` are escaped). `findings(slug, **params)` drops
    values that are `None` or `""` and keeps the argument order.
  - Every server path is built with `nav.server_path(slug, path)`. `server(slug)` is `nav.server_path(slug, "/")`.
  - `container(slug, "", name)` returns `nav.server_path(slug, "/discovery#c-" + _q(name))` (the page arrives in
    plan 03). In this plan no template or module calls `container` with `key=""`: today every container sits in an
    area (a real project or a pseudo-area, `insights.Snapshot.areas`), so callers always pass `a.key` / the
    container's area key, and the crawler never meets `/discovery`.
  - `image(slug, image)` returns `"/software?" + urlencode({"q": image, "on": slug})` — the fleet page filtered to
    the server, the destination recon §4.3 names.
  - `cve(None, vid)` returns `"/urgent?" + urlencode({"q": vid})`.
  - `event(slug, e)` takes `e["id"]` when `e` is a mapping or `sqlite3.Row`, else `int(e)`; always
    `/s/<slug>/triage/event/<id>` (ruling S7). It never reads `e["ref"]`.
  - `fix_ref(slug, ref)`: `""` for `None`, `""`, `"#"`; unchanged when it starts with `/s/`, `http://`, `https://`;
    otherwise `nav.server_path(slug, ref)`.
  - `viewer(conn, user)`: `ANON` when `user` is `None`. `staff = auth.is_staff(user)`. `may` is
    `frozenset(r["id"] for r in members.admin_users(conn, user))` when `access.is_manager_anywhere(conn, user)`, else
    `frozenset()` — exactly the set `members.target_user` lets through, so a link never 404s. Import
    `sentinel.routes.members` inside the function (avoids an import cycle). `ids` is
    `{r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}`.
  - `user(viewer, who)`: resolve a `str` through `viewer.ids` (unknown name → `""`); `None` → `""`; the viewer's own
    id → `"/me"`; an id in `viewer.may` → `f"/admin/users/{id}"`; otherwise `""`.
  - Module docstring: "One URL per entity (design §9.1). Templates call these through the Jinja global `L`."

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_links.py` — expected PASS; then the whole suite.

- [ ] **Step 5: Commit**

```bash
git add sentinel/links.py tests/test_links.py
git commit -m "links: one URL function per entity"
```

### Task 2: `L`, `viewer` and `here` in every template

**Files:**
- Modify: `sentinel/web.py` (the template globals near `templates.env.globals["su"]`, near line 236 at 3efb823;
  function `render`, near line 528)
- Test: `tests/test_links.py`

**Interfaces:**
- Consumes: `sentinel.links` (Task 1).
- Produces: Jinja global `L` (the module `sentinel.links`); render context keys `viewer` (a `links.Viewer`) and
  `here` (the current server slug, `""` on fleet pages). A page that passes its own `viewer` or `here` keeps it
  (`setdefault`).

- [ ] **Step 1: Write the failing test** (append to `tests/test_links.py`):

```python
from sentinel import web
from tests.roles_fixture import as_user, roles_app


def test_templates_get_L_viewer_and_here(tmp_path):
    app, s, c = roles_app(tmp_path)
    env = web.templates.env if hasattr(web, "templates") else app.state.templates.env
    assert env.globals["L"] is links
    tc = as_user(app, "dd")
    r = tc.get("/s/redwood-staging/")
    assert r.status_code == 200
    ctx = r.context if hasattr(r, "context") else None
    if ctx is not None:
        assert ctx["here"] == "redwood-staging" and ctx["viewer"].username == "dd"
```

If `templates` is created inside `create_app` (not a module global), reach it the way `tests/test_style.py` or
`tests/test_route_modules.py` already do; the assertion on `env.globals["L"]` stays.

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_links.py::test_templates_get_L_viewer_and_here` —
  expected FAIL (`KeyError: 'L'`).

- [ ] **Step 3: Implement** in `sentinel/web.py`:
  - next to `templates.env.globals["su"] = …` add `templates.env.globals["L"] = links` and import `links` with the
    other `from . import …` names.
  - in `render`, inside the `try:` after `shell` is built (where `c` is open), add
    `ctx.setdefault("viewer", links.viewer(c, user))`; after the `try/finally` add
    `ctx.setdefault("here", shell["server"]["slug"] if shell.get("server") is not None else "")` and
    `ctx.setdefault("viewer", links.ANON)`.

- [ ] **Step 4: Run** the test — PASS; whole suite green.

- [ ] **Step 5: Commit** `git add sentinel/web.py tests/test_links.py && git commit -m "web: L, viewer and here in every template"`

### Task 3: Rich seed `tests/seed_rich.py`

**Files:**
- Create: `tests/seed_rich.py`
- Test: `tests/test_seed_rich.py`

**Interfaces:**
- Consumes: `tests.roles_fixture.roles_app(tmp_path, **kw) -> (app, s, c)`, `as_user(app, name)`, `user(c, name)`;
  `tests.test_scope_leaks.seed(c)` (events, actions `a1`/`b1`/`h1`, accepted risks, audit rows on redwood-staging);
  `tests.test_phase23.audit(**over)`, `write_audit(s, data)`; `tests.test_ui1b.ALERTS`, `add_alert(c, **repl)`,
  `sentinel.threats.store(c, rows)`; `tests.test_exposure_web.finding(site, key, sev="high", title=None)`,
  `sentinel.exposure.sync(c, srv, findings)`; `tests.test_indicators_ingest.finding(...)`, `payload(...)`,
  `tests.test_indicators_ui.AREAS_MAP` (or the mapping it builds), `sentinel.indicators.ingest(c, srv, p, areas)`.
- Produces: `ROLES = ("own", "mm", "dd", "vv")`, `ALPHA_SITE = "alpha.example.com"`,
  `seed_rich(c, s) -> dict` with keys `event_alpha`, `event_host`, `action_alpha`, `remedy`, `fp`, `site_alpha`,
  `exposure_fid`, `indicator`, and `rich_app(tmp_path, **kw) -> (app, s, c)` that calls `roles_app` then
  `seed_rich`. Plans 03–11 append seed lines at the end of `seed_rich` (add-only file).

- [ ] **Step 1: Write the failing test** `tests/test_seed_rich.py`:

```python
from tests.seed_rich import ALPHA_SITE, ROLES, rich_app
from tests.roles_fixture import as_user


def test_rich_seed_fills_every_page(tmp_path):
    app, s, c = rich_app(tmp_path)
    ids = app.state.seed if hasattr(app.state, "seed") else None
    assert ids and ids["fp"] == "SHA256:aaa" and ids["site_alpha"] == ALPHA_SITE
    tc = as_user(app, "own")
    base = "/s/redwood-staging"
    for path in ("/host", "/access", "/threats", "/host/exposure", "/host/indicators", "/actions",
                 f"/actions/{ids['action_alpha']}", f"/triage/event/{ids['event_alpha']}",
                 f"/access/key?fp=SHA256%3Aaaa", f"/host/exposure/site/{ALPHA_SITE}", "/project/alpha"):
        r = tc.get(base + path)
        assert r.status_code == 200, (path, r.status_code)
    assert "198.51.100.77" in tc.get(base + "/threats").text
    assert set(ROLES) == {"own", "mm", "dd", "vv"}
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_seed_rich.py` — expected FAIL (no module).

- [ ] **Step 3: Implement** `tests/seed_rich.py`:
  - `seed_rich(c, s)`: call `tests.test_scope_leaks.seed(c)`; then
    `c.execute("DELETE FROM accepted_risks WHERE reason = 'alpha-reason-ok'")` (keeps `A_CVE` on `alpha-php` open,
    so the fix plan, the Urgent list and the remedy carry a container of a project; `test_scope_leaks` does not use
    this seed); `write_audit(s, audit(hostname="redwood-staging"))`
    (its `ssh_keys` carry fingerprint `SHA256:aaa`, its `logins` the IP `198.51.100.1`); `threats.store(c, ALERTS)`
    and `add_alert(c, uuid="extra-1", ip="198.51.100.77", country="DE", severity="low", label="SSH brute force",
    created_at="2026-11-20T10:00:00+00:00")`; `exposure.sync(c, srv1, [finding(ALPHA_SITE, "git-head"),
    finding("beta.example.com", "dotenv")])` with `srv1 = servers.get(c, 1)`; one indicator on the alpha path
    through `indicators.ingest` as `tests/test_indicators_ui.py::app` does; `c.commit()`;
    `insights._cache.clear()`, `hostaudit._cache.clear()`.
  - Return the ids by reading them back: `event_alpha` = id of the event with title containing
    `alpha-event-ok`; `event_host` = `host-event-secret`; `action_alpha = "a1"`; `remedy` = the id of the
    `fixplan.build(c, 1, None, None)` remedy whose target is `alpha-php` (package `pkg-a`); `fp = "SHA256:aaa"`; `site_alpha = ALPHA_SITE`;
    `exposure_fid` = the id of the `git-head` finding; `indicator` = the id of the ingested indicator.
  - `rich_app(tmp_path, **kw)`: `app, s, c = roles_app(tmp_path, **kw)`; `app.state.seed = seed_rich(c, s)`;
    return `(app, s, c)`.
  - When `seed()` from `test_scope_leaks` or a helper above names its tables differently, keep the ids and the
    test above and adapt the calls.

- [ ] **Step 4: Run** the test — PASS; whole suite green.

- [ ] **Step 5: Commit** `git add tests/seed_rich.py tests/test_seed_rich.py && git commit -m "tests: rich seed for crawler and later plans"`

### Task 4: Crawler `tests/test_links_crawl.py` with the `KNOWN` list

**Files:**
- Create: `tests/test_links_crawl.py`

**Interfaces:**
- Consumes: `tests.seed_rich.rich_app`, `ROLES`; `tests.roles_fixture.as_user`; `app.routes` (FastAPI).
- Produces: `crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]`, `Page(status: int, url: str, html: str)`
  (NamedTuple), `links_of(html) -> list[str]`, `SKIP: tuple[str, ...]`, `ROUTE_ALLOW: dict[str, str]`,
  `KNOWN: list[str]`, `CAP = 2000`, `PER_PATH = 6`, test `test_crawl_every_role` (parametrized over `ROLES`),
  `test_every_get_route_reached`, `test_known_list_is_empty` (marked `xfail(strict=True)` until Task 25).

`KNOWN` is the honest list of broken links that later tasks remove: each entry is a regex matched against a problem
string (`"<status> <url> from <page>"`, `"dead fragment <url>#<frag> from <page>"`, `"href=# on <page>"`,
`"bare server path <href> on <page>"`). A problem that matches a `KNOWN` entry is tolerated; a `KNOWN` entry that
matches nothing fails the test, so every fix task must delete its entry in the same commit.

- [ ] **Step 1: Write the test** `tests/test_links_crawl.py`:

```python
"""Click every link as every role (design §9.1). Never POSTs."""
from __future__ import annotations

import re
from collections import deque
from html import unescape
from typing import NamedTuple
from urllib.parse import urldefrag, urlsplit

import pytest
from fastapi.routing import APIRoute

from sentinel import nav
from tests.roles_fixture import as_user
from tests.seed_rich import ROLES, rich_app

CAP = 2000
PER_PATH = 6
SKIP = ("/logout", "/static", "/probe/install-", "/host/indicators/sample/", "/ai/note")
HREF = re.compile(r'(?:href|data-href)="([^"]*)"')
FORM = re.compile(r'<form\b(?![^>]*method="post")[^>]*action="([^"]*)"', re.I)
IDS = re.compile(r'(?:id|data-panel)="([^"]+)"')
# GET routes no link points to on purpose: path -> reason
ROUTE_ALLOW = {
    "/search.json": "API for Ctrl+K",
    "/ai/note": "polled by app.js",
    "/healthz": "monitoring",
    "/login": "anonymous",
    "/totp": "login step",
    "/totp/setup": "login step",
    "/views": "saved views open from the views menu only when one exists",
}
# broken today; each fix task deletes its line (regex over the problem text)
KNOWN: list[str] = [
    r"href=# on .*",                                   # #1 events_feed
    r"dead fragment .*/host#protections",               # #2 fleet
]


class Page(NamedTuple):
    status: int
    url: str
    html: str


def links_of(html: str) -> list[str]:
    return [unescape(h) for h in HREF.findall(html) + FORM.findall(html)]


def _local(href: str) -> bool:
    return href.startswith("/") and not href.startswith("//")


def crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]:
    seen: dict[str, Page] = {}
    per: dict[str, int] = {}
    todo = deque(start)
    while todo and len(seen) < cap:
        url = todo.popleft()
        if url in seen or any(url.startswith(p) for p in SKIP) or "scope=" in url:
            continue
        path = urlsplit(url).path
        if per.get(path, 0) >= PER_PATH:
            continue
        per[path] = per.get(path, 0) + 1
        r = tc.get(url, follow_redirects=True)
        seen[url] = Page(r.status_code, str(r.url), r.text if "html" in r.headers.get("content-type", "") else "")
        for h in links_of(seen[url].html):
            if _local(h):
                todo.append(urldefrag(h)[0] or url)
    return seen


def problems(tc, pages: dict[str, Page]) -> list[str]:
    out = []
    ids_cache: dict[str, set] = {}
    for url, p in pages.items():
        if p.status >= 400:
            out.append(f"{p.status} {url} from crawl")
        if 'href="#"' in p.html:
            out.append(f"href=# on {url}")
        for h in links_of(p.html):
            if not _local(h):
                continue
            first = urlsplit(h).path.strip("/").split("/")[0]
            if first in nav.SERVER_PAGES and first and not h.startswith("/s/") and nav.is_server_page(h):
                out.append(f"bare server path {h} on {url}")
            base, frag = urldefrag(h)
            if frag and not frag.startswith("tab="):
                target = base or url
                if target not in ids_cache:
                    page = pages.get(target) or Page(0, target, tc.get(target, follow_redirects=True).text)
                    ids_cache[target] = set(IDS.findall(page.html))
                if frag not in ids_cache[target]:
                    out.append(f"dead fragment {target}#{frag} from {url}")
    return out


PATS = [re.compile(k) for k in KNOWN]
FOUND: dict[str, list[str]] = {}          # role -> problems, filled by test_crawl_every_role


@pytest.fixture(scope="module")
def rich(tmp_path_factory):
    return rich_app(tmp_path_factory.mktemp("crawl"))


@pytest.mark.parametrize("role", ROLES)
def test_crawl_every_role(rich, role):
    app, s, c = rich
    tc = as_user(app, role)
    pages = crawl(tc)
    assert len(pages) > 20
    FOUND[role] = problems(tc, pages)
    real = [p for p in FOUND[role] if not any(k.fullmatch(p) for k in PATS)]
    assert not real, "\n".join(sorted(set(real))[:40])


def test_known_entries_still_needed(rich):
    app, s, c = rich
    for role in ROLES:                     # standalone run: crawl here
        if role not in FOUND:
            tc = as_user(app, role)
            FOUND[role] = problems(tc, crawl(tc))
    found = [p for v in FOUND.values() for p in v]
    stale = [k.pattern for k in PATS if not any(k.fullmatch(p) for p in found)]
    assert not stale, f"KNOWN entries no longer needed, delete them: {stale}"


def test_every_get_route_reached(rich):
    app, s, c = rich
    reached: set[str] = set()
    for role in ROLES:
        for url in crawl(as_user(app, role)):
            reached.add(nav.split(urlsplit(url).path)[1] if url.startswith("/s/") else urlsplit(url).path)
    routes = {r.path for r in app.routes if isinstance(r, APIRoute) and "GET" in r.methods and "{" not in r.path}
    missing = sorted(p for p in routes - reached if p not in ROUTE_ALLOW and not p.startswith(("/static", "/probe/")))
    assert not missing, missing


@pytest.mark.xfail(strict=True, reason="Task 25 empties KNOWN")
def test_known_list_is_empty():
    assert KNOWN == []
```

Each role must show no problem outside `KNOWN`; `KNOWN` entries are checked for staleness over the union of all
roles (an entry only the owner triggers is still needed).

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_links_crawl.py` — expected FAIL with the real list
  of today's problems. Copy every problem that a later task of this plan fixes into `KNOWN` as a regex with the
  finding number as a comment (`# #17 vuln affected target`). A problem no task of this plan fixes is a bug in this
  plan: fix it in this task (with a test) or stop and report. Routes missing from `test_every_get_route_reached`
  that later tasks link (`/actions`, `/triage`, `/accepted`, `/fixed`, `/report`, `/host/exposure`, `/ip`, `/me`)
  go into `ROUTE_ALLOW` with the reason `"linked by Task 21"`; Task 21 deletes those lines.

- [ ] **Step 3: Run again** — PASS (problems all in `KNOWN`; `test_known_list_is_empty` XFAIL). Time it: the four
  roles together must stay under 60 s; when slower, lower `PER_PATH` to 4, never `CAP`.

- [ ] **Step 4: Run** the whole suite — green.

- [ ] **Step 5: Commit** `git add tests/test_links_crawl.py && git commit -m "tests: link crawler for every role, KNOWN list of today's broken links"`

### Task 5: `_otp.html` replaces six TOTP copies

**Files:**
- Create: `sentinel/templates/_otp.html`
- Modify: `sentinel/templates/action.html` (approve form near recon line 100, propagate form near line 129),
  `sentinel/templates/ip.html` (propagate form `#spread`, near line 50), `sentinel/templates/settings.html`
  (`{% set otp %}` near line 9), `sentinel/templates/probe_releases.html` (`{% set otp %}` near line 6),
  `sentinel/templates/user.html` (`{% set otp %}` near line 9)
- Test: `tests/test_otp_macro.py`

**Interfaces:**
- Produces: `{% from "_otp.html" import otp with context %}` and the macro

```jinja
{% macro otp(id="", big=false) -%}
```

  - `big=true` (approval cards): `<label for="{{ id }}">Authenticator code</label>` then
    `<input id="{{ id }}" class="inp otp big mono" type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" placeholder="{{ 'confirmed' if stepup_fresh else '••••••' }}"{% if not stepup_fresh %} required{% endif %}>`
    — the exact markup of `action.html` today.
  - `big=false` (inline, settings and admin forms): `<input{% if id %} id="{{ id }}"{% endif %} class="inp otp" type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"{% if not stepup_fresh %} required{% endif %} placeholder="{{ '2FA confirmed' if stepup_fresh else '2FA code' }}" aria-label="Authenticator code">`
    — the exact markup of the `{% set otp %}` copies today.
  - `stepup_fresh` comes from the caller's context (`with context`); missing means false.
- The login pages `totp.html` and `totp_setup.html` are a different form (7 chars with a space, autofocus) and stay
  as they are.

- [ ] **Step 1: Write the failing test** `tests/test_otp_macro.py`:

```python
from pathlib import Path

import jinja2

TEMPLATES = Path(__file__).resolve().parents[1] / "sentinel" / "templates"
LOGIN = {"totp.html", "totp_setup.html", "_otp.html"}


def _otp(**ctx):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=True)
    return env.get_template("_otp.html").make_module(ctx).otp


def test_one_otp_macro():
    copies = [p.name for p in TEMPLATES.rglob("*.html")
              if 'autocomplete="one-time-code"' in p.read_text() and p.name not in LOGIN]
    assert copies == []
    for name in ("action.html", "ip.html", "settings.html", "probe_releases.html", "user.html"):
        text = (TEMPLATES / name).read_text()
        assert '{% from "_otp.html" import otp with context %}' in text, name
        assert "{% set otp %}" not in text, name


def test_otp_macro_markup():
    big = str(_otp(stepup_fresh=False)(id="act-code", big=True))
    assert '<label for="act-code">Authenticator code</label>' in big
    assert 'id="act-code" class="inp otp big mono"' in big and " required" in big and "••••••" in big
    fresh = str(_otp(stepup_fresh=True)(id="act-code", big=True))
    assert " required" not in fresh and 'placeholder="confirmed"' in fresh
    small = str(_otp(stepup_fresh=False)())
    assert 'class="inp otp"' in small and 'aria-label="Authenticator code"' in small
    assert 'placeholder="2FA code"' in small and " id=" not in small
    assert 'placeholder="2FA confirmed"' in str(_otp(stepup_fresh=True)())
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_otp_macro.py` — expected FAIL
  (`TemplateNotFound: _otp.html`).

- [ ] **Step 3: Implement.**
  - Create `sentinel/templates/_otp.html` with the macro above (a one-line comment at the top:
    `{# The authenticator-code field of every approval and step-up form (design §9.2). #}`).
  - `action.html`: add the import line under the other `{% from … %}` lines; in the approve form replace the
    `<label for="act-code">…</label>` and the `<input id="act-code" …>` with `{{ otp(id="act-code", big=true) }}`;
    in the propagate form replace the `spread-code` label and input with `{{ otp(id="spread-code", big=true) }}`.
  - `ip.html`: the same for the `#spread` form (`{{ otp(id="spread-code", big=true) }}`).
  - `settings.html`, `probe_releases.html`, `user.html`: delete the `{% set otp %}…{% endset %}` line, add the
    import, and replace every `{{ otp }}` with `{{ otp() }}` (settings has 8, probe_releases 2, user 2 at
    3efb823 — `grep -n '{{ otp }}'` must print nothing afterwards).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_otp_macro.py tests/test_style.py
  tests/test_servers_admin_pages.py tests/test_members_pages.py` — PASS; then the whole suite (action approval
  tests post `code` exactly as before).
- [ ] **Step 5: Commit** `git add sentinel/templates/_otp.html sentinel/templates/action.html sentinel/templates/ip.html sentinel/templates/settings.html sentinel/templates/probe_releases.html sentinel/templates/user.html tests/test_otp_macro.py && git commit -m "ui: one _otp.html macro for every authenticator-code field"`

### Task 6: Tab registry `sentinel/projecthub.py`

**Files:**
- Create: `sentinel/projecthub.py`
- Test: `tests/test_projecthub.py`

**Interfaces:**
- Consumes: `access.can(conn, user, srv, perm, *, container=None, target_id=None) -> bool`
  (`sentinel/access.py`, near line 184).
- Produces (exact, design §9.2):

```python
@dataclass(frozen=True)
class Tab:
    id: str                    # url segment; "" = Overview
    label: str
    icon: str                  # name in icons.svg
    order: int
    perm: str = ""             # extra permission; "" = whoever sees the project
    build: Callable = None     # build(request, hub: Hub) -> dict (template context)
    template: str = ""         # "project/<id>.html", extends "project/_base.html"
    badge: Callable = None     # badge(hub) -> str | None, shown next to the label

@dataclass
class Hub:
    conn: sqlite3.Connection
    settings: object
    user: object               # sqlite3.Row of users
    srv: object                # sqlite3.Row of servers
    snap: object               # insights.Snapshot already .restrict()-ed to access.perm_scope
    area: dict                 # snap.areas_by_key[key]
    project: object = None     # row of `projects` (plan 03) or None (pseudo-area, or before plan 03)
    links: object = None       # row of `project_links` (plan 10) or None
    cache: dict = field(default_factory=dict)   # per-request memo shared by build() and badge()

TAB_ID = re.compile(r"^[a-z][a-z0-9-]{0,23}$")     # "" is allowed too (Overview)
def register_tab(tab: Tab) -> None
def get(tab_id: str) -> Tab | None
def ordered() -> list[Tab]                          # by (order, id)
def visible(hub: Hub) -> list[Tab]                  # ordered() filtered by may(hub, tab.perm)
def may(hub: Hub, perm: str) -> bool
def memo(hub: Hub, name: str, fn: Callable[[], object]) -> object
```

  - `register_tab` raises `ValueError` when `tab.id` is neither `""` nor matches `TAB_ID`, when the id is already
    registered (message `"tab already registered: <id>"`), when `tab.id` is one of the reserved segments
    `("container",)` (the container page lives at `/project/{key}/container/{name}`), when `tab.build` is `None`, or
    when `tab.template` is `""`.
  - `may(hub, "")` is `True`; any other perm is `access.can(hub.conn, hub.user, hub.srv, perm)`. Plan that adds
    `project=` to `access.can` (design §10, ruling S2) changes only this one function to pass
    `project=hub.area["key"]`.
  - `memo` stores `fn()` in `hub.cache[name]` on first use and returns it (so a badge and a build that need the
    same expensive value compute it once per request).
  - The registry is a module-level `dict[str, Tab]` named `_TABS`. Registration happens at import time of
    `sentinel/routes/project.py` (Task 7); tests that register a dummy tab remove it afterwards with
    `projecthub._TABS.pop("<id>")`.

- [ ] **Step 1: Write the failing test** `tests/test_projecthub.py`:

```python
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
        dev = Hub(c, s, user(c, "dd"), srv, None, {"key": "alpha"})
        assert t in projecthub.visible(own) and t not in projecthub.visible(dev)
        calls = []
        assert projecthub.memo(own, "x", lambda: calls.append(1) or 5) == 5
        assert projecthub.memo(own, "x", lambda: calls.append(1) or 6) == 5 and calls == [1]
    finally:
        projecthub._TABS.pop("zz-host", None)
```

(If `dd` has `host_view` in the roles fixture, use `vv` for the negative assertion; the point is one role with and
one without the permission.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_projecthub.py` — expected FAIL (no module).
- [ ] **Step 3: Implement** `sentinel/projecthub.py` with the names above and the module docstring
  "Project hub tabs (design §9.2): later plans register one Tab each in sentinel/routes/project.py."
- [ ] **Step 4: Run** the test — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/projecthub.py tests/test_projecthub.py && git commit -m "projecthub: tab registry"`

### Task 7: `sentinel/routes/project.py`: Overview tab and path tabs

The project page leaves `sentinel/web.py`. Its six client-side panels become six server-rendered path tabs, cut
verbatim out of `area.html` (link fixes come in Tasks 8–10 and 14, so this task changes no destination except the
in-page `#tab=` links, which become tab paths).

**Files:**
- Create: `sentinel/routes/project.py`, `sentinel/templates/project/_base.html`,
  `sentinel/templates/project/overview.html`, `project/fix.html`, `project/vulns.html`, `project/containers.html`,
  `project/sites.html`, `project/people.html` (all under `sentinel/templates/project/`)
- Delete: `sentinel/templates/area.html` (its content is split into the files above)
- Modify: `sentinel/web.py` — remove the `area` handler (`@app.get("/project/{key}")`, near line 856 at 3efb823);
  keep `project_mails` and `project_handlers` where they are; after the line
  `h.current_server, h.form_server, h.require = current_server, form_server, require` add
  `h.project_mails, h.project_handlers = project_mails, project_handlers` and, with the other route modules,
  `project_routes.register(app, h)       # project hub: /project/{key} and its path tabs`; add the import
  `from .routes import project as project_routes` next to `from .routes import report as report_routes`.
- Modify (moved content, assertions unchanged, only the URL changes): `tests/test_aiproj.py` (every GET of a
  project page that reads the fix prompt or the AI box: `"/project/shop"` → `"/project/shop/fix"`,
  `"/project/secret?server=meridian"` → `"/project/secret/fix?server=meridian"`, `"/project/sec-i-ret?server=meridian"` →
  `"/project/sec-i-ret/fix?server=meridian"`), `tests/test_sentinel.py` (near line 250: `composer.lock` is read from
  `tc.get("/project/shop/containers")`, `CVE-1` stays on the overview), `tests/test_area_domains.py` (near line 151:
  `/project/shop/sites`), `tests/test_roles_actions.py` (near lines 176-179: `/project/alpha/people`). Any other test
  that fails because it read a moved panel gets the same treatment, listed in the commit message.
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Consumes: `projecthub` (Task 6), `links.project` (Task 1), `web.grouped(where, limit, ...)` (module level in
  `sentinel/web.py`, near line 82; imported inside `register` as `from ..web import grouped`, the way
  `sentinel/routes/members.py` imports `EMAIL_RE`), `h.project_mails(conn, srv, key, user) -> list[str]`,
  `h.project_handlers(conn, srv, key, user) -> dict | None`, `projfix.gather(conn, settings, srv, snap, a)`,
  `projfix.render(pf, url)`, `ai.project_key(srv, key)`, `ai.view(conn, settings, key)`, `ai.RE_KEY`,
  `magentoadv.coverage(conn, a)`, `indicators routes .section(conn, settings, user, srv, key)`,
  `exposure routes .section(conn, user, srv, key)`, `hostaudit.load(settings, srv)`, `accepted.count_active`,
  `accepted.ACTIVE`.
- Produces (module `sentinel/routes/project.py`):

```python
_H = None                     # the h namespace, set by register()

def hub_for(request: Request, key: str, user, conn: sqlite3.Connection, srv) -> projecthub.Hub
    # snap = insights.snapshot(conn, srv["id"]).restrict(access.perm_scope(conn, user, srv));
    # area missing -> HTTPException(404, "Unknown project on this server.")
def area_rows(hub) -> list            # grouped P1-P3 findings of the area's tids, limit 60 (memo "rows")
def n_accepted(hub) -> int            # distinct accepted vulns on the area's tids (memo "n_accepted")
def fix_data(hub) -> dict             # {"fix_text", "upd_pkgs", "ai_v"} (memo "fix")
def tab_context(request, hub, tab: projecthub.Tab) -> dict
    # {"hub", "a", "key", "tab", "tabs", "slug", "ind", "exp", "urgent"} | tab.build(request, hub)
def register(app: FastAPI, h) -> None
```

  - Routes: `GET /project/{key}` → the tab `""`; `GET /project/{key}/{tab}` → that tab. Unknown tab id, or a tab
    whose `perm` the user lacks → `HTTPException(404, "Not found.")`. Both render `tab.template` through `h.render`
    with `conn=`, `srv=`, `snap=hub.snap` and `tab_context(...)`.
  - `tabs` in the context = `[(t, t.badge(hub) if t.badge else None) for t in projecthub.visible(hub)]`.
  - `urgent = (a["counts"][1] or 0) + (a["counts"][2] or 0)` (it was a `{% set %}` in `area.html`).
- Tabs registered at import time, under the comment `# ---- project tabs ----` (later plans add their line here):

| id | label | icon | order | template | build returns | badge |
|---|---|---|---|---|---|---|
| `""` | Overview | `overview` | 0 | `project/overview.html` | `rows` (first 5 of `area_rows`), `rank`, `n_areas`, `top`, `n_accepted`, `handled`, `mag` | — |
| `containers` | Containers | `box` | 20 | `project/containers.html` | `compose`, `images` | containers + lockfiles count |
| `fix` | Fix | `fix` | 50 | `project/fix.html` | `fix_data(hub)` | number of packages to update, or None |
| `vulns` | Vulnerabilities | `vulns` | 60 | `project/vulns.html` | `rows` (`area_rows`), `n_accepted` | `'{:,}'.format(a["total"])` when `a["tids"]`, else None |
| `sites` | Sites | `globe` | 130 | `project/sites.html` | `certs` | vhosts + internal vhosts count |
| `people` | People | `users` | 140 | `project/people.html` | `handled`, `mails` | — |

  Order slots kept free for later plans (add to Produces of those plans): `map` 10, `logs` 30, `traffic` 40,
  `config` 70, `data` 80, `git` 90, `actions` 100, `reports` 110, `history` 120 (Task 11 of this plan).
- `project/_base.html` (extends `base.html`, `{% set css = ['server'] %}{% set js = ['server'] %}`) has the blocks
  `title` (`{{ a.name }}`, plus ` · <tab label>` on a non-overview tab), `crumbs` (`Projects` → `L`-free
  `u('/projects')`, then the project name linked to `L.project(slug, key)` and `<b>tab label</b>` on a non-overview tab,
  or `<b>{{ a.name }}</b>` on the overview), `head` (eyebrow, h1, path, head buttons from `area.html` near lines
  9-19; the "What to update" button becomes `<a class="btn primary" href="{{ L.project(slug, key, 'fix') }}">`),
  `notes` (the indicator and exposure notes, `area.html` near lines 20-25), `tabbar`, `tab`. The tab bar is plain
  links, no `data-tabs` (no JavaScript needed):

```jinja
{% block tabbar %}<nav class="tabs" role="tablist" data-test="hub-tabs">
  {% for t, badge in tabs %}<a href="{{ L.project(slug, key, t.id) }}"{% if t.id == tab.id %} class="on" aria-current="page"{% endif %}>{{ ic(t.icon) }} {{ t.label }}{% if badge %} <span class="n">{{ badge }}</span>{% endif %}</a>{% endfor %}
</nav>{% endblock %}
```

  - Each tab template is the inside of the matching `<div data-panel="…">` of `area.html` (`overview`, `fix`,
    `vulns`, `work` → `containers.html`, `sites`, `people`), without that wrapper (a bare `data-panel` is hidden by
    `app.css` near line 269). Replace each `href="#tab=X" data-tab-link="X"` with
    `href="{{ L.project(slug, key, T) }}"` where `T` = `fix`, `containers` (for `work`), `sites`, `people`, `vulns`.
    A vulns tab for an area without `a.tids` shows
    `{{ empty('vulns', 'Nothing scanned', 'No image or lockfile of this project has been scanned yet.') }}`.

- [ ] **Step 1: Write the failing test** `tests/test_project_routes.py`:

```python
import re

from tests.roles_fixture import as_user, roles_app

BASE = "/s/redwood-staging/project"
TABS = ("", "containers", "fix", "vulns", "sites", "people")


def _get(tc, key, tab=""):
    return tc.get(f"{BASE}/{key}" + (f"/{tab}" if tab else ""))


def test_tab_roles(tmp_path):
    app, _, _ = roles_app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        tc = as_user(app, who)
        for tab in TABS:
            assert _get(tc, "alpha", tab).status_code == 200, (who, tab)
    dd, vv, v0 = as_user(app, "dd"), as_user(app, "vv"), as_user(app, "v0")
    for tab in TABS:
        assert _get(dd, "beta", tab).status_code == 200, tab          # S10: any project of his server
        assert _get(vv, "beta", tab).status_code == 404, tab          # viewer: assigned projects only
        assert _get(v0, "alpha", tab).status_code == 404, tab
    own = as_user(app, "own")
    assert _get(own, "alpha", "nope").status_code == 404
    assert _get(own, "alpha", "container").status_code == 404
    assert _get(own, "nope", "fix").status_code == 404


def test_one_tab_per_request(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    over = _get(own, "alpha").text
    assert 'data-test="hub-tabs"' in over and 'class="fixprompt' not in over
    fix = _get(own, "alpha", "fix").text
    assert 'class="fixprompt' in fix and "Project risk" not in fix
    work = _get(own, "alpha", "containers").text
    assert "alpha-php" in work and "Project risk" not in work
    for tab in TABS[1:]:
        assert f'href="{BASE}/alpha/{tab}"' in over, tab
    assert 'href="#tab=' not in over and "data-tab-link" not in over
    assert re.search(rf'<a href="{BASE}/alpha/fix" class="on" aria-current="page">', fix)
    assert f'<a href="{BASE}/alpha">alpha</a>' in fix                # crumb back to the overview


def test_old_project_urls_still_open(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    for old, new in (("/project/alpha", f"{BASE}/alpha"), ("/areas/alpha?x=1", f"{BASE}/alpha?x=1"),
                     ("/project/alpha/fix", f"{BASE}/alpha/fix")):
        r = own.get(old, follow_redirects=False)
        assert r.status_code == 307 and r.headers["location"] == new, old
    assert own.get("/project/alpha").status_code == 200
```

(Adapt the crumb assertion to the area's display name when `a.name` differs from the key in the fixture.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py` — expected FAIL (the tab paths
  are 404, `hub-tabs` missing).
- [ ] **Step 3: Implement** the module, the templates and the `web.py` lines above. In `area_rows`, keep the SQL of
  the old handler exactly (`grouped(f"server_id = ? AND priority <= 3 AND target_id IN ({marks})", 60)`); in
  `n_accepted`, the `COUNT(DISTINCT vuln_id)` query of the old handler, run only when `accepted.count_active` is
  non-zero; in `fix_data`, `projfix.gather` / `projfix.render` with the URL
  `settings.base_url + links.findings(slug, area=key, p=4, fix=1)`; `rank`, `n_areas`, `top`, `certs`, `compose`,
  `images` exactly as the old handler computed them.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_aiproj.py
  tests/test_backlog_ui.py tests/test_roles_pages.py tests/test_scope_leaks.py tests/test_links_crawl.py
  tests/test_style.py` — PASS; then the whole suite. The crawler now reaches the tab paths; nothing new may land
  outside `KNOWN`.
- [ ] **Step 5: Commit** `git add -A sentinel/routes/project.py sentinel/templates/project sentinel/templates/area.html sentinel/web.py tests/test_project_routes.py tests/test_aiproj.py tests/test_sentinel.py tests/test_area_domains.py tests/test_roles_actions.py && git commit -m "project hub: path tabs in sentinel/routes/project.py (tests read moved panels from their tab)"`

### Task 8: Fix and Vulnerabilities tabs

Fixes recon #6 (package link without its target), #7 ("more on the fix plan" opens the unfiltered plan) and gives a
project without scanned targets (a meta-only project, ruling S11) an honest empty state on both tabs.

**Files:**
- Modify: `sentinel/projfix.py` — in `gather`, the dict `f = {"target": r["target"], ...}` gains `"tid": r["tid"]`
  (add the key; nothing else changes, the fix prompt text does not read it).
- Modify: `sentinel/routes/project.py` — `fix_data(hub)`.
- Create: `sentinel/templates/project/_macros.html` with the macro `no_scan(a, project)`.
- Modify: `sentinel/templates/project/fix.html`, `sentinel/templates/project/vulns.html`.
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Produces: `fix_data(hub)["upd_pkgs"]` is `list[dict]` with keys `pkg: str`, `tid: int | None` — `tid` is the one
  target the package update belongs to in this project, `None` when the same package is updated in several targets.
  Macro `no_scan(a, project)` in `project/_macros.html`: the empty state of an area without `a.tids`. When
  `project` (the hub's `Hub.project`, `None` in this plan) has a `root` key, the text names that `project_roots`
  line: `Declared in project_roots: <code>{{ project.root }}</code>`. Plan 03 fills `Hub.project["root"]`.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_project_routes.py`):

```python
from jinja2 import Environment, FileSystemLoader

from tests.test_style import TEMPLATES      # Path to sentinel/templates


def test_fix_tab_packages_carry_their_target(tmp_path):
    app, _, _ = roles_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha", "fix").text
    pk = re.findall(r'href="(/s/redwood-staging/update\?pkg=[^"]+)"', html)
    assert pk, "the alpha fixture has at least one package to update"
    assert all("&amp;target=" in h or "&target=" in h for h in pk), pk
    assert 'href="/s/redwood-staging/fixplan"' not in html                     # #7: no unfiltered plan
    assert "more on the fix plan" not in html


def test_no_scan_empty_state():
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=True)
    m = env.get_template("project/_macros.html").module
    a = {"name": "meta", "tids": []}
    plain = str(m.no_scan(a, None))
    assert "Nothing of this project is scanned" in plain and "project_roots" not in plain
    named = str(m.no_scan(a, {"root": "shop /srv/shop"}))
    assert "Declared in project_roots: <code>shop /srv/shop</code>" in named
```

  (If the alpha fixture has no fixable package, seed one with the `tests/test_aiproj.py` helper that builds the
  fix prompt; the assertion stays.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py` — expected FAIL (links without
  `target`, missing macro file).
- [ ] **Step 3: Implement:**
  - `fix_data`: `tids_of = {}`; for `f in pf["fixes"]`, for `c in f["changes"]`:
    `tids_of.setdefault(c["pkg"], set()).add(f["tid"])`; `upd_pkgs = [{"pkg": p, "tid": next(iter(t)) if len(t) == 1
    else None} for p, t in tids_of.items()]` (insertion order kept, as the old `dict.fromkeys`).
  - `fix.html`, card "Packages to update": list every package (the `[:12]` cap and the "+ N more on the fix plan"
    link go: the tab is a page of its own now) as
    `<a class="feed-i" href="{{ L.pkg(slug, p.pkg, p.tid) }}">…<div class="t mono">{{ p.pkg }}</div>…</a>`.
    When `not a.tids`, the tab body is `{{ no_scan(a, hub.project) }}` instead of the fix prompt and the list.
  - `vulns.html`: when `not a.tids`, `{{ no_scan(a, hub.project) }}`; the "Include P4" and "N accepted" links use
    `L.findings(slug, area=key, p=4)` and `L.findings(slug, area=key, p=4, acc=1)`.
  - `_macros.html`:

```jinja
{% from "_m2.html" import empty %}
{% macro no_scan(a, project) -%}
{{ empty('folder', 'Nothing scanned', 'Nothing of this project is scanned yet: no container image and no lockfile.') }}
{%- if project and project.root %}<p class="small muted">Declared in project_roots: <code>{{ project.root }}</code></p>{% endif %}
{%- endmacro %}
```

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_aiproj.py tests/test_links_crawl.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/projfix.py sentinel/routes/project.py sentinel/templates/project tests/test_project_routes.py && git commit -m "project fix tab: package links keep their target; empty state without scans"`

### Task 9: Containers tab ("What runs")

Fixes recon #4 (image plain), #5 ("See them on the map" opens the whole map), #11 (Compose project and workdir
plain). The container name link (#3) arrives with its page in Task 13.

**Files:**
- Modify: `sentinel/templates/project/containers.html`, `sentinel/templates/map.html` (macro `box`: the `<g>` gets
  `id="{{ n.id }}"`; `mapview._node` already returns `"id"`)
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Consumes: `links.image`, `links.findings`; `mapview` node ids `a-<key>` (`mapview.build`, near line 59 at 3efb823).
- Produces: map node ids in the page: `id="a-<area key>"`, `id="c-<container name>"`, `id="l-<tid>"`,
  `id="e-<entry key>"` — later plans link to `/map#c-<name>`.

- [ ] **Step 1: Write the failing test** (append to `tests/test_project_routes.py`):

```python
def test_containers_tab_links(tmp_path):
    app, _, _ = roles_app(tmp_path)
    own = as_user(app, "own")
    html = _get(own, "alpha", "containers").text
    assert f'href="/s/redwood-staging/map#a-alpha"' in html                     # #5
    assert re.search(r'href="/software\?q=[^"]+&amp;on=redwood-staging"', html)  # #4 image
    mp = own.get("/s/redwood-staging/map").text
    assert 'id="a-alpha"' in mp and 'id="c-alpha-php"' in mp
```

  When the alpha fixture containers carry a compose project, also assert
  `'href="/s/redwood-staging/findings?project=' in html` (#11).
- [ ] **Step 2: Run** — expected FAIL.
- [ ] **Step 3: Implement** in `project/containers.html`:
  - "See them on the map": `href="{{ u('/map') }}#a-{{ key|urlencode }}"`.
  - Workloads table, "Image / file" cell of a container: `{% if c.image %}<a class="mono" href="{{ L.image(slug,
    c.image) }}" title="Where else this image runs">{{ c.image[:70] }}</a>{% endif %}`.
  - Images card: each image `<a href="{{ L.image(slug, i) }}">{{ i[:80] }}</a>`.
  - Compose card: the project name is `<a href="{{ L.findings(slug, project=p) }}">{{ p }}</a>` when `p`, the workdir
    stays plain text (a path on the server, no page); `/findings?project=` is the filter `findings` already takes.
  - `map.html`, macro `box`: `<g class="{{ n.cls }}" id="{{ n.id }}">`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_links_crawl.py tests/test_map*.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/templates/project/containers.html sentinel/templates/map.html tests/test_project_routes.py && git commit -m "project containers tab: image, compose and map links"`

### Task 10: Sites and People tabs

Fixes recon #8 (handler names plain, on the People tab; the Overview card follows in Task 14), #9 (internal vhosts
plain, public ones only external), #10 (certificates plain). Adds the `person` macro every later task uses for a
person's name.

**Files:**
- Modify: `sentinel/templates/_m2.html` (add the macro `person`; nothing else changes),
  `sentinel/templates/project/sites.html`, `sentinel/templates/project/people.html`
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Consumes: `links.user`, `links.site`, `links.cert`; context `viewer` (Task 2), `exp` (`exposure_routes.section`,
  whose `exp.sites` lists the sites that have an exposure page the user may open), `shell.perms.host_view`.
- Produces: macro `person(name, role="")` in `_m2.html`:

```jinja
{% macro person(name, role="") -%}
{%- set href = L.user(viewer, name) -%}
{%- if href %}<a href="{{ href }}">{{ name }}</a>
{%- elif viewer.staff or name == viewer.username %}{{ name }}
{%- else %}a {{ role or 'team member' }}{% endif -%}
{%- endmacro %}
```

  A non-staff viewer never sees another person's name through `person`; a staff viewer sees every name, linked when
  he may open the person's page.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_project_routes.py`):

```python
from tests.roles_fixture import make_client
from tests.seed_rich import ALPHA_SITE, rich_app


def test_people_tab_links_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    dd_id = c.execute("SELECT id FROM users WHERE username = 'dd'").fetchone()[0]
    html = _get(as_user(app, "own"), "alpha", "people").text
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in html
    assert f'<a href="/admin/users/{dd_id}">dd</a>' in html
    me = _get(as_user(app, "dd"), "alpha", "people").text
    assert '<a href="/me">dd</a>' in me


def test_people_tab_client_sees_no_names(tmp_path):
    app, s, c = roles_app(tmp_path)
    make_client(c, "dd")
    c.commit()
    html = _get(as_user(app, "dd"), "alpha", "people").text
    assert ">mm<" not in html and "a manager" in html
    assert '<a href="/me">dd</a>' in html


def test_sites_tab_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha", "sites").text
    assert f'href="/s/redwood-staging/host/exposure/site/{ALPHA_SITE}"' in html            # #9
    assert f'href="https://{ALPHA_SITE}" rel="noreferrer" target="_blank"' in html       # external icon link
    if 'data-test="certs"' in html:
        assert 'href="/s/redwood-staging/host#certs"' in html                             # #10
    vv = _get(as_user(app, "vv"), "alpha", "sites").text
    assert 'href="/s/redwood-staging/host#certs"' not in vv                                # no host_view
```

  If `ALPHA_SITE` is not one of alpha's vhosts in the fixture, Task 3's `seed_rich` already makes it one (its
  exposure finding is on alpha); keep the assertion.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `_m2.html`: add `person` as above (the file is imported `with context` by every page, so `viewer` and `L` are
    there; check the `{% from "_m2.html" import … with context %}` line of each template you touch and add
    `person` to it).
  - `people.html`: "Handled by" developers and managers print `{{ person(n, 'developer') }}` /
    `{{ person(n, 'manager') }}`; for a non-staff viewer the card shows `{{ n_dev }} developer(s) · {{ n_man }}
    manager(s)` under the names line (the counts are `handled.developers|length` / `handled.managers|length`). The
    "Users" link in "Mails go to" becomes `href="/admin/users"` only when `viewer.may` is not empty
    (`{% if viewer.may %}`), else the sentence is left out.
  - `sites.html`: each vhost (public and internal) is
    `{% if exp and h in exp.sites %}<a href="{{ L.site(slug, h) }}">{{ h }}</a>{% else %}{{ h }}{% endif %}`; a public
    vhost adds ` <a href="https://{{ h }}" rel="noreferrer" target="_blank" title="Open the site" aria-label="Open {{ h }}">{{ ic('external', 's') }}</a>`.
    The certificates card gets `data-test="certs"`; each `cn` is
    `{% if shell.perms.host_view %}<a href="{{ L.cert(slug) }}">{{ c.cn }}</a>{% else %}{{ c.cn }}{% endif %}`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_area_domains.py tests/test_roles_actions.py tests/test_links_crawl.py tests/test_style.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/templates/_m2.html sentinel/templates/project tests/test_project_routes.py && git commit -m "project sites and people tabs: entity links, no names for clients"`

### Task 11: History tab

The design's `history` tab (§9.2): the server timeline filtered to one project.

**Files:**
- Create: `sentinel/templates/_timeline.html` (macro `tl_rows(rows)`), `sentinel/templates/project/history.html`
- Modify: `sentinel/templates/timeline.html` (the `<div class="tl" data-test="timeline">…</div>` block moves into
  `tl_rows`; the page calls `{{ tl_rows(rows) }}`; output identical), `sentinel/routes/project.py` (register the tab)
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Consumes: `timeline.build(conn, srv, scope, can_host_act, days)`, `timeline.clamp_days`, `timeline.DEFAULT_DAYS`,
  `timeline.TYPES`, `access.Scope(tids, host, projects)`.
- Produces: tab `Tab(id="history", label="History", icon="history", order=120, template="project/history.html",
  build=history_build)`; `history_build(request, hub) -> dict` with `tl`, `rows`, `days`, `typ`, `type_labels`;
  macro `tl_rows(rows)` in `_timeline.html`.

- [ ] **Step 1: Write the failing test** (append to `tests/test_project_routes.py`):

```python
def test_history_tab_is_the_project_timeline(tmp_path):
    app, s, c = rich_app(tmp_path)
    for who in ("own", "dd", "vv"):
        html = _get(as_user(app, who), "alpha", "history").text
        assert 'data-test="timeline"' in html, who
        assert "alpha-event-ok" in html, who
        assert "host-event-secret" not in html, who
    beta = _get(as_user(app, "dd"), "beta", "history").text
    assert "alpha-event-ok" not in beta
    own = _get(as_user(app, "own"), "alpha", "history?days=30").text
    assert 'aria-current="true">30 days' in own
    assert "Audit" not in own and "CrowdSec" not in own
```

- [ ] **Step 2: Run** — expected FAIL (404 on `/history`).
- [ ] **Step 3: Implement:**
  - `history_build`: `days = timeline.clamp_days(int(request.query_params.get("days") or 0) or
    timeline.DEFAULT_DAYS)` (a non-number → `DEFAULT_DAYS`); `a = hub.area`;
    `scope = access.Scope(frozenset(a["tids"]), False, frozenset({a["key"]}))`;
    `tl = timeline.build(hub.conn, hub.srv, scope, False, days)` — `host=False` and `can_host_act=False` leave out
    host events, probe updates, CrowdSec and audit rows; `typ` from `?type=` when in `tl["types"]`; `rows` filtered by
    `typ`, capped at 200 (no pager on a tab).
  - `history.html` extends `project/_base.html`; block `tab`: the period switch of `timeline.html` (same `seg`
    markup, `qs(request, days=d)`), the type chips (same `fbar` markup), then
    `<section class="card flush">{% if rows %}{{ tl_rows(rows) }}{% else %}{{ empty('timeline', 'Quiet', 'Nothing
    recorded for this project in the last ' ~ days ~ ' days.') }}{% endif %}</section>`.
  - The area scope narrows, never widens: the hub already 404s for a user without the project (Task 7), and
    `timeline.build` filters every source by the scope it is given.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_timeline*.py tests/test_links_crawl.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/templates/_timeline.html sentinel/templates/timeline.html sentinel/templates/project/history.html sentinel/routes/project.py tests/test_project_routes.py && git commit -m "project hub: History tab"`

### Task 12: Old `#tab=` hashes and the AI poll prefix in `app.js`

Bookmarks and mails carry `/project/<key>#tab=fix`. The tabs are paths now, so the browser must move to the path.
Also fixes recon #64 (the AI poll fetches `/ai/note` outside the server space).

**Files:**
- Modify: `sentinel/static/v2/app.js` (function `tabFromHash`, near line 167 at 3efb823; function `poll` of the AI
  box, near line 302), `sentinel/templates/project/_base.html` (the tab bar `<nav>` gets
  `data-hub-base="{{ L.project(slug, key) }}"`)
- Test: `tests/test_project_routes.py`

**Interfaces:**
- Produces: `HUB_TABS` in `app.js` (old hash name → path tab), attribute `data-hub-base` on the hub tab bar; the JS
  variable `PREFIX` (`"/s/<slug>"` on a server page, `""` elsewhere) next to the palette's own prefix logic.

- [ ] **Step 1: Write the failing test** (append to `tests/test_project_routes.py`):

```python
from pathlib import Path

APP_JS = Path(__file__).parent.parent / "sentinel" / "static" / "v2" / "app.js"


def test_hash_map_in_app_js(tmp_path):
    js = APP_JS.read_text()
    assert ('var HUB_TABS = {overview: "", work: "containers", fix: "fix", vulns: "vulns", '
            'sites: "sites", people: "people"};') in js
    assert "location.replace(" in js and "data-hub-base" in js
    assert 'fetch("/ai/note' not in js and 'fetch(PREFIX + "/ai/note' in js
    app, _, _ = roles_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha").text
    assert f'data-hub-base="{BASE}/alpha"' in html
```

- [ ] **Step 2: Run** — expected FAIL.
- [ ] **Step 3: Implement** in `app.js`:
  - Near the top of the IIFE: `var PREFIX = (function () { var m = /^\/s\/([^/]+)/.exec(location.pathname); return m ? m[0] : ""; })();`
    (the same regex the palette uses near line 124; reuse `PREFIX` there too).
  - `var HUB_TABS = {overview: "", work: "containers", fix: "fix", vulns: "vulns", sites: "sites", people: "people"};`
  - First lines of `tabFromHash`:

```js
    var hub = document.querySelector('[data-hub-base]'), hm = /^tab=([a-z0-9-]+)$/.exec(location.hash.slice(1));
    if (hub && hm && Object.prototype.hasOwnProperty.call(HUB_TABS, hm[1])) {
      var t = HUB_TABS[hm[1]];
      location.replace(hub.dataset.hubBase + (t ? "/" + t : ""));
      return;
    }
```

  - `poll`: `fetch(PREFIX + "/ai/note?key=" + …)`.
  - No inline script, no new file.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_style.py tests/test_ai*.py` — PASS; whole suite green.
  Manual check (record in the commit message): open `/s/redwood-staging/project/<key>#tab=work` in a browser → lands
  on `/s/redwood-staging/project/<key>/containers`.
- [ ] **Step 5: Commit** `git add sentinel/static/v2/app.js sentinel/templates/project/_base.html tests/test_project_routes.py && git commit -m "app.js: old #tab= hashes open the path tab; AI poll stays in the server space"`

### Task 13: Container page shell

The page every container name links to: `/s/<slug>/project/<key>/container/<name>`. This plan gives it a header, the
facts the snapshot already has, the vulnerabilities summary and the restart/update forms; plans 04 and 05 add parts.
Fixes recon #3 (container name on the Containers tab) and makes the Workloads row open the container.

**Files:**
- Modify: `sentinel/projecthub.py` (add `Part`, `register_part`, `parts`; nothing removed),
  `sentinel/routes/project.py` (route and `container_of`), `sentinel/templates/project/containers.html`
- Create: `sentinel/templates/project/container.html`
- Test: `tests/test_container_page.py`

**Interfaces:**
- Produces (in `sentinel/projecthub.py`):

```python
@dataclass(frozen=True)
class Part:
    id: str                       # TAB_ID pattern; also the section's HTML id on the page
    label: str
    order: int
    template: str                 # included with the context of the container page
    build: Callable[[Request, Hub, dict], dict]   # (request, hub, container) -> extra context
    perm: str | None = None

def register_part(part: Part) -> None   # ValueError on bad id / duplicate id
def parts(hub: Hub) -> list[Part]       # ordered, filtered by may(hub, part.perm)
_PARTS: dict[str, Part]
```

- Produces (in `sentinel/routes/project.py`):
  - `container_of(hub, name: str) -> dict | None` — the container dict from `hub.area["containers"]` whose `name` is
    `name`.
  - Route `GET /project/{key}/container/{name}` → `project/container.html`; 404 `"Not found."` when the project is
    not visible (via `hub_for`) or the container is not in it. Context: everything of `tab_context` with the tab
    `containers` (so the tab bar shows Containers as current), plus `c` (the container), `parts` =
    `[(p, p.build(request, hub, c)) for p in projecthub.parts(hub)]`.
  - Crumbs: `Projects › <project> › Containers › <b>name</b>` (design §9.2).
- `project/container.html` sections: header (name, `L.image` link of the image, status, risk pill), "Vulnerabilities"
  (the open counts `cnts(c.counts)` and the links `L.target(slug, c.tid)` "All vulnerabilities" and
  `L.findings(slug, target=c.tid, fix=1, p=4)` "With a fix"; "Not scanned" when `not c.tid`), the restart/update forms
  moved as they are from the Workloads row (same POST `/actions/propose`, same `shell.may_container(c.name)` test),
  then `{% for p, ctx in parts %}<section class="card" id="{{ p.id }}"><div class="card-h"><h2>{{ p.label }}</h2></div>{% with x = ctx %}{% include p.template %}{% endwith %}</section>{% endfor %}`.

- [ ] **Step 1: Write the failing test** `tests/test_container_page.py`:

```python
from sentinel import projecthub
from tests.roles_fixture import as_user, roles_app

PAGE = "/s/redwood-staging/project/alpha/container/alpha-php"


def test_container_page_roles(tmp_path):
    app, _, _ = roles_app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        r = as_user(app, who).get(PAGE)
        assert r.status_code == 200, who
        assert "<b>alpha-php</b>" in r.text
        assert 'href="/s/redwood-staging/project/alpha/containers"' in r.text          # crumb Containers
    assert as_user(app, "vv").get("/s/redwood-staging/project/beta/container/beta-php").status_code == 404
    assert as_user(app, "own").get("/s/redwood-staging/project/alpha/container/beta-php").status_code == 404
    assert as_user(app, "own").get("/s/redwood-staging/project/alpha/container/nope").status_code == 404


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
```

  (`Hub` is built with the field order of Task 6; adapt the call if the order differs, keep the assertions.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_container_page.py` — expected FAIL.
- [ ] **Step 3: Implement** the registry, the route (declare it before `/project/{key}/{tab}` in `register`), the
  template; in `containers.html` the container name becomes `<a href="{{ L.container(slug, key, c.name) }}">{{ c.name
  }}</a>` and the row's `data-href` the same URL; the restart/update forms stay on the row too (one click less for the
  common case). The container name is `quote(name, safe="")` in the URL and FastAPI decodes it; names with `/` do not
  exist in Docker.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_container_page.py tests/test_project_routes.py tests/test_links_crawl.py tests/test_roles_actions.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/projecthub.py sentinel/routes/project.py sentinel/templates/project tests/test_container_page.py && git commit -m "container page shell under the project hub"`

### Task 14: Project Overview links and the findings back-link

Fixes recon #8 (Overview "Handled by" names), #12 ("Where the risk comes from" rows plain), #13 (findings page
eyebrow and crumb lose the project), #16 (filter pills plain), and the Overview "Websites" card (internal vhosts
plain, public ones only external — the same rule as #9) and #61 (project cards on `areas.html` and `mine.html`
encode the key differently).

**Files:**
- Modify: `sentinel/projecthub.py` (add `homes`), `sentinel/templates/areas.html` (card link near line 36),
  `sentinel/templates/mine.html` (card link near line 10), `sentinel/templates/project/overview.html`,
  `sentinel/templates/findings.html`, `sentinel/web.py` (function `findings`, near line 900 at 3efb823: add the context key `tgt_home`; nothing else changes)
- Test: `tests/test_project_routes.py`, `tests/test_findings_links.py`

**Interfaces:**
- Consumes: `person` (Task 10), `links.project`, `links.container`, `links.findings`, `links.site`.
- Produces: `projecthub.homes(snap) -> dict[int, tuple[str, str]]` (add to `sentinel/projecthub.py`) — container
  target id → `(area key, container name)` for every container with a `tid` in `snap.areas` (first area wins, as
  `fix_plan`'s `area_of`); later tasks pass it to templates as `homes`. `findings` page context
  `tgt_home = projecthub.homes(snap).get(target)` (`snap` is the scoped snapshot the handler already has; when it
  has none under that name, use `scoped_snap(request, user, conn, srv)`).

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_project_routes.py`:

```python
def test_overview_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = _get(as_user(app, "own"), "alpha").text
    assert 'href="/s/redwood-staging/findings?area=alpha&amp;kind=image"' in html            # #12
    assert 'href="/s/redwood-staging/findings?area=alpha&amp;kind=lockfile"' in html
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in html                                # #8
    assert f'href="/s/redwood-staging/host/exposure/site/{ALPHA_SITE}"' in html              # Websites card
    cards = as_user(app, "own").get("/s/redwood-staging/projects").text
    assert 'href="/s/redwood-staging/project/alpha"' in cards                               # #61 one encoding
    assert 'href="/s/redwood-staging/project/alpha"' in as_user(app, "dd").get("/mine").text
```

  Create `tests/test_findings_links.py`:

```python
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
```

  (Use the area's display name if it differs from the key; use the target name the fixture gives the alpha
  container's image target if it is not `alpha-php`.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_findings_links.py` —
  expected FAIL.
- [ ] **Step 3: Implement:**
  - `overview.html`:
    - "Where the risk comes from": the "Container images" row label becomes
      `<a href="{{ L.findings(slug, area=key, kind='image') }}"><b>Container images</b></a>`, the "Dependencies" row
      `<a href="{{ L.findings(slug, area=key, kind='lockfile') }}"><b>Dependencies</b></a>` (the `kind` values the
      findings filter accepts; if the target kinds are named differently in `targets.kind`, use those and change the
      test the same way).
    - Legend and "At a glance" links: `L.findings(slug, area=key, p=p)`, `L.findings(slug, area=key, p=2)`,
      `L.findings(slug, area=key, p=4, acc=1)`; "with a fix" → `L.project(slug, key, 'fix')`, "containers" →
      `L.project(slug, key, 'containers')`.
    - "Handled by": `<b>{{ person(n, 'manager') }}</b>` / `<b>{{ person(n, 'developer') }}</b>`; "All" → People tab.
    - "Websites": each vhost as in `sites.html` (Task 10): the site page link when `exp and h in exp.sites`, plus the
      external icon link for a public one; "All" → Sites tab.
    - "Top vulnerabilities here" "All" → Vulnerabilities tab.
  - `areas.html` card `href="{{ L.project(here, a.key) }}"`; `mine.html` card `href="{{ L.project(g.s.slug, a.key) }}"`
    (`links.project` quotes the key once, #61).
  - `findings.html`:
    - eyebrow: `· project <a href="{{ L.project(here, ar.key) }}">{{ ar.name }}</a>`; for a target with `tgt_home`:
      `· <a href="{{ L.container(here, tgt_home[0], tgt_home[1]) }}">{{ tgt.name }}</a>`.
    - `{% block crumbs %}`: when `ar`: `<a href="{{ u('/projects') }}">Projects</a><a href="{{ L.project(here,
      ar.key) }}">{{ ar.name }}</a><b>Vulnerabilities</b>`; when `tgt_home`: `Projects › project › Containers ›
      container › <b>Vulnerabilities</b>` with `L.project(here, k)`, `L.project(here, k, 'containers')`,
      `L.container(here, k, n)`; otherwise the default (`<b>{{ self.title() }}</b>`).
    - Active filter pills (#16): the target pill label is a link to the container page when `tgt_home`, else plain;
      the package pill label `<a href="{{ L.pkg(here, f.pkg, f.target or None) }}">{{ f.pkg }}</a>`; the compose
      project pill stays plain (a filter value, no page). The ✕ remove links stay.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py tests/test_findings_links.py tests/test_backlog_ui.py tests/test_links_crawl.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/projecthub.py sentinel/templates/project/overview.html sentinel/templates/findings.html sentinel/web.py tests/test_project_routes.py tests/test_findings_links.py && git commit -m "project overview and findings: links back to project, container, people and sites"`

### Task 15: Shared macros: event feed and vulnerability table

Fixes recon #1 (`events_feed` writes `href="#"` and server paths without `/s/`), #14 (package names in `vtable` are
filters only), #15 (the Targets count is plain). Every page using these macros gets the fix at once.

**Files:**
- Modify: `sentinel/templates/_m2.html` (macros `events_feed`, `vtable`), `sentinel/templates/dashboard.html` (its own
  event row near recon line 133), `sentinel/templates/vuln.html` (add `id="where"` to the "Affected now" card —
  the destination of the Targets count), `tests/test_links_crawl.py` (delete the `KNOWN` line `r"href=# on .*"`)
- Test: `tests/test_macros_links.py`

**Interfaces:**
- Consumes: `links.event`, `links.pkg`, `links.cve`; context `here`.
- Produces: `events_feed(events, empty_text=…, slug=none)` — an event links to `L.event(slug or e.slug or here, e)`;
  without any server slug the row is a `<div class="feed-i">` (no link). `vtable(…)` unchanged signature; package
  names link to `L.pkg(here, p)` (the filter `fv` stays next to it as a small icon when `clickf`); the Targets cell is
  `<a href="{{ u('/vuln/' ~ r.vuln_id) }}#where">{{ r.ntargets }}</a>`; on a fleet page (`here == ""`) packages and
  targets stay plain text.

- [ ] **Step 1: Write the failing test** `tests/test_macros_links.py`:

```python
import re

from tests.seed_rich import rich_app
from tests.roles_fixture import as_user


def test_event_feed_links_to_triage(tmp_path):
    app, s, c = rich_app(tmp_path)
    ev = app.state.seed["event_host"]
    html = as_user(app, "own").get("/s/redwood-staging/host").text
    assert f'href="/s/redwood-staging/triage/event/{ev}"' in html
    assert 'href="#"' not in html


def test_vtable_package_and_targets_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/findings?p=4").text
    assert re.search(r'<a href="/s/redwood-staging/update\?pkg=[^"]+">', html)
    assert re.search(r'href="/s/redwood-staging/vuln/[^"#]+#where"', html)
    vuln = re.search(r'href="(/s/redwood-staging/vuln/[^"#]+)#where"', html).group(1)
    assert 'id="where"' in as_user(app, "own").get(vuln).text
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_macros_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `events_feed`: `{% set s = slug or e.slug or here %}{% if s and e.id %}<a class="feed-i" href="{{ L.event(s, e)
    }}">…</a>{% else %}<div class="feed-i">…</div>{% endif %}` with the same inner markup. `e.ref` is no longer read
    here (ruling S7: the triage page shows the ref as its own link, through `links.fix_ref`).
  - `dashboard.html`: its event row uses `L.event(e.slug, e)` when the row carries a slug (the fleet query selects
    `s.slug`; add `s.slug` to the SELECT in the dashboard handler if missing), else a `<div>`.
  - `vtable`: the Packages cell
    `{% for p in (r.pkgs or '').split(',') if p %}{% if here %}<a href="{{ L.pkg(here, p) }}">{{ p }}</a>{% if clickf %}<a class="fv-in sm" href="{{ fadd(request, 'pkg', p) }}" title="Only {{ p }}" aria-label="Only {{ p }}">{{ ic('filter', 's') }}</a>{% endif %}{% else %}{{ p }}{% endif %}{{ ', ' if not loop.last }}{% endfor %}`;
    the Targets cell as above when `here`.
  - `vuln.html`: the "Affected now" `<section class="card flush">` gets `id="where"`.
  - `vtable`, accepted tag tooltip: ` ({{ a.created_by }})` only `{% if viewer.staff %}` (client rule).
  - `tests/test_links_crawl.py`: delete `r"href=# on .*",` from `KNOWN`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_macros_links.py tests/test_links_crawl.py tests/test_filters*.py` — PASS; whole suite green. An existing test that asserted the old `fv` package markup in `vtable` is updated in this commit.
- [ ] **Step 5: Commit** `git add sentinel/templates/_m2.html sentinel/templates/dashboard.html sentinel/templates/vuln.html tests/test_macros_links.py tests/test_links_crawl.py && git commit -m "macros: events open triage, packages and target counts are links"`

### Task 16: Vulnerability page and Urgent page

Fixes recon #17 (affected row opens the target list and drops the CVE), #18 (package plain), #19 (Fixed target,
accepted target and "By" user plain), #20 (fact cards plain), #47 (Urgent CVE row opens an arbitrary server), #48
(by-server row drops `q` and `pkg`), and the Urgent Targets count (#15 on this page).

**Files:**
- Modify: `sentinel/web.py` (function `vuln`, near line 1062 at 3efb823: add context `homes`, `resolved` selects
  `f.target_id` already through `f.*`; function `urgent_page`, near line 1160: no change in data), `sentinel/templates/vuln.html`,
  `sentinel/templates/urgent.html`
- Test: `tests/test_vuln_links.py`

**Interfaces:**
- Consumes: `projecthub.homes` (Task 14), `links.target`, `links.container`, `links.pkg`, `links.cve`, `person` (Task 10).
- Produces: `vuln.html` context `homes: dict[int, tuple[str, str]]` (from the restricted `snap` the handler builds).
  Urgent CVE rows open `L.cve(None, vid)` (fleet: `/urgent?q=<vid>`) when the CVE sits on more than one server, and
  the server's own vulnerability page `L.cve(o.servers[0].s.slug, vid)` when on one server only.

- [ ] **Step 1: Write the failing test** `tests/test_vuln_links.py`:

```python
import re

from tests.seed_rich import rich_app
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, as_user


def test_affected_rows_open_container_with_the_cve(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get(f"/s/redwood-staging/vuln/{A_CVE}").text
    assert 'data-href="/s/redwood-staging/project/alpha/container/alpha-php"' in html     # #17 container target
    tid = c.execute("SELECT id FROM targets WHERE name = 'host-os'").fetchone()[0]
    host = tc.get(f"/s/redwood-staging/vuln/{H_CVE}").text
    assert f'data-href="/s/redwood-staging/findings?target={tid}&amp;p=3&amp;q={H_CVE}"' in host   # #17 other target
    assert re.search(r'<a href="/s/redwood-staging/update\?pkg=pkg-a&amp;target=\d+">pkg-a</a>', html)   # #18
    assert '<a href="#where">' in html and 'id="where"' in html                          # #20 Targets hit
    acc = tc.get(f"/s/redwood-staging/vuln/{B_CVE}").text
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in acc                                # #19 By


def test_urgent_rows(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get("/urgent").text                       # P1 + P2: the CRITICAL findings with a fix are P2
    assert f'data-href="/s/redwood-staging/vuln/{A_CVE}"' in html                          # #47 one server: its page
    assert 'data-href="/s/meridian/vuln/CVE-2099-0005"' in html
    c.execute("INSERT INTO targets(server_id, kind, name) SELECT 2, kind, name FROM targets WHERE name = 'alpha-php'")
    tid2 = c.execute("SELECT MAX(id) FROM targets").fetchone()[0]
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen)"
              " SELECT ?, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen FROM findings"
              " WHERE vuln_id = ?", (tid2, A_CVE))
    c.commit()
    two = tc.get("/urgent").text
    assert f'data-href="/urgent?q={A_CVE}"' in two                                       # #47 two servers: fleet
    g = tc.get("/urgent?group=server&q=CVE-2099&pkg=pkg-a").text
    assert 'data-href="/s/redwood-staging/findings?p=2&amp;q=CVE-2099&amp;pkg=pkg-a"' in g   # #48
```

  (Priority comes from the `v_findings` view, `sentinel/db.py` near line 268: CRITICAL with a fixed version = P2.
  The two `INSERT`s copy the alpha finding to a target on meridian so one CVE sits on two servers; when `findings` has
  more NOT NULL columns, copy them in the same `SELECT`.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_vuln_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `vuln.html` "Affected now" row: `{% set h = homes.get(r.target_id) %}{% set to = L.container(here, h[0], h[1])
    if h else L.target(here, r.target_id, q=vuln_id) %}` → `data-href="{{ to }}"` and the name link `href="{{ to
    }}"`; package cell `<a href="{{ L.pkg(here, r.pkg, r.target_id) }}">{{ r.pkg }}</a>`.
  - Fact card "Targets hit": value `<a href="#where">{{ n_targets }}</a>`. The other four cards (Severity, CVSS,
    EPSS, Published) describe the CVE itself, not a list: they stay plain (§3 rule "every tile number links to the
    list it counts" does not apply to them — recorded in the Self-review).
  - "Fixed" list: `<b>{{ r.target }}</b>` → the same `to` rule with `r.target_id`.
  - Accepted risk table: Scope target → same rule with `a.target_id`; By → `{{ person(a.created_by, 'teammate') }}`.
    Also the accepted tag tooltip on the affected row: ` ({{ ac.created_by }})` only when `viewer.staff`.
  - `urgent.html` CVE rows: replace `{% set first = o.servers[0].s %}` and both `su(first, '/vuln/' …)` by
    `{% set to = L.cve(o.servers[0].s.slug, o.vuln_id) if o.servers|length == 1 else L.cve(None, o.vuln_id) %}`;
    the package cell `{{ fv('pkg', x) }}` keeps the filter (fleet page: the package has no single server; §4.3 fleet
    package = `/software?q=`), so add before it `<a href="/software?q={{ x|urlencode }}">{{ x }}</a>` and make `fv`
    the small filter icon; the Targets cell `<a href="{{ to }}#where">{{ o.targets }}</a>` when one server, else
    plain.
  - `urgent.html` by-server rows: the `href` gets `~ ('&q=' ~ (q|urlencode) if q else '') ~ ('&pkg=' ~ (pkg|urlencode)
    if pkg else '')` (the findings page accepts both parameters); the Targets cell `<a href="{{ href }}">{{ a.targets }}</a>`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_vuln_links.py tests/test_links_crawl.py tests/test_urgent*.py tests/test_accept*.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/web.py sentinel/templates/vuln.html sentinel/templates/urgent.html tests/test_vuln_links.py && git commit -m "vulnerability and urgent pages: rows open the container, the package, the right server"`

### Task 17: Fix plan, fix plan item and update pages

Fixes recon #21 (package opens two different places), #22 (target and project plain), #23 (tiles and chips without
href), #24 (fix plan item: target and container names plain), #25 (fix plan item: stat cards and package plain),
#26 (update page crumb always "Fix plan"), #27 (update page KEV and Max EPSS not clickable).

**Files:**
- Modify: `sentinel/web.py` (functions `fix_plan` near line 966, `fix_plan_item` near line 981, `pending_update` near
  line 998 at 3efb823: each adds context `homes`; `pending_update` adds `home` = the project of the target),
  `sentinel/templates/fixplan.html`, `sentinel/templates/fixplan_item.html`, `sentinel/templates/update.html`
- Test: `tests/test_fixplan_links.py`

**Interfaces:**
- Consumes: `projecthub.homes`, `links.pkg`, `links.container`, `links.project`, `links.target`, `links.findings`.
- Produces: `fixplan_item.html` gets `id="cves"` on its CVE list section; `update.html` crumbs
  `Projects › <project> › Fix › <b>pkg</b>` when `target` is a container of a visible project (`home = homes.get(target)`),
  else the old `Fix plan › <b>pkg</b>`.

- [ ] **Step 1: Write the failing test** `tests/test_fixplan_links.py`:

```python
import re

from tests.seed_rich import rich_app
from tests.roles_fixture import H_CVE, as_user

S = "/s/redwood-staging"


def test_fix_plan_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get(f"{S}/fixplan").text
    assert 'href="/s/redwood-staging/project/alpha"' in html                                  # #22 project
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in html              # #22 target
    assert 'href="#tab=todo"' in html                                                       # #23 Patch updates
    c.execute("UPDATE findings SET fixed = '' WHERE vuln_id = ?", (H_CVE,))                # host-os: no fix yet
    c.commit()
    tid = c.execute("SELECT id FROM targets WHERE name = 'host-os'").fetchone()[0]
    nf = tc.get(f"{S}/fixplan").text
    assert f'data-href="/s/redwood-staging/update?pkg=pkg-h&amp;target={tid}"' in nf          # #21 one destination
    assert f'<a class="mono" href="/s/redwood-staging/update?pkg=pkg-h&amp;target={tid}">pkg-h</a>' in nf
    assert '<a class="chip warn" href="#tab=nofix">' in nf                                  # #23 chip


def test_kev_chip_links_to_the_list():
    from tests.test_style import TEMPLATES
    # the seed has no KEV finding; the chip is checked in the template source
    assert "L.findings(here, kev=1, p=4, fix=1)" in (TEMPLATES / "fixplan.html").read_text()   # #23 KEV chip


def test_fix_plan_item_and_update(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    rid = app.state.seed["remedy"]
    item = tc.get(f"{S}/fixplan/{rid}").text
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in item              # #24
    assert 'id="cves"' in item and 'href="#cves"' in item                                   # #25
    m = re.search(r'href="(/s/redwood-staging/update\?pkg=[^"]+&amp;target=\d+)"', item)
    assert m                                                                                # #25 package
    up = tc.get(m.group(1).replace("&amp;", "&")).text
    assert '<a href="/s/redwood-staging/project/alpha/fix">Fix</a>' in up                     # #26 crumb
    assert up.count('href="#cves"') >= 3                                                    # #27
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_fixplan_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `fixplan.html`:
    - stat "Patch updates": href `#tab=todo` (the to-do list it counts; the list is the default tab of the page).
    - chip "exploited in the wild": `<a class="chip bad" href="{{ L.findings(here, kev=1, p=4, fix=1) }}">…</a>`;
      chip "findings have no fix yet": `<a class="chip warn" href="#tab=nofix">…</a>`.
    - remedy row: the project `{% elif r.project %} · {{ r.project }}` stays text (a compose name, not a project);
      `<a href="{{ u('/project/' ~ a.key) }}">` → `<a href="{{ L.project(here, a.key) }}">`; the target name
      (the `r.target` shown in the row) → `L.container(here, *homes[r.tid])` when `r.tid in homes`, else
      `L.target(here, r.tid)`.
    - "No fix yet" table: row `data-href` and the package link become one destination
      `L.pkg(here, g.pkg, g.tid)`; the target name → the container/target rule with `g.tid`; `g.project` stays a
      sub-line text (compose name).
  - `fixplan_item.html`:
    - the four stat cards: P1 closed, P2 closed, P3 + P4 → `<a href="#cves">` around the value; Packages →
      `<a href="#pkgs">` and the package table section gets `id="pkgs"`; the CVE list section gets `id="cves"`.
    - Touches: Target `{{ r.kind }} <a class="mono" href="{{ L.target(here, r.tid) }}">{{ r.target }}</a>`;
      Containers `<a class="mono" href="{{ L.container(here, a.key, c.name) }}">{{ c.name }}</a>`; Projects
      `L.project(here, a.key)`; "Mails go to" stays (shown only to members-permission holders already).
    - "Why" table package cell: `<a href="{{ L.pkg(here, v.pkg, r.tid) }}">{{ v.pkg }}</a>`; `pkgrow` first cell
      `<a href="{{ L.pkg(here, k.pkg, r.tid) }}"><b>{{ k.pkg }}</b></a>`.
  - `update.html`: crumbs
    `{% block crumbs %}{% if home %}<a href="{{ u('/projects') }}">Projects</a><a href="{{ L.project(here, home[0]) }}">{{ home[1] }}</a><a href="{{ L.project(here, home[0], 'fix') }}">Fix</a>{% else %}<a href="{{ shell.back.url }}">Fix plan</a>{% endif %}<b>{{ d.pkg }}</b>{% endblock %}`
    (show the area's display name: the handler passes `home = (key, snap.areas_by_key[key]["name"])`, the template
    prints `home[1]`); stats "Exploited (KEV)" and "Max EPSS" get
    href `#cves`.
  - `web.py`: `fix_plan`, `fix_plan_item`, `pending_update` build `homes = projecthub.homes(snap)` from the scoped
    snapshot each already has (or `scoped_snap(request, user, conn, srv)`); `pending_update` passes
    `home = (k, snap.areas_by_key[k]["name"])` with `k = homes[int(target)][0]` when `target` parses as an int and
    is in `homes`, else `None`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_fixplan_links.py tests/test_links_crawl.py tests/test_fixplan*.py tests/test_update*.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/web.py sentinel/templates/fixplan.html sentinel/templates/fixplan_item.html sentinel/templates/update.html tests/test_fixplan_links.py && git commit -m "fix plan pages: one destination per package, containers and projects linked"`

### Task 18: Inventory, End of life and Software pages

Fixes recon #28 (running containers: name, vhost, image, ports plain), #29 (target name opens a findings list),
#30 ("Where do we run…" leaves the server space unmarked), #31 (project dir and lockfiles plain), #32 (EOL "Where" and
project plain), #33 (EOL tiles without href), #49 (Software: package/image and container plain), #50 (Software
"where" opens findings), #51 (Software tiles Products / Versions without href).

**Files:**
- Modify: `sentinel/eol.py` (inner function `add` of `items`, near line 258 at 3efb823: two keyword parameters
  added, nothing removed), `sentinel/web.py` (functions `targets` near line 1133, `end_of_life` near line 1149,
  `software_page` near line 1108: context `homes`; for `software_page` a dict per visible server slug),
  `sentinel/templates/targets.html`, `sentinel/templates/eol.html`, `sentinel/templates/software.html`
- Test: `tests/test_inventory_links.py`

**Interfaces:**
- Produces: EOL rows carry `"tid": int | None` and `"area": str | None` (area key):
  `add(kind, item, where, project, product, version, note="", match=None, label=None, *, tid=None, area=None)`;
  image rows pass `tid=t["id"], area=key_of.get(t["id"])` (`key_of` built next to `project_of` with `a["key"]`),
  Magento rows pass `area=a["key"]`. `eol.html` gets `id="needs"` on the "Needs a plan" section and `id="rest"` on
  the "Supported and unknown" section. `software.html` gets `id="g-<n>"` on every group (the tile anchors).
  Software context `homes: dict[str, dict[int, tuple[str, str]]]` (server slug → `projecthub.homes` of that server's
  scoped snapshot; only the servers whose rows are on the page).

- [ ] **Step 1: Write the failing test** `tests/test_inventory_links.py`:

```python
from tests.seed_rich import rich_app
from tests.roles_fixture import as_user

S = "/s/redwood-staging"
CPAGE = "/s/redwood-staging/project/alpha/container/alpha-php"


def test_inventory_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/targets").text
    assert f'data-href="{CPAGE}"' in html                                                   # #29
    assert f'<a href="{CPAGE}"><b>alpha-php</b></a>' in html                                # #28 name
    assert 'href="/software?q=' in html                                                     # #28 image
    assert 'title="Opens the fleet-wide software search"' in html                           # #30


def test_eol_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/eol").text
    assert 'href="#needs"' in html and 'href="#rest"' in html                               # #33
    assert 'id="needs"' in html


def test_software_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/software?q=pkg-a").text
    assert 'href="/s/redwood-staging/update?pkg=pkg-a&amp;target=' in html                    # #49 package
    assert f'href="{CPAGE}"' in html                                                        # #50 where
    cat = as_user(app, "own").get("/software").text
    assert 'href="#g-1"' in cat and 'id="g-1"' in cat                                       # #51
```

  (When the rich seed's image target names are not containers of alpha in `/targets`, the first test picks the
  name the "Running containers" table shows for `alpha-php`; keep the destination.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_inventory_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `targets.html`: target rows → `{% set h = homes.get(t.id) %}{% set to = L.container(here, h[0], h[1]) if h else
    L.target(here, t.id) %}` for `data-href` and the name link; project links `L.project(here, t.area.key)`;
    Running containers: name `{% if ca %}<a href="{{ L.container(here, ca.key, c.name) }}"><b>{{ c.name }}</b></a>{% else %}<b>{{ c.name }}</b>{% endif %}`,
    vhost `L.site(here, c.virtual_host)` when it is in the exposure site list the handler passes (`sites` =
    `exposure_routes.section(conn, user, srv, None)["sites"]` or an empty list), image
    `<a class="mono" href="{{ L.image(here, c.image) }}">{{ c.image }}</a>`, ports stay text (no page per port);
    projects table: path `<a href="{{ L.project(here, pa.key) }}">{{ p.path }}</a>` when `pa`, lockfiles each
    `L.target(here, tid)` when the lockfile target exists in `snap.targets_of("lockfile")` with that path (handler
    passes `lock_tid: dict[str, int]` path → tid), else text; "Where do we run…" button
    `<a class="btn" href="/software?on={{ here }}" title="Opens the fleet-wide software search">`.
  - `eol.py` `add` parameters as in Interfaces, rows get `"tid"` and `"area"`.
  - `eol.html`: tiles get href `#needs` (End of life, Ending soon) and `#rest` (Supported, Unknown) — the two lists
    the numbers count; sections get the ids; "Where": `{% set h = homes.get(r.tid) %}` → container page, else
    `L.target(here, r.tid)` when `r.tid`, else `L.project(here, r.area)` when `r.area`, else text; project
    `<a href="{{ L.project(here, r.area) }}">{{ r.project }}</a>` when `r.area`.
  - `software.html`: rows: name of a `package` row `<a href="{{ L.pkg(r.srv.slug, r.name, r.tid) }}">`, of an
    `image` row `L.image(r.srv.slug, r.name)`; "where" `{% set h = homes.get(r.srv.slug, {}).get(r.tid) %}` →
    `L.container(r.srv.slug, h[0], h[1])` if `h` else `L.target(r.srv.slug, r.tid)`; project
    `L.project(r.srv.slug, r.area.key)`; catalogue rows: container `p.where` → container page by the same rule;
    tiles Products → `#g-1`, Versions in use → `#g-1`; every group `<section … id="g-{{ loop.index }}">` (the
    existing "Container images" tile already points to `#g-<n>`: keep the numbering 1-based).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_inventory_links.py tests/test_eol*.py tests/test_software*.py tests/test_scope_leaks.py tests/test_links_crawl.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/eol.py sentinel/web.py sentinel/templates/targets.html sentinel/templates/eol.html sentinel/templates/software.html tests/test_inventory_links.py && git commit -m "inventory, end of life, software: names open their pages, tiles open their lists"`

### Task 19: Host, Fleet, Access, IP and Threats pages

Fixes recon #2 (Fleet lights link to the dead `/host#protections`), #35 (host listener port/process plain), #36
(pending host package plain), #37 (OS account names plain), #38 (login key plain), #39 (attacker row opens the alert
filter, elsewhere the IP page), #40 (IP page: attacked sites plain), #41 (IP page: "by" user plain), #42 (IP page:
events not linked).

**Files:**
- Modify: `sentinel/projecthub.py` (add `port_owner`), `sentinel/templates/_m2.html` (add macros `account`,
  `login_key`; nothing changed in the others), `sentinel/web.py` (the host page handler — the one rendering
  `host.html`: context `host_tid`, `port_home`; the IP dossier handler rendering `ip.html`: context `sites`),
  `sentinel/templates/fleet.html`, `host.html`, `access.html`, `ip.html`, `threats.html`,
  `tests/test_links_crawl.py` (delete the `KNOWN` line `r"dead fragment .*/host#protections"`)
- Test: `tests/test_host_links.py`

**Interfaces:**
- Produces:

```python
def port_owner(snap, port: int) -> tuple[str, str] | None:
    """(area key, container name) of the container that publishes `port` on the host
    (`":<port>->"` in its `ports` string), first area wins; None when no container does."""
```

  Macros in `_m2.html`: `account(name)` → `<a class="tag mono" href="{{ u('/access') }}#privileges">{{ name }}</a>`
  on a server page (`here`), the plain tag elsewhere; `login_key(k, method="")` → when `k` starts with `SHA256:`
  `<a class="mono" href="{{ L.sshkey(here, k) }}" title="{{ k }}">{{ k[7:19] }}…</a>`, else `{{ k or method }}`.
  Host page context `host_tid: int | None` (the `host` target id of the scoped snapshot) and `port_home:
  dict[int, tuple[str, str]]` (port → `port_owner`). IP page context `sites: list[str]` (sites the user may open,
  `exposure_routes.section(conn, user, srv, None)["sites"]`).

- [ ] **Step 1: Write the failing test** `tests/test_host_links.py`:

```python
from types import SimpleNamespace

from jinja2 import Environment, FileSystemLoader

from sentinel import links, projecthub
from tests.roles_fixture import as_user
from tests.seed_rich import rich_app
from tests.test_style import TEMPLATES

S = "/s/redwood-staging"


def _macro(name, *args, here="redwood-staging"):
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True)
    env.globals.update(L=links, here=here, u=lambda p: (f"/s/{here}" if here else "") + p, ic=lambda *a: "")
    return str(getattr(env.get_template("_m2.html").module, name)(*args))


def test_account_and_key_macros():
    assert _macro("account", "deploy") == '<a class="tag mono" href="/s/redwood-staging/access#privileges">deploy</a>'
    assert _macro("login_key", "SHA256:abcdefghijklmnop") == (
        '<a class="mono" href="/s/redwood-staging/access/key?fp=SHA256%3Aabcdefghijklmnop" '
        'title="SHA256:abcdefghijklmnop">abcdefghijkl…</a>')
    assert _macro("login_key", "", "password") == "password"


def test_port_owner():
    snap = SimpleNamespace(areas=[{"key": "alpha", "containers": [{"name": "alpha-php", "ports": "0.0.0.0:8080->80/tcp"}]}])
    assert projecthub.port_owner(snap, 8080) == ("alpha", "alpha-php")
    assert projecthub.port_owner(snap, 80) is None


def test_threats_rows_open_the_ip_page(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/threats").text
    assert 'data-href="/s/redwood-staging/ip/198.51.100.77"' in html                          # #39
    assert 'href="/s/redwood-staging/threats?ip=198.51.100.77' in html                        # alerts, second link


def test_fleet_lights_open_hardening():
    assert "/host#protections" not in (TEMPLATES / "fleet.html").read_text()                # #2
```

  (`_m2.html` macros that call other helpers need them in `env.globals`; add a lambda for each one the two macros
  use. If `login_key`'s `title` attribute order differs, keep the href and the text.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_host_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `fleet.html`: `su(r.s, '/host#protections')` → `su(r.s, '/host#hardening')`; delete the `KNOWN` line.
  - `host.html` listeners: port cell `{% set h = port_home.get(l.port) %}{% if h %}<a href="{{ L.container(here,
    h[0], h[1]) }}"><b>{{ l.proto }}/{{ l.port }}</b></a>{% else %}<b>…</b>{% endif %}`; the process cell stays text
    (a process has no page). Pending packages: `<a href="{{ L.pkg(here, p.name, host_tid) }}"><b>{{ p.name }}</b></a>`
    when `host_tid`, else `<b>`.
  - `access.html`: "Login users" tags → `{{ account(u.name) }}` (the `kev` class for uid 0 stays: pass it through a
    second parameter `account(name, cls="")`); login table user → `account(a.user)`, key cell →
    `login_key(a.key, a.method)`.
  - `ip.html`: logins table the same two macros; alert "Sites" cell: each `x.targets` entry
    `<a href="{{ L.site(here, t) }}">{{ t }}</a>` when `t in sites`, else text; actions row "by" →
    `person(a.proposed_by, 'teammate')`; events rows `<tr class="link" data-href="{{ L.event(here, e) }}">` and the
    title wrapped in `<a href="{{ L.event(here, e) }}">`.
  - `threats.html` top IPs: row `data-href` and the IP link → `L.ip(here, t.ip)`; a second small link
    `<a class="small muted" href="{{ u('/threats?ip=' ~ t.ip ~ '&days=' ~ days) }}">alerts</a>` after the country line.
  - `projecthub.port_owner` as in Interfaces; host handler builds `port_home` from the listeners it renders and
    `host_tid` = `next((t["id"] for t in snap.targets_of("host")), None)`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_host_links.py tests/test_links_crawl.py tests/test_host*.py tests/test_threat*.py tests/test_ip*.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/projecthub.py sentinel/web.py sentinel/templates/_m2.html sentinel/templates/fleet.html sentinel/templates/host.html sentinel/templates/access.html sentinel/templates/ip.html sentinel/templates/threats.html tests/test_host_links.py tests/test_links_crawl.py && git commit -m "host, access, IP, threats: ports, packages, accounts, keys and events are links"`

### Task 20: Action, user, audit, accepted and timeline pages

Fixes recon #40 (action page: attacked sites plain), #41 (action, timeline, accepted: "by" user plain), #43 (action
page: container and image plain), #44 (action group link built by hand), #45 (user page key link built by hand),
#46 (user page has no crumbs), #52 (audit: user, IP, server are filters only).

**Files:**
- Modify: `sentinel/templates/_activity.html` (macro `who`), `sentinel/templates/action.html`,
  `sentinel/templates/user.html`, `sentinel/templates/audit.html`, `sentinel/templates/accepted.html`,
  `sentinel/templates/_timeline.html` (Task 11), `sentinel/templates/timeline.html`, `sentinel/web.py` (the audit
  page handler: context `srv_slugs: dict[int, str]` next to `srv_names`; the action page handler: context `sites`
  as in Task 19)
- Test: `tests/test_activity_links.py`

**Interfaces:**
- Consumes: `person` (Task 10), `links.action`, `links.sshkey`, `links.container`, `links.image`, `links.user`,
  `links.ip`, `links.server`.
- Produces: `who(by)` falls through to `person(by, 'teammate')` for a human name (so every "Proposed by",
  "Approved by" obeys the client rule). Audit rows keep their filter links and get a small entity link next to each:
  `L.user(viewer, a.username)` (when not ""), `L.ip(srv_slugs[a.server_id], a.ip)` (when the row has a server),
  `L.server(srv_slugs[a.server_id])`.

- [ ] **Step 1: Write the failing test** `tests/test_activity_links.py`:

```python
from tests.roles_fixture import as_user, make_client
from tests.seed_rich import rich_app

S = "/s/redwood-staging"


def _id(c, name):
    return c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]


def test_action_page_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/actions/{app.state.seed['action_alpha']}").text
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in html              # #43
    assert f'<a href="/admin/users/{_id(c, "mm")}">mm</a>' in html                          # #41 proposed by mm
    assert '"/s/{{' not in html


def test_user_page_crumbs(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"/admin/users/{_id(c, 'mm')}").text
    assert '<a href="/admin/users">Users</a><b>mm</b>' in html                              # #46


def test_audit_entity_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    c.execute("INSERT INTO audit(ts, username, ip, action, detail, server_id)"
              " VALUES('2026-11-27T10:00:00', 'mm', '198.51.100.77', 'test', '', 1)")
    c.commit()
    html = as_user(app, "own").get("/audit").text
    assert f'href="/admin/users/{_id(c, "mm")}"' in html                                    # #52 user
    assert 'href="/s/redwood-staging/ip/198.51.100.77"' in html                               # #52 IP
    assert 'href="/s/redwood-staging/"' in html                                               # #52 server


def test_client_sees_no_names_on_actions(tmp_path):
    app, s, c = rich_app(tmp_path)
    make_client(c, "dd")
    html = as_user(app, "dd").get(f"{S}/actions/{app.state.seed['action_alpha']}").text
    assert ">mm<" not in html and "a teammate" in html
```

  (Action `a1` comes from `tests/test_scope_leaks.py::seed` near line 29: `restart_container` on `alpha-php`,
  `proposed_by = 'mm'`. `audit.server_id` is added by `connect()` (`sentinel/db.py` near line 57).)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_activity_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `_activity.html`: `{% from "_m2.html" import person with context %}` at the top; `who` ends
    `{% else %}{{ person(by, 'teammate') }}{% endif %}`.
  - `action.html`: group list `href="{{ L.action(g.slug, g.id) }}"` (#44); facts: Container
    `{% if plan.area %}<a class="mono" href="{{ L.container(here, plan.area.key, plan.name) }}"><b>{{ plan.name }}</b></a>{% else %}<b class="mono">{{ plan.name }}</b>{% endif %}`,
    Image `<a class="mono" href="{{ L.image(here, plan.container.image) }}">` when the image is known, Project
    `L.project(here, plan.area.key)`; "Approved by"/"Rejected by" `{{ act.who(a.decided_by) }}`; recent alerts
    "Sites" cell as in Task 19 with `sites`.
  - `user.html`: `{% block crumbs %}<a href="/admin/users">Users</a><b>{{ who.username }}</b>{% endblock %}` (there
    is no `/admin` route, so the crumb starts at Users); key door links
    `href="{{ L.sshkey(d.slug, k.fingerprint) }}"` (#45).
  - `audit.html`: after the user filter link `{% set ul = L.user(viewer, a.username) %}{% if ul %} <a class="sm"
    href="{{ ul }}" title="Open {{ a.username }}" aria-label="Open {{ a.username }}">{{ ic('user', 's') }}</a>{% endif %}`;
    after the IP filter link, when `a.server_id in srv_slugs`, `<a class="sm" href="{{ L.ip(srv_slugs[a.server_id],
    a.ip) }}" aria-label="IP page">{{ ic('arrow', 's') }}</a>`; after the server filter link `<a class="sm" href="{{
    L.server(srv_slugs[a.server_id]) }}" aria-label="Open the server">{{ ic('server', 's') }}</a>`. The audit page is
    staff/manager-only already (audit permission), so names stay.
  - `accepted.html`: `{{ a.created_by }}` → `{{ person(a.created_by, 'teammate') }}`, `{{ a.revoked_by }}` the same.
  - `_timeline.html` (and `timeline.html` if it still renders rows itself): `r.who` names → `person(n, 'teammate')`
    each.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_activity_links.py tests/test_links_crawl.py tests/test_actions*.py tests/test_audit*.py tests/test_timeline*.py tests/test_roles_*.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/web.py sentinel/templates/_activity.html sentinel/templates/action.html sentinel/templates/user.html sentinel/templates/audit.html sentinel/templates/accepted.html sentinel/templates/_timeline.html sentinel/templates/timeline.html tests/test_activity_links.py && git commit -m "activity pages: people, keys, containers and servers are links; user page crumbs"`

### Task 21: Menus and parent crumbs

Fixes recon #34 (the security report has one entry point), #54 (list pages without a parent crumb), #55 (Triage and
Fixed links only when there are triage counts), and links the pages no menu reaches: `/actions`, `/triage`,
`/accepted`, `/fixed`, `/report`, `/host/exposure`, `/ip`.

**Files:**
- Modify: `sentinel/menu.py` (`READY`, `_SERVER_ACTIVE`, `active_key`, `server_menu`), `sentinel/nav.py` (add
  `LIST_PARENT`, `list_parent`; add three `LABELS` keys), `sentinel/web.py` (function `render`, near line 547 at
  3efb823: one appended crumb), `sentinel/templates/timeline.html`, `sentinel/templates/threats.html`,
  `tests/test_links_crawl.py` (delete the `ROUTE_ALLOW` lines with reason `"linked by Task 21"`)
- Test: `tests/test_menu_links.py`; update `tests/test_shell_nav.py` / `tests/test_menu*.py` where they assert the
  exact item list of `server_menu` (same commit)

**Interfaces:**
- Produces (in `sentinel/nav.py`):

```python
LIST_PARENT = {"/accepted": "/findings", "/fixed": "/findings", "/triage": "/timeline", "/actions": "/timeline",
               "/report": "/", "/host/exposure": "/host", "/host/indicators": "/host"}

def list_parent(tail: str) -> str | None:
    """The section a list page sits under ("/fixed" -> "/findings"); None for every other page.
    Only the exact list path counts (query ignored): "/host/exposure/site/x" is a detail page."""
```

  `LABELS` gains `"/report": "Security report"`, `"/host/exposure": "Exposure"`, `"/host/indicators": "Compromise"`.
  `render` appends `(nav.LABELS[lp], nav.server_path(slug, lp))` to `shell["crumbs"]` when
  `lp := nav.list_parent(tail)`.
- `server_menu` items added (key, label, path, icon): Fix group `("fixed", "Fixed", "/fixed", "check")`,
  `("accepted", "Accepted risks", "/accepted", "accepted")`; Watch group (host_view only)
  `("exposure", "Exposure", "/host/exposure", "globe")` after Compromise; Watch group (everyone, after Activity)
  `("actions", "Actions", "/actions", "bolt")`, `("triage", "Triage", "/triage", "flag")`; Explore group
  `("report", "Security report", "/report", "file-text")`. `READY` gains the six keys; `_SERVER_ACTIVE` maps
  `accepted → "accepted"`, `fixed → "fixed"`, `actions → "actions"`, `triage → "triage"`, `report → "report"`;
  `active_key` returns `"exposure"` for `host/exposure` and below, like `indicators`.

- [ ] **Step 1: Write the failing test** `tests/test_menu_links.py`:

```python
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
    assert f'<a href="{S}/timeline">Timeline</a><b>' in tc.get(f"{S}/actions").text
    assert f'<a href="{S}/host">Host</a><b>' in tc.get(f"{S}/host/exposure").text
    assert f'<a href="{S}/">Overview</a><b>' in tc.get(f"{S}/report").text


def test_timeline_links_always_there(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "vv").get(f"{S}/timeline").text
    assert f'href="{S}/triage"' in html and f'href="{S}/fixed"' in html                # #55
```

  (`/report` for the crumb test renders the current month; if the report page has its own `{% block crumbs %}`,
  the appended crumb still comes first because `shell.crumbs` is printed before the block.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_menu_links.py` — expected FAIL.
- [ ] **Step 3: Implement** as in Interfaces; in `timeline.html` move the `<p class="small muted">` with the Triage
  queue and Fixed links out of `{% if tl.triage %}` (#55); in `threats.html` head-acts add
  `<a class="btn" href="{{ u('/ip') }}">{{ ic('search') }} Look up an IP</a>`; the `/me` route is reached through the
  account menu (`base.html` "My account"), so its `ROUTE_ALLOW` line goes too. Delete the `"linked by Task 21"` lines.
  Icons `check`, `accepted`, `globe`, `bolt`, `flag`, `file-text` are in the sprite.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_menu_links.py tests/test_links_crawl.py tests/test_shell_nav.py tests/test_menu*.py tests/test_style.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/menu.py sentinel/nav.py sentinel/web.py sentinel/templates/timeline.html sentinel/templates/threats.html tests/test_menu_links.py tests/test_links_crawl.py tests/test_shell_nav.py && git commit -m "menu: fixed, accepted, actions, triage, exposure, report; list pages get their parent crumb"`

### Task 22: Report links and settings back-links

Fixes recon #53 (report: CVE ids, targets and sites plain) and #62 (Exposure and Compromise pages do not link to
their switches in Settings). Recon #63 (the bell's "Open Today" leaves the server space) is by design: Today is a
fleet page; the crawler accepts it because the link is `/`, not a bare server path (no change, recorded in the
Self-review).

**Files:**
- Modify: `sentinel/templates/report.html`, `sentinel/templates/exposure.html`, `sentinel/templates/indicators.html`,
  `sentinel/routes/exposure.py` (page handler near line 72 at 3efb823: context `may_settings`), the handler rendering
  `indicators.html` (`sentinel/routes/indicators.py`: context `may_settings`), `sentinel/routes/report.py` (context
  `homes`, `sites`), `sentinel/report.py` (function `accepted_now` near line 142 at 3efb823: each row gains
  `"target_id": r["target_id"]`; nothing else)
- Test: `tests/test_report_links.py`

**Interfaces:**
- Produces: context `may_settings: bool` = `useraccess.can(conn, user, srv, "server_settings")` on the Exposure and
  Compromise pages; the link `L.server(here) ~ 'settings/collect#exposure'` resp. `#indicators` (both ids exist in
  `settings.html`, panel `collect`).

- [ ] **Step 1: Write the failing test** `tests/test_report_links.py`:

```python
from tests.roles_fixture import A_CVE, as_user
from tests.seed_rich import ALPHA_SITE, rich_app

S = "/s/redwood-staging"


def test_report_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/report").text
    assert f'<a href="{S}/vuln/{A_CVE}">{A_CVE}</a>' in html                                # #53 CVE
    assert f'href="{S}/host/exposure/site/{ALPHA_SITE}"' in html                            # #53 site


def test_settings_back_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    own = as_user(app, "own")
    assert f'href="{S}/settings/collect#exposure"' in own.get(f"{S}/host/exposure").text    # #62
    assert f'href="{S}/settings/collect#indicators"' in own.get(f"{S}/host/indicators").text
    dd = as_user(app, "dd").get(f"{S}/host/exposure")
    assert dd.status_code != 200 or "settings/collect#exposure" not in dd.text
```

  (`A_CVE` is open on alpha-php in the rich seed and P2, so it is in the report's urgent list; `ALPHA_SITE` has an
  open `git-head` exposure finding. `dd` has no `host_view`, the page answers 403/404 — the assertion covers both.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_report_links.py` — expected FAIL.
- [ ] **Step 3: Implement:**
  - `report.html`: every `<td class="mono">{{ x.vuln_id }}` (fixed, urgent, accepted tables) →
    `<td class="mono"><a href="{{ L.cve(here, x.vuln_id) }}">{{ x.vuln_id }}</a>`; accepted "Where" →
    `{% set h = homes.get(a.target_id) %}` container page, else `L.target(here, a.target_id)` when `a.target_id`,
    else text; exposure list `{{ x.site }}` → `<a href="{{ L.site(here, x.site) }}">{{ x.site }}</a>` when
    `x.site in sites`. Links print as their text (`report.css` print rules leave `a` alone); the Targets counts stay
    numbers (a report is a document, not a navigation page).
  - `exposure.html` and `indicators.html` head: `{% if may_settings %}<a class="btn" href="{{ u('/settings/collect')
    }}#exposure">{{ ic('sliders') }} Settings</a>{% endif %}` (`#indicators` on the other page).
  - Handlers pass `may_settings`; `routes/report.py` passes `homes = projecthub.homes(scoped_snap(...))` and
    `sites = exposure_routes.section(conn, user, srv, None)["sites"]` (the `section` helper of
    `sentinel/routes/exposure.py`).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_report_links.py tests/test_report*.py tests/test_exposure*.py tests/test_indicators*.py tests/test_links_crawl.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/report.py sentinel/templates/report.html sentinel/templates/exposure.html sentinel/templates/indicators.html sentinel/routes/exposure.py sentinel/routes/indicators.py sentinel/routes/report.py tests/test_report_links.py && git commit -m "report links its CVEs and sites; exposure and compromise link to their settings"`

### Task 23: Python modules build URLs with `links`

Every entity URL built in Python goes through `sentinel.links`, so the next change of a destination is one edit.
Fixes recon #56 (map container node opens a findings list or nothing; proxy entry opens the project).

**Files:**
- Modify (anchor = the named function; line = hint at 3efb823):
  - `sentinel/today.py` `queue` (lines 63, 88, 98): `links.cve(s["slug"], vid)`, `links.ip(s["slug"], r["ip"])`;
    the list URLs (`/findings?kev=1&fix=1&p=4`, `/fixplan`, `/`) become `links.findings(s["slug"], kev=1, fix=1,
    p=4)`, `links.server(s["slug"]) + "fixplan"`, `links.server(s["slug"])`.
  - `sentinel/mapview.py` `build` (lines 60, 67, 74, 93, 161-164): when `slug` is given, project nodes
    `links.project(slug, a["key"])`, container nodes `links.container(slug, a["key"], c["name"])` (the area loop
    has `a`), lockfile nodes `links.target(slug, l["tid"])`, container entry nodes (the nginx proxy too)
    `links.container(slug, area["key"], g["key"])` when `area`, host entry `links.findings(slug, kind="host")`;
    the prefix loop at the end skips hrefs that already start with `/s/`. With `slug=None` the old bare paths stay
    (only `web.py` `/map` calls `build`, with the slug).
  - `sentinel/bans.py` `rows` (line 42): `"url": links.action(srv["slug"], b["id"]) if a else None`; the template
    `access.html` near line 182 uses `href="{{ x.url }}"` and `href="{{ x.url }}#spread"` (no `u()` around a full
    path).
  - `sentinel/timeline.py` `_actions` (line 121) `links.action(srv["slug"], a["id"])`, `_risks` (line 143)
    `links.cve(srv["slug"], a["vuln_id"])` — both functions get `srv` passed by `build` if they do not have it;
    `with_server` keeps the rows it still rewrites (audit `/audit?on=` is an admin page, attacks
    `/threats?day=…#alerts` a list) and leaves `/s/` hrefs alone.
  - `sentinel/mailer.py` `_send_event_mail` (line 686): `settings.base_url + links.event(server["slug"], r)`.
  - `sentinel/nudges.py` (lines 105, 145, 189): `links.action(srv["slug"], a["id"])` for one action, list paths
    `/actions`, `/triage?triage=new` stay `nav.server_path`; one event `links.event(srv["slug"], mine[0])`.
  - `sentinel/routes/search.py` `search`: the project entry `links.project(s["slug"], a["key"])` (the other kinds:
    Task 24).
  - `sentinel/inbox.py` and `sentinel/views.py`: checked, they build no entity URL by hand (`views.py` near line 42
    goes through `nav.server_path` for a saved page path) — no change.
- Test: `tests/test_links_python.py`

**Interfaces:**
- Consumes: `links.*` (Task 1). Produces: nothing new; `bans.rows` "url" is a full server path now.

- [ ] **Step 1: Write the failing test** `tests/test_links_python.py`:

```python
import re
from pathlib import Path

from tests.roles_fixture import as_user
from tests.seed_rich import rich_app

SRC = Path(__file__).parent.parent / "sentinel"
MODULES = ["today.py", "mapview.py", "bans.py", "timeline.py", "mailer.py", "nudges.py", "routes/search.py"]
HAND = re.compile(r'f"/(vuln|actions|ip|project|triage/event)/\{|f"/findings\?target=\{')


def test_no_hand_built_entity_urls():
    for m in MODULES:
        hits = [ln for ln in (SRC / m).read_text().splitlines() if HAND.search(ln)]
        assert not hits, (m, hits)


def test_map_nodes_open_the_container(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/map").text
    assert "/s/redwood-staging/project/alpha/container/alpha-php" in html                     # #56
    assert "/s/redwood-staging/s/" not in html


def test_ban_rows_link_the_action(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/access").text
    assert "/s/redwood-staging/s/redwood-staging" not in html
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_links_python.py` — expected FAIL (hand-built
  f-strings in every listed module; map container nodes open `/findings?target=`).
- [ ] **Step 3: Implement** the edits listed under Files. `import` lines: `from . import links` (in
  `sentinel/routes/search.py`: `from .. import links`).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_links_python.py tests/test_map*.py tests/test_today*.py tests/test_timeline*.py tests/test_mail*.py tests/test_nudge*.py tests/test_bans*.py tests/test_links_crawl.py` — PASS; whole suite green. Existing tests that assert a bare `/actions/<id>` in a ban row or a timeline row are updated to the `/s/<slug>/…` form in this commit.
- [ ] **Step 5: Commit** `git add sentinel/today.py sentinel/mapview.py sentinel/bans.py sentinel/timeline.py sentinel/mailer.py sentinel/nudges.py sentinel/routes/search.py sentinel/templates/access.html tests/test_links_python.py && git commit -m "python modules build entity URLs through links"`

### Task 24: Ctrl+K kinds container, image, domain; palette server fixes

Fixes recon #58 (the IP entry always opens the local server), #59 (the package entry leaves the server space), #60
(no container, image or domain kind). Recon #57 (CVE entry on the first visible server regardless of `on=`) is
already right at 3efb823: `_grouped` sorts the `on` server first (`sentinel/routes/search.py` near line 56); this
task keeps a test so it stays right. The SSH-key kind of #60 is added here too (cross-plan review: plan 06 never
picked it up), gated per server by `host_view` like the IP entry.

**Files:**
- Modify: `sentinel/routes/search.py` (function `search`, new helper `_infra`), `sentinel/static/v2/app.js`
  (`PAL_SEC` near line 109: labels and icons of the three new kinds)
- Test: `tests/test_palette_search.py` (append)

**Interfaces:**
- Produces: palette entry kinds `"container"`, `"image"`, `"domain"` in the `jump` list, after projects, each at
  most `PER_SECTION`:
  - container: title = container name, sub = `"container · <project name> · <server label>"`, url =
    `links.container(slug, area key, name)` — from the restricted snapshot of every server in `srvs`;
  - image: title = image, sub = `"image · N containers · <where>"`, url = `links.image(slug, image)` of the first
    server in `srvs` order that runs it;
  - domain (every name of `a["vhosts"] + a["vhosts_internal"]`, `sentinel/insights.py` near line 337): title =
    vhost, sub = `"site · <project name>"`, url = `links.site(slug, vhost)` when the vhost is in
    `exposure_routes.section(conn, user, srv, None)["sites"]`, else `links.project(slug, key, "sites")`.
  - `_infra(conn, user, srvs, scopes, needle) -> tuple[list, list, list]` gathers the three lists in one pass.
  - sshkey (kind `"sshkey"`): rows of `ssh_keys WHERE server_id = ? AND removed_at IS NULL` whose `fingerprint`,
    `user` or `comment` contains the needle (case-insensitive), only for servers in `srvs` where
    `useraccess.can(conn, user, srv, "host_view")`; title = `fingerprint[7:19] + "…"`, sub =
    `"SSH key · <user> · <server label>"`, url = `links.sshkey(slug, fingerprint)`; at most `PER_SECTION`; helper
    `_keys(conn, user, srvs, needle) -> list`.
- The package entry: `links.pkg(on_srv["slug"], pkg)` when `on_srv` is among the package's servers, else
  `/software?q=<pkg>` (fleet, unchanged). The IP entry: on `on_srv` when given and `_ip_ok`, else the local server.

- [ ] **Step 1: Write the failing test** (append to `tests/test_palette_search.py`; it imports `search`,
  `make_roles_db`, `user`, `alert`, `IP`, `M_CVE` already; `make_roles_db` returns `(settings, conn)`):

```python
from types import SimpleNamespace

from sentinel import insights


def _kind(res, kind):
    return [e for e in res["jump"] + res["data"] if e["kind"] == kind]


def test_palette_container_and_image(tmp_path):
    _, c = make_roles_db(tmp_path)
    res = search(c, user(c, "own"), "alpha-p", "redwood-staging")
    assert _kind(res, "container")[0]["url"] == "/s/redwood-staging/project/alpha/container/alpha-php"   # #60
    assert _kind(res, "image")[0]["url"] == "/software?q=alpha-php&on=redwood-staging"
    assert not _kind(search(c, user(c, "vv"), "beta-p", "redwood-staging"), "container")         # scope


def test_palette_domain(tmp_path, monkeypatch):
    _, c = make_roles_db(tmp_path)
    area = {"key": "alpha", "name": "alpha", "containers": [], "vhosts": ["shop.example.ro"], "tids": []}
    fake = SimpleNamespace(areas=[area], restrict=lambda scope: fake)
    monkeypatch.setattr(insights, "snapshot", lambda conn, sid: fake)
    res = search(c, user(c, "own"), "shop.ex", "redwood-staging")
    assert _kind(res, "domain")[0]["url"] == "/s/redwood-staging/project/alpha/sites"            # no exposure row


def test_palette_sshkey_needs_host_view(tmp_path):
    _, c = make_roles_db(tmp_path)
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user, comment) VALUES(1, 'SHA256:zzkey+1/q', 'deploy', 'ci')")
    res = search(c, user(c, "own"), "zzkey", "redwood-staging")
    assert _kind(res, "sshkey")[0]["url"] == "/s/redwood-staging/access/key?fp=SHA256%3Azzkey%2B1%2Fq"   # #60
    assert not _kind(search(c, user(c, "vv"), "zzkey", "redwood-staging"), "sshkey")   # no host_view


def test_palette_package_ip_cve_stay_on_the_server(tmp_path):
    _, c = make_roles_db(tmp_path)
    own = user(c, "own")
    assert _kind(search(c, own, "pkg-a", "redwood-staging"), "package")[0]["url"] == \
        "/s/redwood-staging/update?pkg=pkg-a"                                                     # #59
    assert _kind(search(c, own, "pkg-a"), "package")[0]["url"] == "/software?q=pkg-a"
    assert _kind(search(c, own, M_CVE, "meridian"), "cve")[0]["url"] == f"/s/meridian/vuln/{M_CVE}"      # #57 guard
    c.execute("INSERT INTO cs_alerts(uuid, ip, server_id) VALUES('u2', ?, 2)", (IP,))
    alert(c)
    assert _kind(search(c, own, IP, "meridian"), "ip")[0]["url"] == f"/s/meridian/ip/{IP}"             # #58
```

  (`links.image` returns `/software?q=<image>&on=<slug>` (Task 1). `vhosts` is the area key the Sites tab prints; if the snapshot names it differently, use that name in
  `_infra` and in the fake.)
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_palette_search.py` — expected FAIL (no container
  kind; package URL is `/software?q=`).
- [ ] **Step 3: Implement** `_infra` and the two entry rules; `app.js` `PAL_SEC` gains
  `container: ["Containers", "box"], image: ["Images", "layers"], domain: ["Sites", "globe"]`, `sshkey: ["SSH keys", "key"]` (`i-key` is in the sprite) in the existing shape
  of that object (icons `box`, `layers`, `globe` are in the sprite). The palette search stays a GET
  (`/search.json`); no new route.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q tests/test_palette_search.py tests/test_scope_leaks.py tests/test_style.py` — PASS; whole suite green.
- [ ] **Step 5: Commit** `git add sentinel/routes/search.py sentinel/static/v2/app.js tests/test_palette_search.py && git commit -m "Ctrl+K: containers, images and sites; package and IP stay on the current server"`

### Task 25: Close-out: hub scope-leak test, empty `KNOWN`, sprite check for sub-folders

**Files:**
- Modify: `tests/test_links_crawl.py` (remove the `xfail` mark of `test_known_list_is_empty`), `tests/test_style.py`
  (`test_every_icon_used_is_in_the_sprite` and `test_no_external_assets` read `TEMPLATES.rglob("*.html")` instead
  of `glob`, so `templates/project/*.html` are checked)
- Test: `tests/test_project_routes.py` (append `test_hub_scope_leaks`)

**Interfaces:** none new.

- [ ] **Step 1: Write the failing test** (append to `tests/test_project_routes.py`):

```python
from tests.roles_fixture import make_client
from tests.seed_rich import rich_app
from tests.test_scope_leaks import B_MARKS, H_MARKS

HUB_PAGES = ["", "/containers", "/fix", "/vulns", "/sites", "/people", "/history", "/container/alpha-php"]


def test_hub_scope_leaks(tmp_path):
    app, s, c = rich_app(tmp_path)
    vv = as_user(app, "vv")                                          # viewer of alpha only, no host_view
    for tail in HUB_PAGES:
        r = vv.get(f"{BASE}/alpha{tail}")
        assert r.status_code == 200, tail
        assert not [m for m in B_MARKS + H_MARKS if m in r.text], tail
        assert vv.get(f"{BASE}/beta{tail.replace('alpha-php', 'beta-php')}").status_code == 404, tail
    make_client(c, "dd")
    dd = as_user(app, "dd")
    for tail in HUB_PAGES:
        html = dd.get(f"{BASE}/alpha{tail}").text
        assert ">mm<" not in html and ">own<" not in html, tail      # client rule: no other person's name
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_project_routes.py::test_hub_scope_leaks tests/test_links_crawl.py tests/test_style.py`
  — `test_hub_scope_leaks` PASSES if Tasks 7–13 kept the scope (it is the guard, not new behaviour); a failure names
  the tab that leaks and is fixed in that tab's template before going on. `test_known_list_is_empty` XPASSes
  (strict → reported as failure), which is the signal to remove the mark.
- [ ] **Step 3: Implement:** remove `@pytest.mark.xfail(...)` from `test_known_list_is_empty`; switch the two
  `glob` calls in `tests/test_style.py` to `rglob`; if an icon used in `templates/project/` is missing from the
  sprite, use one that exists (`box`, `fix`, `vulns`, `globe`, `users`, `history`, `map`, `file-text`, `overview`
  are there).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q` — whole suite green; `KNOWN == []`. Manual check (record in
  the commit message): log in as a developer, open a project, click every tab, a container, Ctrl+K "alpha", old
  link `…/project/<key>#tab=fix`.
- [ ] **Step 5: Commit** `git add tests/test_project_routes.py tests/test_links_crawl.py tests/test_style.py && git commit -m "close-out: hub scope-leak test, crawler KNOWN list empty, style checks cover sub-folders"`

## Self-review

| Spec section / brief item | Tasks |
| --- | --- |
| §3 rule "entity name = link via `L`", one entity one destination | 1, 2, 8–24 |
| §3 rule "server path always `/s/<slug>`" incl. `events.ref` (`links.fix_ref`) | 1, 15, 23 |
| §3 rule "every tile number links to the list it counts" | 14, 15, 16, 17, 18 (fact cards of a CVE — Severity, CVSS, EPSS, Published — describe the CVE, not a list: left plain, Task 16) |
| §3 rule "no `href="#"`" | 4, 15 |
| §9.1 `sentinel/links.py`, Jinja global `L`, `Viewer` | 1, 2 |
| §9.1 crawler, every role, rich seed, allow-list | 3, 4, 21, 25 |
| §9.2 hub: `Tab` registry, `Hub`, one tab per request, path tabs | 6, 7 |
| §9.2 six client tabs moved, old `/project/<key>` and `#tab=` keep working | 7, 8, 9, 10, 12 |
| §9.2 History tab | 11 |
| §9.2 container page `/project/{key}/container/{name}`, part registry | 13 |
| §9.2 `_otp.html` replaces the six TOTP copies | 5 |
| §9.2 Ctrl+K kinds container and site (+ image) | 24 |
| §9.2 `nav.SERVER_PAGES` new first segments | none needed: every new path starts with `project` (already listed); `discovery`, `traffic` are plans 03/09 |
| §10 permissions: developer any project of his server, viewer assigned only, client sees no names | 7, 10, 14, 16, 20, 25 |
| Ruling S7 `links.event` always triage | 1, 15, 23 |
| Ruling S11 meta-only project: Fix/Vulns empty state naming the `project_roots` line | 8 |
| Ruling S14 / client rule (`person` macro) | 10, 14, 16, 19, 20 |
| Menus `/actions`, `/triage`, `/accepted`, `/fixed`, `/report`, `/host/exposure` | 21 |
| Python modules (today, mapview, search, bans, timeline, mailer, nudges; inbox, views checked) | 23, 24 |
| CSP: no inline script/style (`test_templates_have_no_inline_code` over `rglob`) | every template task, 25 |

Recon §4.1 findings → task: #1 15 · #2 19 · #3 9, 13 · #4 9 · #5 9 · #6 8 · #7 8 · #8 10, 14 · #9 10 · #10 10 ·
#11 9 · #12 14 · #13 14 · #14 15 · #15 15, 16 · #16 14 · #17 16 · #18 16 · #19 16 · #20 16 · #21 17 · #22 17 ·
#23 17 · #24 17 · #25 17 · #26 17 · #27 17 · #28 18 · #29 18 · #30 18 · #31 18 · #32 18 · #33 18 · #34 21 · #35 19 ·
#36 19 · #37 19 · #38 19 · #39 19 · #40 19, 20 · #41 19, 20 · #42 19 · #43 20 · #44 20 · #45 20 · #46 20 · #47 16 ·
#48 16 · #49 18 · #50 18 · #51 18 · #52 20 · #53 22 · #54 21 · #55 21 · #56 23 · #57 24 (already right at 3efb823,
guard test) · #58 24 · #59 24 · #60 24 (SSH-key kind included, host_view-gated) · #61 14 · #62 22 · #63 22 (by design, no
change) · #64 12.

Checks done on this plan: every task has Files, Interfaces, a failing test with real assertions, the run command,
the commit; no placeholder; every Produces name is defined in the task named; shared files only gain lines except
the old `area` handler moved in Task 7 and the `server_menu` / `_SERVER_ACTIVE` entries changed in Task 21
(menu.py is owned by this plan); existing tests that change on purpose are named in the task that changes them.
