# Next six — One page per site + answers 200 for any address (plan 04) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every site one page (`/site/{site}`) that gathers what Sentinel knows about it — exposure, certificate,
traffic, attacks answered with 2xx, storefront hosts — under one verdict sentence, and stop counting "attack hits" for a
site that answers `200` to any address.

**Architecture:** A new module `sentinel/sitepage.py` builds the page as a dict of blocks (`None` = the template shows
nothing). A new pure module `sentinel/verdict.py` writes the one-sentence verdict. A new route file
`sentinel/routes/site.py` serves `/site/{site}`; the old `/host/exposure/site/{site}` answers `303` to it after the same
access check. The exposure run makes one extra request per site (same httpx client, same limiter) and stores the answer
in two new columns of `exposure_sites`; `traffic._catch_all`, `trafficpages` and three templates read them.

**Tech Stack:** Python 3, FastAPI, Jinja2, SQLite (`sqlite3`), httpx, pytest. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-30-next-six-design.md` §1 (rules), §5 (this plan), §6.2 (`verdict.site`,
`_verdict.html`), §8 (contracts). Base commit at planning time: `bb48e76` (branch `main`); the work happens on branch
`next6`, after plans 01, 02 and 03. Line numbers in this plan are hints "near line N at commit `bb48e76`"; always find
the place by the NAME or the exact line quoted.

### Consumes from earlier plans

| Name | Defining plan | Design section |
|---|---|---|
| `ctwatch.for_site(conn, server_id, site, limit=20) -> list[dict]` (module `sentinel/ctwatch.py`) | 03 | §4.2, §8 |
| table `ct_certs(id, server_id, site, serial, issuer, names, not_before, not_after, first_seen, baseline)` | 03 | §4.2 |
| the "Certificates issued" block at the end of `sentinel/templates/exposure_site.html` | 03 | §4.2 |

Plan 03 may have been skipped. Every task that touches these names says what to do then (Tasks 7 and 10). The check
is always the same command: `test -f sentinel/ctwatch.py && echo PLAN03 || echo NO-PLAN03`.

### Produces for later plans

| Name | Exact form | Used by |
|---|---|---|
| route | `GET /site/{site}` under the server prefix (`/s/<slug>/site/<site>`), template `site.html` | 05 |
| `links.site` | `links.site(slug: str, site: str) -> str` returns `/s/<slug>/site/<quoted site>` | 05 |
| `sitepage.build` | `sitepage.build(conn, settings, user, srv, site) -> dict` with keys `site, soft404, verdict, identity, exposure, cert, traffic, attacks, hosts` | 05 |
| `verdict.site` | `verdict.site(*, findings=None, down=False, cert_days=None, soft404=False, attacks_2xx=None, waves=None) -> dict` returning `{"tone": "bad"\|"warn"\|"ok"\|"info", "text": str}` | 05 |
| `verdict._n`, `verdict._join`, `verdict._verdict` | `_n(n: int, word: str) -> str`, `_join(parts: list[str]) -> str`, `_verdict(facts: list[tuple[str, str]]) -> dict`; plan 05 uses them and only appends `ip`, `project`, `check` | 05 |
| `_verdict.html` | `{% if verdict %}<p class="vline vline-{{ verdict.tone }}" data-test="verdict">{{ verdict.text }}</p>{% endif %}`; used as `{% include "_verdict.html" %}`; the route passes the dict in the template variable `verdict` | 05 |
| CSS | `.vline`, `.vline-bad`, `.vline-warn`, `.vline-ok`, `.vline-info` at the end of `sentinel/static/v2/app.css` | 05 |
| columns | `exposure_sites.soft404 INTEGER NOT NULL DEFAULT 0`, `exposure_sites.soft404_at TEXT` | 05 |
| `exposure.soft404_sites` | `exposure.soft404_sites(conn, server_id: int) -> set[str]` | 05 |
| `_soft404.html` | macros `badge()` and `not_counted()` | 05 |

## Global Constraints

- No new dependency and no new JavaScript library (R1).
- The web app never runs a command on a server; the probe and `PROBE_VERSION` are not touched (R2).
- CSP: no inline `<script>`, no inline `style=""`, no `on*=` attribute; icons only through the `ic(...)` macro of
  `_m2.html` (R3). Every page of this plan works without JavaScript (R4); this plan adds no JavaScript.
- This plan adds no form and no POST route. The one form it moves (the "Accept host" form) keeps its hidden `csrf`
  field and its existing route (R5).
- Schema: new columns only through `db._add_column`, no foreign key, timestamps UTC ISO from `db.now()` (R6).
- Access goes through `sentinel/access.py` and the existing `allowed_sites` of `sentinel/routes/exposure.py`. A site
  the server does not know, or outside the user's projects, is `404` — never `403`, never a redirect (R7).
- The extra HTTP request uses the httpx client of the exposure run (`exposure.make_client`: timeout,
  `follow_redirects=False`) and `exposure.fetch(..., follow=False)`. No test touches the network (R10).
- UI text is English, short plain sentences (R11). The exact sentences are given in the tasks; do not reword them.
- Shared files get ADDED lines only, never rewritten lines (R12): `sentinel/db.py`, `sentinel/web.py`,
  `sentinel/menu.py`, `sentinel/links.py`, `tests/seed_rich.py`, `tests/test_links_crawl.py`, `README.md`.
- Never run the whole test suite (about 105 minutes). Run only the file named in the step, with this form:
  `.venv/bin/python -m pytest tests/test_x.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
- One commit per task, with the message given in the task. Do not push.

## Review Focus

- Task 2 `test_soft404_301_is_not_followed` and `test_soft404_timeout_keeps_old_value`: the extra request goes
  through the injected transport and the run's limiter (`counted`), is never followed, and a failure changes nothing.
- Task 8 `test_viewer_of_alpha_gets_404_for_beta_site`, Task 9 `test_old_url_404_for_other_project`: both URLs are
  `404` for a site outside the user's projects (the old URL must not answer `303` there).
- Task 8 `test_no_traffic_block_without_traffic_access`: no traffic block, no "attacks answered" block and no link
  to `/traffic` for a user whose `trafficpages.sites_for` does not hold the site.
- Task 4 `test_site_sentences`: the exact sentences; at most three facts; ends with a full stop.
- Tasks 8, 11, 12: "not counted" on each of the three places (site page, per-site traffic table, traffic summary).
- Task 9: `sentinel/links.py` is a shared file, so `links.site` is REDEFINED by lines added at the end of the file.
- Task 15: the old template is deleted only after the two `grep` commands print nothing.

## Task list

1. Columns `exposure_sites.soft404`, `soft404_at` and `exposure.soft404_sites`
2. `exposure.soft404_probe` — the extra request in the exposure run
3. `traffic._catch_all` is true for a soft-404 site
4. `sentinel/verdict.py` (`site`), `_verdict.html`, the `.vline` styles
5. `sentinel/sitepage.py` — identity, exposure and storefront blocks
6. `sitepage` — traffic block and "attacks answered with 2xx" block
7. `sitepage` — certificate block (plan 03 guard) and the verdict
8. Route `/site/{site}` and template `site.html`
9. `links.site` points to the new page; the old URL answers 303
10. Move the "Certificates issued" block of plan 03 out of `exposure_site.html`
11. Badge on the exposure site list; "not counted" in the per-site traffic table
12. "not counted" in the traffic summary (project Traffic tab and the Traffic page)
13. `tests/seed_rich.py` gains one soft-404 site
14. README lines
15. Delete the old template `exposure_site.html`
16. Guard tests

---

## Task 1: Columns `exposure_sites.soft404`, `soft404_at` and `exposure.soft404_sites`

**Files:**
- Modify: `sentinel/db.py` (shared: added lines only)
- Modify: `sentinel/exposure.py`
- Create: `tests/test_soft404.py`

**Interfaces:**
- New columns: `exposure_sites.soft404 INTEGER NOT NULL DEFAULT 0` (1 = the site answered `200` to a path that
  cannot exist), `exposure_sites.soft404_at TEXT` (UTC ISO time of the last answer; NULL = never asked).
- New function in `sentinel/exposure.py`: `soft404_sites(conn, server_id: int) -> set[str]` — the sites of one server
  with `soft404 = 1`.
- Existing, unchanged: `exposure.site_row(conn, sid, site) -> dict | None` does `SELECT *`, so its dict gains the keys
  `soft404` and `soft404_at` by itself. `exposure.save_site(conn, sid, site, inventory=None, headers=None) -> None`
  creates or refreshes the row and does not commit.

- [ ] **Step 1: Write the failing test.** Create `tests/test_soft404.py` with exactly:

```python
"""Soft 404 (next6 plan 04): a site that answers 200 for any address. No test touches the network."""
import datetime as dt

import httpx

from sentinel import exposure, traffic
from tests.roles_fixture import make_roles_db
from tests.test_exposure import SEAMS, _server, transport

TOKEN = "ab" * 8
PROBE = f"/{TOKEN}-sentinel-check"
SHOP = "shop.example.com"


def test_columns_and_soft404_sites(tmp_path):
    s, c = make_roles_db(tmp_path)
    exposure.save_site(c, 1, "alpha.example.com")
    exposure.save_site(c, 1, "beta.example.com")
    row = exposure.site_row(c, 1, "alpha.example.com")
    assert row["soft404"] == 0 and row["soft404_at"] is None
    assert exposure.soft404_sites(c, 1) == set()
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'beta.example.com'")
    assert exposure.soft404_sites(c, 1) == {"beta.example.com"}
    assert exposure.soft404_sites(c, 2) == set()
```

- [ ] **Step 2: Run it, expect a failure.**
  `.venv/bin/python -m pytest tests/test_soft404.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `KeyError: 'soft404'` (or `IndexError: No item with that key`).

- [ ] **Step 3: Add the columns.** In `sentinel/db.py`, inside `def migrate_exposure(conn)` (near line 1102), directly
  after the line `    _add_column(conn, "exposure_runs", "ports", "TEXT")`, add these two lines (if plan 03 or another
  plan added lines after it, add them after the LAST `_add_column` line of that function):

```python
    _add_column(conn, "exposure_sites", "soft404", "INTEGER NOT NULL DEFAULT 0")    # next6 plan 04
    _add_column(conn, "exposure_sites", "soft404_at", "TEXT")                        # next6 plan 04
```

- [ ] **Step 4: Add the reader.** In `sentinel/exposure.py`, directly after the whole function `def site_row(conn, sid:
  int, site: str) -> dict | None:` (near line 910; it ends before `def headers_check`), add:

```python
def soft404_sites(conn, server_id: int) -> set[str]:
    """The sites of one server that answer 200 for any address (next6 plan 04)."""
    return {r[0] for r in conn.execute("SELECT site FROM exposure_sites WHERE server_id = ? AND soft404 = 1",
                                       (server_id,))}
```

- [ ] **Step 5: Run the test again.** Same command as Step 2. Expected: `1 passed`.

- [ ] **Step 6: Commit.**
  `git add sentinel/db.py sentinel/exposure.py tests/test_soft404.py && git commit -m "exposure: soft404 columns and reader (next6 plan 04)"`

---

## Task 2: `exposure.soft404_probe` — the extra request in the exposure run

**Files:**
- Modify: `sentinel/exposure.py`
- Modify: `tests/test_soft404.py`

**Interfaces:**
- Existing, unchanged, in `sentinel/exposure.py`:
  `fetch(client: httpx.Client, url: str, wait=None, *, follow: bool = True, html_limit: int = 0) -> dict` returns
  `{"url", "status", "size", "body", "headers", "redirect_off", "error"}`; `status` is `None` when httpx raised (a
  timeout is one of those); it calls `wait()` before the request; with `follow=False` a `301` is returned as it is.
  `make_client(transport=None) -> httpx.Client` (timeout `TIMEOUT`, `follow_redirects=False`).
  `from .db import now as db_now` is already imported there.
- New in `sentinel/exposure.py`:
  - constant `SOFT404_SUFFIX = "-sentinel-check"`
  - `soft404_path(rand=None) -> str` — `"/" + rand() + SOFT404_SUFFIX`; `rand` is a function without arguments that
    returns 16 hex characters; default `secrets.token_hex(8)`.
  - `soft404_probe(conn, srv, site: str, scheme: str, client: httpx.Client, wait=None, rand=None) -> int | None` —
    one request; `200` → stores `soft404 = 1`, any other status → stores `0`, both with `soft404_at = db_now()`;
    no answer → returns `None` and stores nothing.
  - `run_server(...)` gains one keyword argument at the END of its signature: `rand=None`.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_soft404.py`:

```python
def _run(s, c, srv, pages, seen=None, tr=None):
    return exposure.run_server(c, s, srv, transport=tr or transport(pages, seen),
                               resolver=lambda h: ["93.184.216.34"] if h == SHOP else [],
                               opener=lambda a, p: False, rand=lambda: TOKEN, **SEAMS)


def _flag(c):
    r = c.execute("SELECT soft404, soft404_at FROM exposure_sites WHERE server_id = 2 AND site = ?", (SHOP,)).fetchone()
    return r[0], r[1]


def test_soft404_path_uses_the_injected_function():
    assert exposure.soft404_path(lambda: TOKEN) == PROBE
    p = exposure.soft404_path()
    assert p.endswith("-sentinel-check") and len(p) == 1 + 16 + len("-sentinel-check")
    assert all(ch in "0123456789abcdef" for ch in p[1:17])


def test_soft404_200_sets_the_flag(tmp_path):
    s, c = make_roles_db(tmp_path)
    seen = []
    _run(s, c, _server(c), {(SHOP, PROBE): (200, b"<html>home</html>", {})}, seen)
    flag, at = _flag(c)
    assert flag == 1 and at
    assert seen.count(f"https://{SHOP}{PROBE}") == 1          # one request, through the injected transport


def test_soft404_404_clears_the_flag(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    _run(s, c, srv, {(SHOP, PROBE): (200, b"x", {})})
    assert _flag(c)[0] == 1
    _run(s, c, srv, {})                                       # the mock answers 404 to every unknown path
    assert _flag(c)[0] == 0


def test_soft404_301_is_not_followed(tmp_path):
    s, c = make_roles_db(tmp_path)
    seen = []
    _run(s, c, _server(c), {(SHOP, PROBE): (301, b"", {"location": f"https://{SHOP}/landing"})}, seen)
    assert _flag(c)[0] == 0
    assert seen.count(f"https://{SHOP}{PROBE}") == 1 and f"https://{SHOP}/landing" not in seen


def test_soft404_timeout_keeps_old_value(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    _run(s, c, srv, {(SHOP, PROBE): (200, b"x", {})})
    before = _flag(c)
    assert before[0] == 1
    inner = transport({})

    def handler(req):
        if req.url.path == PROBE:
            raise httpx.ReadTimeout("slow", request=req)
        return inner.handler(req)
    out = _run(s, c, srv, {}, tr=httpx.MockTransport(handler))
    assert _flag(c) == before                                 # value and time unchanged
    assert SHOP not in out["skipped"]                         # the site itself was checked


def test_soft404_request_waits_for_the_limiter(tmp_path):
    s, c = make_roles_db(tmp_path)
    order = []
    inner = transport({})

    def handler(req):
        order.append(str(req.url))
        return inner.handler(req)
    seams = {**SEAMS, "wait": lambda: order.append("wait")}
    exposure.run_server(c, s, _server(c), transport=httpx.MockTransport(handler),
                        resolver=lambda h: ["93.184.216.34"] if h == SHOP else [],
                        opener=lambda a, p: False, rand=lambda: TOKEN, **seams)
    i = order.index(f"https://{SHOP}{PROBE}")
    assert i > 0 and order[i - 1] == "wait"                   # the run's limiter ran just before the extra request
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_soft404.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `TypeError: run_server() got an unexpected keyword argument 'rand'` or
  `AttributeError: module 'sentinel.exposure' has no attribute 'soft404_path'`.

- [ ] **Step 3: Add the import.** In `sentinel/exposure.py`, look at the `import` lines at the top. If there is no line
  `import secrets`, add `import secrets` in alphabetical order among the plain `import x` lines (after `import re` if
  it exists, before `import socket` if it exists).

- [ ] **Step 4: Add the constant and the two functions.** In `sentinel/exposure.py`, directly after the function
  `soft404_sites` added in Task 1, add:

```python
SOFT404_SUFFIX = "-sentinel-check"


def soft404_path(rand=None) -> str:
    """A path that cannot exist: "/<16 hex>-sentinel-check". rand() returns the 16 hex characters (tests inject it)."""
    return f"/{(rand or (lambda: secrets.token_hex(8)))()}{SOFT404_SUFFIX}"


def soft404_probe(conn, srv, site: str, scheme: str, client: httpx.Client, wait=None, rand=None) -> int | None:
    """One request to a path that cannot exist, redirects not followed. 200 -> 1, any other status -> 0, kept in
    exposure_sites.soft404 with soft404_at. No answer -> None and the stored value stays as it was."""
    got = fetch(client, f"{scheme}://{site}{soft404_path(rand)}", wait, follow=False)
    if got["status"] is None:
        return None
    flag = 1 if got["status"] == 200 else 0
    save_site(conn, srv["id"], site)            # the row exists before the UPDATE
    conn.execute("UPDATE exposure_sites SET soft404 = ?, soft404_at = ? WHERE server_id = ? AND site = ?",
                 (flag, db_now(), srv["id"], site))
    return flag
```

- [ ] **Step 5: Call it from the run.** In `sentinel/exposure.py`, in the signature of `def run_server(conn, settings,
  srv, trigger: str = "night", by_user: str | None = None, *, transport=None, resolver=None, tls=None, opener=None,
  wait=None, dns=None, certs=None) -> dict:` (near line 972) add `, rand=None` directly after `certs=None`. Do not
  change any other parameter (plan 03 may have added one; keep it). Then, inside `run_server`, find the line

```python
                    headers_check(conn, srv, site, info.get("headers"), areas.get(site, "server"))
```

  and add directly after it, with the SAME indentation:

```python
                    soft404_probe(conn, srv, site, info.get("scheme") or "https", client, counted, rand)
```

  (`client` and `counted` are the names already used two lines above in the call
  `storefront_check(conn, srv, site, info, client, counted, allowed, dns)`; `counted` is the run's limiter wrapper that
  also counts the request.)

- [ ] **Step 6: Run the tests.** Same command as Step 2. Expected: `7 passed`.

- [ ] **Step 7: Run the neighbours.** One file at a time, same command form, for `tests/test_exposure.py`,
  `tests/test_exposure_more.py`, `tests/test_exposure_web.py`. Expected: all pass. If a test fails because it lists the
  exact URLs requested by `run_server`, add the URL `https://<site>/<16 hex>-sentinel-check` to what that test
  accepts by passing `rand=lambda: "0" * 16` to its `run_server` call and adding
  `"https://<site>/0000000000000000-sentinel-check"` to its expected list; change nothing else in that test.

- [ ] **Step 8: Commit.**
  `git add sentinel/exposure.py tests/test_soft404.py && git commit -m "exposure: one soft-404 request per site in the run (next6 plan 04)"`

---

## Task 3: `traffic._catch_all` is true for a soft-404 site

**Files:**
- Modify: `sentinel/traffic.py`
- Modify: `tests/test_soft404.py`

**Interfaces:**
- Existing in `sentinel/traffic.py` (near line 384):

```python
def _catch_all(conn, server_id: int, site: str, now: dt.datetime) -> bool:
    until = kv_get(conn, f"catch_all:{server_id}:{site}")
    return bool(until) and until > now.isoformat(timespec="seconds")
```

  `raise_attack_hits(conn, server_id: int, site: str, day: str, now) -> int` calls it and raises no `attack_hit`
  event when it is true.
- After this task `_catch_all` is also true when `exposure_sites.soft404 = 1` for `(server_id, site)`. It reads the
  table with SQL; `sentinel/traffic.py` does NOT import `sentinel.exposure` (no import cycle).

- [ ] **Step 1: Write the failing test.** Append to `tests/test_soft404.py`:

```python
def test_catch_all_true_for_soft404_site(tmp_path):
    s, c = make_roles_db(tmp_path)
    now = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)
    exposure.save_site(c, 1, "alpha.example.com")
    assert traffic._catch_all(c, 1, "alpha.example.com", now) is False
    assert traffic._catch_all(c, 1, "never-checked.example.com", now) is False
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'alpha.example.com'")
    assert traffic._catch_all(c, 1, "alpha.example.com", now) is True
    assert traffic._catch_all(c, 2, "alpha.example.com", now) is False      # another server: not its site


def test_no_attack_hit_event_for_soft404_site(tmp_path):
    from sentinel import trafficdict
    s, c = make_roles_db(tmp_path)
    trafficdict.ensure_seed(c)
    pid = c.execute("SELECT id FROM traffic_patterns WHERE state = 'approved' AND family = 'sensitive-file' "
                    "ORDER BY id LIMIT 1").fetchone()[0]
    now = dt.datetime.now(dt.timezone.utc)
    day = now.date().isoformat()
    for site in ("alpha.example.com", "beta.example.com"):
        exposure.save_site(c, 1, site)
        c.execute("INSERT INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits, ips,"
                  " last_ip, last_at, sample) VALUES(1, '', ?, ?, ?, '2xx', 3, 1, '203.0.113.50', ?, 'GET /x')",
                  (site, pid, day, now.isoformat(timespec="seconds")))
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = 'alpha.example.com'")
    assert traffic.raise_attack_hits(c, 1, "alpha.example.com", day, now) == 0
    assert traffic.raise_attack_hits(c, 1, "beta.example.com", day, now) == 1
    kinds = [r[0] for r in c.execute("SELECT kind FROM events WHERE source = 'traffic'")]
    assert kinds == ["attack_hit"]
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_soft404.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_catch_all_true_for_soft404_site` with `assert False is True`.

- [ ] **Step 3: Implement.** In `sentinel/traffic.py`, replace the three lines of `_catch_all` quoted above with:

```python
def _catch_all(conn, server_id: int, site: str, now: dt.datetime) -> bool:
    until = kv_get(conn, f"catch_all:{server_id}:{site}")
    if bool(until) and until > now.isoformat(timespec="seconds"):
        return True
    r = conn.execute("SELECT soft404 FROM exposure_sites WHERE server_id = ? AND site = ?",      # next6 plan 04
                     (server_id, site)).fetchone()
    return bool(r and r[0])
```

- [ ] **Step 4: Run the tests.** Same command as Step 2. Expected: `9 passed`. If
  `test_no_attack_hit_event_for_soft404_site` fails on the `INSERT INTO traffic_hits` line with a column error, open
  `sentinel/db.py`, find `CREATE TABLE IF NOT EXISTS traffic_hits` and make the INSERT name exactly the columns of
  that table; keep the values `site`, `pattern_id`, `day`, `'2xx'`, hits `3`.

- [ ] **Step 5: Run the neighbours.** Same command form, one file at a time: `tests/test_traffic_run.py`,
  `tests/test_traffic_wave.py`. Expected: all pass.

- [ ] **Step 6: Commit.**
  `git add sentinel/traffic.py tests/test_soft404.py && git commit -m "traffic: no attack hits for a soft-404 site (next6 plan 04)"`

---

## Task 4: `sentinel/verdict.py` (`site`), `_verdict.html`, the `.vline` styles

**Files:**
- Create: `sentinel/verdict.py`
- Create: `sentinel/templates/_verdict.html`
- Modify: `sentinel/static/v2/app.css` (lines added at the end)
- Create: `tests/test_verdict.py`

**Interfaces:**
- `verdict.site(*, findings: dict | None = None, down: bool = False, cert_days: int | None = None,
  soft404: bool = False, attacks_2xx: int | None = None, waves: int | None = None) -> dict`
  - `findings`: open exposure findings per severity, for example `{"critical": 1, "high": 0, "medium": 2, "low": 1}`;
    missing keys count as 0.
  - `down`: the probe's last beat says the site is down.
  - `cert_days`: days until the served certificate expires; `None` = not known.
  - `attacks_2xx`: number of attack patterns answered with a 2xx status in 7 days; `None` = the user may not see
    traffic (the fact is left out). Ignored when `soft404` is true.
  - `waves`: scrape-wave hours in 7 days; `None` = the user may not see traffic.
  - returns `{"tone": "bad" | "warn" | "ok" | "info", "text": str}`.
- Wording rule (design §6.2): at most three facts, worst first, numbers as digits, ends with a full stop, no fact the
  user's role may not see. The fixed order of facts and their tones:

| # | Condition | Tone | Text of the fact |
|---|---|---|---|
| 1 | `down` | bad | `site is down` |
| 2 | critical + high > 0 | bad | `N critical or high finding(s) open` |
| 3 | not `soft404` and `attacks_2xx` > 0 | bad | `N attack pattern(s) answered with 2xx in 7 days` |
| 4 | `cert_days` < 0 | bad | `certificate expired` |
| 5 | 0 <= `cert_days` <= 14 | warn | `certificate expires in N day(s)` |
| 6 | medium + low > 0 | warn | `N lower finding(s) open` |
| 7 | `waves` > 0 | warn | `N traffic wave(s) in 7 days` |
| 8 | `soft404` | info | `answers 200 for any address` |

  No fact → `{"tone": "ok", "text": "Nothing urgent."}`. The tone is the worst tone among the facts KEPT (the first
  three); worst to best: bad, warn, info, ok.
- The class name is `vline`, not `verdict`: `.verdict` already exists in `sentinel/static/v2/app.css` (near line 582)
  as a pill used by `sentinel/templates/action.html`. Do not touch it.

- [ ] **Step 1: Write the failing test.** Create `tests/test_verdict.py` with exactly:

```python
"""One-sentence verdicts (sentinel/verdict.py, next6 plan 04): pure functions, exact sentences."""
import pytest

from sentinel import verdict

CASES = [
    ({}, "ok", "Nothing urgent."),
    ({"findings": {"critical": 0, "high": 0, "medium": 0, "low": 0}, "cert_days": 15, "attacks_2xx": 0, "waves": 0},
     "ok", "Nothing urgent."),
    ({"down": True, "findings": {"critical": 1, "high": 1, "low": 2}, "attacks_2xx": 3, "cert_days": 5},
     "bad", "Site is down, 2 critical or high findings open, 3 attack patterns answered with 2xx in 7 days."),
    ({"findings": {"high": 1}}, "bad", "1 critical or high finding open."),
    ({"attacks_2xx": 1}, "bad", "1 attack pattern answered with 2xx in 7 days."),
    ({"cert_days": -2}, "bad", "Certificate expired."),
    ({"cert_days": 0}, "warn", "Certificate expires in 0 days."),
    ({"cert_days": 1}, "warn", "Certificate expires in 1 day."),
    ({"cert_days": 14, "findings": {"low": 2}, "waves": 1},
     "warn", "Certificate expires in 14 days, 2 lower findings open, 1 traffic wave in 7 days."),
    ({"findings": {"medium": 1}, "attacks_2xx": None, "waves": None}, "warn", "1 lower finding open."),
    ({"soft404": True}, "info", "Answers 200 for any address."),
    ({"soft404": True, "attacks_2xx": 4}, "info", "Answers 200 for any address."),
    ({"soft404": True, "waves": 2}, "warn", "2 traffic waves in 7 days, answers 200 for any address."),
    ({"down": True, "findings": {"critical": 2}, "cert_days": -1, "waves": 9, "soft404": True},
     "bad", "Site is down, 2 critical or high findings open, certificate expired."),
]


@pytest.mark.parametrize("kw, tone, text", CASES)
def test_site_sentences(kw, tone, text):
    assert verdict.site(**kw) == {"tone": tone, "text": text}


def test_site_shape():
    for kw, _tone, _text in CASES:
        v = verdict.site(**kw)
        assert set(v) == {"tone", "text"} and v["tone"] in verdict.TONES
        assert v["text"].endswith(".") and v["text"].count(", ") <= 2 and v["text"][0] == v["text"][0].upper()


def test_helpers():
    assert verdict._n(1, "finding") == "1 finding" and verdict._n(0, "day") == "0 days"
    assert verdict._n(3, "finding") == "3 findings"
    assert verdict._join([]) == "Nothing urgent."
    assert verdict._join(["a", "b", "c", "d"]) == "A, b, c."
    assert verdict._verdict([]) == {"tone": "ok", "text": "Nothing urgent."}
    assert verdict._verdict([("warn", "x"), ("info", "y")]) == {"tone": "warn", "text": "X, y."}


def test_partial_renders_text_escaped_and_nothing_without_a_verdict():
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader("sentinel/templates"), autoescape=True)
    t = env.get_template("_verdict.html")
    assert t.render(verdict={"tone": "bad", "text": "<b>x</b>."}) == \
        '<p class="vline vline-bad" data-test="verdict">&lt;b&gt;x&lt;/b&gt;.</p>'
    assert t.render(verdict=None).strip() == "" and t.render().strip() == ""
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_verdict.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `ImportError: cannot import name 'verdict' from 'sentinel'`.

- [ ] **Step 3: Create `sentinel/verdict.py`** with exactly:

```python
"""One sentence that says what matters about a thing (next6 design §6.2). Pure functions: no database, no request.
Each returns {"tone": "bad" | "warn" | "ok" | "info", "text": str}. Wording: at most three facts, worst first,
numbers as digits, a full stop at the end, and no fact the user's role may not see (the caller passes None for it).
Plan 04 ships `site`; plan 05 appends `ip`, `project` and `check` to this file."""
from __future__ import annotations

TONES = ("bad", "warn", "ok", "info")
_RANK = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
MAX_FACTS = 3
NOTHING = "Nothing urgent."


def _n(n: int, word: str) -> str:
    """"1 finding", "3 findings", "0 days"."""
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _join(parts: list[str]) -> str:
    """The first three parts as one sentence: first letter upper case, a full stop at the end."""
    parts = [p for p in parts if p][:MAX_FACTS]
    if not parts:
        return NOTHING
    text = ", ".join(parts)
    return text[0].upper() + text[1:] + "."


def _verdict(facts: list[tuple[str, str]]) -> dict:
    """facts: (tone, text) pairs, worst first. The tone is the worst tone among the facts that are kept."""
    kept = facts[:MAX_FACTS]
    if not kept:
        return {"tone": "ok", "text": NOTHING}
    return {"tone": min((t for t, _ in kept), key=_RANK.__getitem__), "text": _join([x for _, x in kept])}


def site(*, findings: dict | None = None, down: bool = False, cert_days: int | None = None, soft404: bool = False,
         attacks_2xx: int | None = None, waves: int | None = None) -> dict:
    """The verdict of one site page. attacks_2xx and waves are None when the user may not see traffic."""
    f = findings or {}
    top = int(f.get("critical") or 0) + int(f.get("high") or 0)
    low = int(f.get("medium") or 0) + int(f.get("low") or 0)
    facts: list[tuple[str, str]] = []
    if down:
        facts.append(("bad", "site is down"))
    if top:
        facts.append(("bad", _n(top, "critical or high finding") + " open"))
    if not soft404 and attacks_2xx:
        facts.append(("bad", _n(attacks_2xx, "attack pattern") + " answered with 2xx in 7 days"))
    if cert_days is not None and cert_days < 0:
        facts.append(("bad", "certificate expired"))
    if cert_days is not None and 0 <= cert_days <= 14:
        facts.append(("warn", "certificate expires in " + _n(cert_days, "day")))
    if low:
        facts.append(("warn", _n(low, "lower finding") + " open"))
    if waves:
        facts.append(("warn", _n(waves, "traffic wave") + " in 7 days"))
    if soft404:
        facts.append(("info", "answers 200 for any address"))
    return _verdict(facts)
```

- [ ] **Step 4: Create `sentinel/templates/_verdict.html`** with exactly this one line (no line break inside it; a
  final newline at the end of the file is fine):

```html
{% if verdict %}<p class="vline vline-{{ verdict.tone }}" data-test="verdict">{{ verdict.text }}</p>{% endif %}
```

- [ ] **Step 5: Add the styles.** Append at the END of `sentinel/static/v2/app.css`:

```css
/* next6 plan 04: the one-sentence verdict under a page title (_verdict.html) */
.vline { margin: 8px 0 0; padding: 8px 12px; border-radius: 10px; border: 1px solid var(--line2); font-size: 14px; font-weight: 550; color: #c8d2e6; background: rgba(255,255,255,.03); }
.vline-bad { color: #ff9aa4; border-color: rgba(255,77,94,.4); background: rgba(255,77,94,.08); }
.vline-warn { color: #ffbd80; border-color: rgba(255,154,60,.4); background: rgba(255,154,60,.08); }
.vline-ok { color: #6fe6c6; border-color: rgba(45,212,167,.4); background: rgba(45,212,167,.07); }
.vline-info { color: #a8c5ff; border-color: rgba(138,180,255,.35); background: rgba(138,180,255,.07); }
```

- [ ] **Step 6: Run the tests.** Same command as Step 2. Expected: `17 passed`. If the last test fails only because the
  rendered text ends with a newline, change its first assert to compare `t.render(...).strip()`; change nothing else.

- [ ] **Step 7: Commit.**
  `git add sentinel/verdict.py sentinel/templates/_verdict.html sentinel/static/v2/app.css tests/test_verdict.py && git commit -m "verdict: site sentence, partial and styles (next6 plan 04)"`

---

## Task 5: `sentinel/sitepage.py` — identity, exposure and storefront blocks

**Files:**
- Create: `sentinel/sitepage.py`
- Create: `tests/test_sitepage.py`

**Interfaces:**
- New: `sitepage.build(conn, settings, user, srv, site: str) -> dict`. The caller (the route of Task 8) has already
  checked that the site exists and that the user may see it. Keys of the result, always all nine:
  - `site: str`, `soft404: bool`
  - `verdict: dict` — in this task always `verdict.site()`; Task 7 fills it.
  - `identity: dict` — `{"project": str, "project_url": str, "area": str, "live": dict | None}`; `project` is `""` for
    a site of the server itself; `project_url` is `""` when the user may not open that project; `live` is the entry
    of `live.site_states` for the site (`{"bad": int, "down": bool, "cert": int | None}`) or `None`.
  - `exposure: dict` — `{"rows": list[dict], "counts": dict, "checked_at": str | None, "soft404_at": str | None,
    "can_run": bool}`; `rows` = `exposure.open_findings(conn, srv["id"], {site})`; `counts` = number of rows per
    `severity`.
  - `hosts: dict` — `{"rows": list[dict], "headers": dict, "inventory": dict, "list_commit": str, "can_accept": bool}`.
  - `cert`, `traffic`, `attacks` — `None` in this task (Tasks 6 and 7).
- Existing names it uses (do not change them): `hostaudit.vhost_scope(conn, server_id) -> dict[str, str]` (site →
  area key; a project key, or `"server"`), `access.view_scope(conn, user, srv, show_all=True)` (a `Scope` with
  `.projects`: `None` = every project, else a set of keys), `access.member_role(conn, user, sid)`,
  `access.SUPERUSER`, `links.project(slug, key, tab="")`, `live.site_states(conn, server_id) -> dict`,
  `storefront.hosts(conn, sid, site) -> list[dict]`, `storefront.LIST_COMMIT`,
  `exposure.site_row(conn, sid, site) -> dict | None`, `exposure.open_findings(conn, sid, site_list) -> list[dict]`.
- Test users of `tests/roles_fixture.py` on server 1 (slug `redwood-staging`): `own` = owner, `mm` = manager,
  `dd` = developer of project `alpha`, `vv` = viewer of project `alpha`, `v0` = viewer of nothing, `out` = not a
  member.

- [ ] **Step 1: Write the failing tests.** Create `tests/test_sitepage.py` with exactly:

```python
"""One page per site (sentinel/sitepage.py, /site/<site>; next6 plan 04): blocks, roles, empty states."""
from __future__ import annotations

import datetime as dt
import time

import pytest

from sentinel import exposure, hostaudit, live, sitepage, trafficdict, trafficpages
from tests.roles_fixture import as_user, roles_app, user
from tests.test_exposure_web import finding

S = "/s/redwood-staging"
ALPHA, BETA, HOSTSITE = "alpha.example.com", "beta.example.com", "host.example.com"
SITES = {ALPHA: "alpha", BETA: "beta", HOSTSITE: "server"}


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES) if sid == 1 else {})
    a, s, c = roles_app(tmp_path)
    exposure.sync(c, _srv(c), [finding(ALPHA, "git-head"), finding(ALPHA, "headers", "low", "Missing security headers")],
                  set(SITES), SITES)
    for site in SITES:
        exposure.save_site(c, 1, site)
    c.commit()
    return a, s, c


def _srv(c):
    return c.execute("SELECT * FROM servers WHERE id = 1").fetchone()


def _build(app, name, site):
    a, s, c = app
    return sitepage.build(c, s, user(c, name), _srv(c), site)


def test_build_has_every_key(app):
    sp = _build(app, "own", ALPHA)
    assert set(sp) == {"site", "soft404", "verdict", "identity", "exposure", "cert", "traffic", "attacks", "hosts"}
    assert sp["site"] == ALPHA and sp["soft404"] is False
    assert set(sp["verdict"]) == {"tone", "text"}


def test_identity_block(app, monkeypatch):
    sp = _build(app, "own", ALPHA)
    assert sp["identity"]["project"] == "alpha" and sp["identity"]["project_url"].endswith("/project/alpha")
    assert sp["identity"]["project_url"].startswith(S + "/") and sp["identity"]["live"] is None
    host = _build(app, "own", HOSTSITE)["identity"]
    assert host["project"] == "" and host["project_url"] == "" and host["area"] == "server"
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 2, "down": True, "cert": 9}})
    assert _build(app, "vv", ALPHA)["identity"]["live"] == {"bad": 2, "down": True, "cert": 9}
    assert _build(app, "vv", ALPHA)["identity"]["project_url"].endswith("/project/alpha")


def test_exposure_block_and_who_may_run(app):
    ex = _build(app, "own", ALPHA)["exposure"]
    assert {r["check_key"] for r in ex["rows"]} == {"git-head", "headers"}
    assert ex["counts"] == {"high": 1, "low": 1} and ex["checked_at"] and ex["soft404_at"] is None
    assert ex["can_run"] is True
    assert _build(app, "mm", ALPHA)["exposure"]["can_run"] is True
    assert _build(app, "dd", ALPHA)["exposure"]["can_run"] is False
    assert _build(app, "vv", ALPHA)["exposure"]["can_run"] is False
    empty = _build(app, "own", BETA)["exposure"]
    assert empty["rows"] == [] and empty["counts"] == {}


def test_hosts_block(app):
    a, s, c = app
    h = _build(app, "own", ALPHA)["hosts"]
    assert h["rows"] == [] and h["headers"] == {} and h["inventory"] == {} and h["list_commit"]
    assert h["can_accept"] is True and _build(app, "vv", ALPHA)["hosts"]["can_accept"] is False
    c.execute("UPDATE exposure_sites SET headers = '{\"x-frame-options\": \"DENY\"}' WHERE server_id = 1 AND site = ?",
              (ALPHA,))
    assert _build(app, "own", ALPHA)["hosts"]["headers"] == {"x-frame-options": "DENY"}


def test_soft404_flag_in_build(app):
    a, s, c = app
    c.execute("UPDATE exposure_sites SET soft404 = 1, soft404_at = '2026-11-30T02:00:00+00:00' "
              "WHERE server_id = 1 AND site = ?", (ALPHA,))
    sp = _build(app, "own", ALPHA)
    assert sp["soft404"] is True and sp["exposure"]["soft404_at"] == "2026-11-30T02:00:00+00:00"
```

  (`dt`, `time`, `trafficdict`, `trafficpages` and `as_user` are used by the tests of Tasks 6, 7 and 8; leave the
  imports as they are.)

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `ImportError: cannot import name 'sitepage' from 'sentinel'`.

- [ ] **Step 3: Create `sentinel/sitepage.py`** with exactly:

```python
"""One page per site (next6 design §5): what Sentinel knows about one site, as blocks. build() returns a dict; a
block without data is None and the template shows nothing for it. The route checks first that the site exists and
that the user may see it (sentinel/routes/exposure.py site_or_404)."""
from __future__ import annotations

from . import access, exposure, hostaudit, links, live, storefront, verdict

HOST_AREAS = ("", "server")        # area keys of a site that belongs to no project


def _manages(conn, user, srv) -> bool:
    """Owner or manager of the server: the rule of can_run in sentinel/routes/exposure.py."""
    return access.member_role(conn, user, srv["id"]) in (access.SUPERUSER, "manager")


def _identity(conn, user, srv, site: str, state: dict | None) -> dict:
    area = (hostaudit.vhost_scope(conn, srv["id"]) or {}).get(site) or ""
    project = "" if area in HOST_AREAS else area
    scope = access.view_scope(conn, user, srv, show_all=True)
    sees = bool(project) and (scope.projects is None or project in scope.projects)
    return {"project": project, "project_url": links.project(srv["slug"], project) if sees else "",
            "area": area, "live": state}


def _exposure(conn, user, srv, site: str, row: dict) -> dict:
    rows = exposure.open_findings(conn, srv["id"], {site})
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
    return {"rows": rows, "counts": counts, "checked_at": row.get("checked_at"),
            "soft404_at": row.get("soft404_at"), "can_run": _manages(conn, user, srv)}


def _hosts(conn, user, srv, site: str, row: dict) -> dict:
    return {"rows": storefront.hosts(conn, srv["id"], site), "headers": row.get("headers") or {},
            "inventory": row.get("inventory") or {}, "list_commit": storefront.LIST_COMMIT,
            "can_accept": _manages(conn, user, srv)}


def build(conn, settings, user, srv, site: str) -> dict:
    row = exposure.site_row(conn, srv["id"], site) or {}
    soft = bool(row.get("soft404"))
    state = live.site_states(conn, srv["id"]).get(site)
    exp = _exposure(conn, user, srv, site, row)
    cert = None
    traffic = None
    attacks = None
    return {"site": site, "soft404": soft, "verdict": verdict.site(),
            "identity": _identity(conn, user, srv, site, state), "exposure": exp, "cert": cert,
            "traffic": traffic, "attacks": attacks, "hosts": _hosts(conn, user, srv, site, row)}
```

- [ ] **Step 4: Run the tests.** Same command as Step 2. Expected: `5 passed`.

- [ ] **Step 5: Commit.**
  `git add sentinel/sitepage.py tests/test_sitepage.py && git commit -m "sitepage: identity, exposure and storefront blocks (next6 plan 04)"`

---

## Task 6: `sitepage` — traffic block and "attacks answered with 2xx" block

**Files:**
- Modify: `sentinel/sitepage.py`
- Modify: `tests/test_sitepage.py`

**Interfaces:**
- Who may see the traffic of a site: `site in trafficpages.sites_for(conn, user, srv)` (existing function of
  `sentinel/trafficpages.py`, returns `dict[str, str]`). This is the "traffic permission" of this plan. When it is
  false, `traffic` and `attacks` are both `None`.
- `traffic` block: `None` when the site has no row of `traffic_site_hours` in the last 168 hours, else
  `{"reqs": int, "share": float, "attack_hits": int, "waves": int, "not_counted": bool, "url": str}`; `share` =
  suspicious requests in percent with one decimal; `not_counted` = the site's `soft404`; `url` = the Traffic page
  filtered on the site: `/s/<slug>/traffic?period=7d&site=<site>`.
- `attacks` block: `None` when the site is soft-404 or has no row, else a list (at most 20) of
  `{"label": str, "family": str, "severity": str, "hits": int, "last_day": str, "sample": str, "url": str}` from
  `traffic_hits` with `status_class = '2xx'`, `day` within the last 7 days, pattern family in
  `trafficdict.ATTACK_FAMILIES`. `url` is `links.attack(slug, label)` only when the user has `host_view` AND
  `cs_alerts` holds a row with that `label` for the server; else `""`. Reason: the page `/threats/attack/<label>`
  answers `404` without `host_view` and for a label CrowdSec never reported (`sentinel/routes/attacks.py`), and a
  traffic pattern label is not a CrowdSec label. A link that answers `404` fails `tests/test_links_crawl.py`.
- Tables (existing): `traffic_site_hours(server_id, site, hour INTEGER  -- epoch hours, reqs, suspicious, attack_hits,
  ips, ..., wave)`; `traffic_hits(server_id, project_key, site, pattern_id, day  -- 'YYYY-MM-DD', status_class, hits,
  ips, last_ip, last_at, sample)`; `traffic_patterns(id, kind, value, family, label, severity, ...)`;
  `cs_alerts(..., label TEXT, ..., server_id)`.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_sitepage.py`:

```python
def _traffic_rows(c, site, attack_hits=3, wave=1):
    h = int(time.time()) // 3600
    c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
              "VALUES(1, ?, ?, 1000, 50, ?, 10)", (site, h - 1, attack_hits))
    c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
              "VALUES(1, ?, ?, 1000, 0, 0, 10)", (site, h - 200))                    # older than 7 days: not counted
    c.execute("UPDATE traffic_site_hours SET wave = ? WHERE server_id = 1 AND site = ? AND hour = ?", (wave, site, h - 1))


def _hit(c, site, days_ago=0, status="2xx", hits=4):
    trafficdict.ensure_seed(c)
    pid, label = c.execute("SELECT id, label FROM traffic_patterns WHERE state = 'approved' AND "
                           "family = 'sensitive-file' ORDER BY id LIMIT 1").fetchone()
    now = dt.datetime.now(dt.timezone.utc)
    day = (now.date() - dt.timedelta(days=days_ago)).isoformat()
    c.execute("INSERT OR REPLACE INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits,"
              " ips, last_ip, last_at, sample) VALUES(1, 'alpha', ?, ?, ?, ?, ?, 2, '203.0.113.50', ?,"
              " 'GET /app/etc/env.php')", (site, pid, day, status, hits, now.isoformat(timespec="seconds")))
    return label


def test_traffic_block(app):
    a, s, c = app
    assert _build(app, "own", ALPHA)["traffic"] is None              # no row: no block
    _traffic_rows(c, ALPHA)
    t = _build(app, "own", ALPHA)["traffic"]
    assert t == {"reqs": 1000, "share": 5.0, "attack_hits": 3, "waves": 1, "not_counted": False,
                 "url": f"{S}/traffic?period=7d&site=alpha.example.com"}
    assert _build(app, "vv", ALPHA)["traffic"]["reqs"] == 1000       # a viewer of alpha sees alpha's traffic
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    assert _build(app, "own", ALPHA)["traffic"]["not_counted"] is True


def test_attacks_block(app):
    a, s, c = app
    assert _build(app, "own", ALPHA)["attacks"] is None
    label = _hit(c, ALPHA)
    _hit(c, ALPHA, days_ago=9)                                       # older than 7 days
    _hit(c, ALPHA, status="4xx", hits=50)                            # not answered with 2xx
    rows = _build(app, "own", ALPHA)["attacks"]
    assert len(rows) == 1 and rows[0]["hits"] == 4 and rows[0]["label"] == label
    assert rows[0]["family"] == "sensitive-file" and rows[0]["sample"] == "GET /app/etc/env.php"
    assert rows[0]["url"] == ""                                      # CrowdSec never reported that label
    c.execute("INSERT INTO cs_alerts(uuid, created_at, label, server_id) VALUES('u-1', '2026-11-30T00:00:00+00:00', ?, 1)",
              (label,))
    assert _build(app, "own", ALPHA)["attacks"][0]["url"].startswith(f"{S}/threats/attack/")
    assert _build(app, "vv", ALPHA)["attacks"][0]["url"] == ""       # no host_view: no link
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    assert _build(app, "own", ALPHA)["attacks"] is None              # soft 404: not counted


def test_no_traffic_blocks_without_traffic_access(app, monkeypatch):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    sp = _build(app, "own", ALPHA)
    assert sp["traffic"] is None and sp["attacks"] is None
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_traffic_block` with `assert None == {...}` (the first assert passes, the second fails).

- [ ] **Step 3: Implement.** In `sentinel/sitepage.py`:
  1. Replace the line `from . import access, exposure, hostaudit, links, live, storefront, verdict` with:

```python
import datetime as dt
import time
from urllib.parse import urlencode

from . import access, exposure, hostaudit, links, live, storefront, trafficdict, trafficpages, verdict
```

  2. After the line `HOST_AREAS = ("", "server")        # area keys of a site that belongs to no project` add:

```python
DAYS = 7                           # the window of the traffic and attack blocks
TOP = 20                           # rows of the attack block
```

  3. Directly before `def build(` add:

```python
def _traffic(conn, srv, site: str, soft: bool, now_hour: int) -> dict | None:
    r = conn.execute("SELECT COALESCE(SUM(reqs), 0), COALESCE(SUM(suspicious), 0), COALESCE(SUM(attack_hits), 0), "
                     "COALESCE(SUM(wave), 0), COUNT(*) FROM traffic_site_hours "
                     "WHERE server_id = ? AND site = ? AND hour >= ? AND hour <= ?",
                     (srv["id"], site, now_hour - DAYS * 24 + 1, now_hour)).fetchone()
    if not r[4]:
        return None
    return {"reqs": r[0], "share": round(100 * r[1] / r[0], 1) if r[0] else 0.0, "attack_hits": r[2], "waves": r[3],
            "not_counted": soft,
            "url": links._sp(srv["slug"], trafficpages.PAGE) + "?" + urlencode({"period": "7d", "site": site})}


def _attacks(conn, srv, site: str, host: bool, today: dt.date) -> list[dict] | None:
    since = (today - dt.timedelta(days=DAYS - 1)).isoformat()
    q = ",".join("?" * len(trafficdict.ATTACK_FAMILIES))
    out = []
    for r in conn.execute(
            f"SELECT p.label, p.value, p.family, p.severity, SUM(h.hits) AS hits, MAX(h.day) AS last_day, "
            f"MAX(h.sample) AS sample FROM traffic_hits h JOIN traffic_patterns p ON p.id = h.pattern_id "
            f"WHERE h.server_id = ? AND h.site = ? AND h.status_class = '2xx' AND h.day >= ? AND p.family IN ({q}) "
            f"GROUP BY p.id ORDER BY hits DESC, p.id LIMIT ?",
            (srv["id"], site, since, *trafficdict.ATTACK_FAMILIES, TOP)).fetchall():
        label = r["label"] or r["value"]
        known = host and conn.execute("SELECT 1 FROM cs_alerts WHERE server_id = ? AND label = ? LIMIT 1",
                                      (srv["id"], label)).fetchone() is not None
        out.append({"label": label, "family": r["family"], "severity": r["severity"], "hits": r["hits"],
                    "last_day": r["last_day"], "sample": r["sample"] or "",
                    "url": links.attack(srv["slug"], label) if known else ""})
    return out or None
```

  4. Inside `build`, replace the two lines `    traffic = None` and `    attacks = None` with:

```python
    traffic = None
    attacks = None
    if site in trafficpages.sites_for(conn, user, srv):          # the user may see this site's traffic
        traffic = _traffic(conn, srv, site, soft, int(time.time()) // 3600)
        if not soft:
            attacks = _attacks(conn, srv, site, access.can(conn, user, srv, "host_view"),
                               dt.datetime.now(dt.timezone.utc).date())
```

- [ ] **Step 4: Check the import.** Run `.venv/bin/python -c "import sentinel.sitepage, sentinel.web; print('ok')"`.
  Expected: `ok`. If it prints an `ImportError` that names a circular import, move the line
  `from . import ... trafficpages ...` so that `trafficpages` is imported inside `build` and inside `_traffic`
  instead (`from . import trafficpages` as the first line of each), and in the tests keep
  `monkeypatch.setattr(trafficpages, "sites_for", ...)` unchanged.

- [ ] **Step 5: Run the tests.** Same command as Step 2. Expected: `8 passed`. If `_hit` or the `cs_alerts` INSERT fails
  with a column error, open `sentinel/db.py`, find the `CREATE TABLE IF NOT EXISTS` of that table and name exactly
  its NOT NULL columns in the INSERT of the test; do not change `sentinel/sitepage.py` for that.

- [ ] **Step 6: Commit.**
  `git add sentinel/sitepage.py tests/test_sitepage.py && git commit -m "sitepage: traffic and attacks answered with 2xx (next6 plan 04)"`

---

## Task 7: `sitepage` — certificate block (plan 03 guard) and the verdict

**Files:**
- Modify: `sentinel/sitepage.py`
- Modify: `tests/test_sitepage.py`

**Interfaces:**
- `cert` block: `None` when nothing is known, else `{"days": int | None, "issued": list[dict] | None}`.
  `days` = days until the served certificate expires, from the probe's beat (`live.site_states(...)[site]["cert"]`).
  `issued` = `ctwatch.for_site(conn, srv["id"], site, limit=20)` of plan 03, or `None` when that list is empty or
  plan 03 was skipped.
- New private functions in `sentinel/sitepage.py`: `_has_ct() -> bool` (true when the module `sentinel.ctwatch`
  exists), `_issued(conn, server_id: int, site: str) -> list[dict] | None`, `_cert(conn, srv, site, state) -> dict | None`.
  The plan does not read any key of the rows of `for_site`: the design does not define them. The template of Task 8
  shows only how many there are; Task 10 moves plan 03's own markup for the rows.
- The verdict: `build` passes to `verdict.site` (Task 4) the facts the user may see: `findings` = the `counts` of the
  exposure block, `down` and `cert_days` from the live state, `soft404`, and — only when the user may see the site's
  traffic — `attacks_2xx` = number of rows of the attacks block (0 when the block is `None`) and `waves` = the
  `waves` of the traffic block (0 when the block is `None`). When the user may not see the traffic both are `None`.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_sitepage.py`:

```python
def test_cert_block(app, monkeypatch):
    monkeypatch.setattr(sitepage, "_has_ct", lambda: False)
    assert _build(app, "own", ALPHA)["cert"] is None                 # nothing known: no block
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 0, "down": False, "cert": 9}})
    assert _build(app, "own", ALPHA)["cert"] == {"days": 9, "issued": None}
    monkeypatch.setattr(sitepage, "_issued", lambda conn, sid, site: [{"serial": "0a"}, {"serial": "0b"}])
    assert _build(app, "own", ALPHA)["cert"] == {"days": 9, "issued": [{"serial": "0a"}, {"serial": "0b"}]}
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {})
    assert _build(app, "own", ALPHA)["cert"]["days"] is None


def test_issued_is_none_without_plan_03(app, monkeypatch):
    a, s, c = app
    monkeypatch.setattr(sitepage, "_has_ct", lambda: False)
    assert sitepage._issued(c, 1, ALPHA) is None


def test_verdict_uses_only_what_the_user_may_see(app, monkeypatch):
    a, s, c = app
    assert _build(app, "own", BETA)["verdict"] == {"tone": "ok", "text": "Nothing urgent."}
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    v = _build(app, "own", ALPHA)["verdict"]
    assert v == {"tone": "bad", "text": "1 critical or high finding open, 1 attack pattern answered with 2xx in 7 days, "
                                        "1 lower finding open."}
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    v = _build(app, "own", ALPHA)["verdict"]
    assert v == {"tone": "bad", "text": "1 critical or high finding open, 1 lower finding open."}
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 3, "down": True, "cert": -1}})
    assert _build(app, "own", ALPHA)["verdict"]["text"] == \
        "Site is down, 1 critical or high finding open, certificate expired."
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `AttributeError: <module 'sentinel.sitepage' ...> does not have the attribute '_has_ct'`.

- [ ] **Step 3: Implement.** In `sentinel/sitepage.py`:
  1. Directly after the line `import datetime as dt` add the line `import importlib.util`.
  2. Directly before `def build(` add:

```python
def _has_ct() -> bool:
    """Plan 03 (Certificate Transparency watch) is installed: the module sentinel/ctwatch.py exists."""
    return importlib.util.find_spec("sentinel.ctwatch") is not None


def _issued(conn, server_id: int, site: str) -> list[dict] | None:
    if not _has_ct():
        return None
    from . import ctwatch                       # plan 03; imported here so this module loads without it
    return ctwatch.for_site(conn, server_id, site, limit=20) or None


def _cert(conn, srv, site: str, state: dict | None) -> dict | None:
    days = (state or {}).get("cert")
    issued = _issued(conn, srv["id"], site)
    if days is None and not issued:
        return None
    return {"days": days, "issued": issued}
```

  3. Inside `build`, replace the line `    cert = None` with `    cert = _cert(conn, srv, site, state)`.
  4. Inside `build`, replace the line `    attacks = None` and the `if site in trafficpages.sites_for(...)` block that
     follows it (5 lines, added in Task 6) with:

```python
    attacks = None
    sees_traffic = site in trafficpages.sites_for(conn, user, srv)          # the user may see this site's traffic
    if sees_traffic:
        traffic = _traffic(conn, srv, site, soft, int(time.time()) // 3600)
        if not soft:
            attacks = _attacks(conn, srv, site, access.can(conn, user, srv, "host_view"),
                               dt.datetime.now(dt.timezone.utc).date())
    v = verdict.site(findings=exp["counts"], down=bool((state or {}).get("down")),
                     cert_days=(state or {}).get("cert"), soft404=soft,
                     attacks_2xx=len(attacks or []) if sees_traffic else None,
                     waves=(traffic or {}).get("waves", 0) if sees_traffic else None)
```

  5. In the `return {...}` of `build`, replace `"verdict": verdict.site(),` with `"verdict": v,`.

- [ ] **Step 4: Run the tests.** Same command as Step 2. Expected: `11 passed`.

- [ ] **Step 5: Commit.**
  `git add sentinel/sitepage.py tests/test_sitepage.py && git commit -m "sitepage: certificate block and verdict (next6 plan 04)"`

---

## Task 8: Route `/site/{site}` and template `site.html`

**Files:**
- Create: `sentinel/routes/site.py`
- Create: `sentinel/templates/site.html`
- Create: `sentinel/templates/_soft404.html`
- Modify: `sentinel/routes/exposure.py` (one new function)
- Modify: `sentinel/nav.py`
- Modify: `sentinel/web.py` (shared: added lines only)
- Modify: `sentinel/menu.py` (shared: added lines only)
- Modify: `tests/test_sitepage.py`, `tests/test_nav.py`

**Interfaces:**
- New route: `GET /site/{site}`, registered by `sentinel/routes/site.py` `register(app: FastAPI, h) -> None`,
  function name `site_page`. Under the server prefix it is `/s/<slug>/site/<site>`. Renders `site.html` with the
  context `site`, `sp` (= `sitepage.build(...)`), `verdict` (= `sp["verdict"]`), `host` (bool: the user has
  `host_view`).
- New function in `sentinel/routes/exposure.py`: `site_or_404(conn, user, srv, site: str) -> dict` — the row of
  `exposure.site_row` for a site the user may see; raises `HTTPException(404, "Not found.")` for no server, an
  unknown site, or a site outside the user's projects. It is the rule of the old page, moved into one function.
- `sentinel/nav.py`: the first path segment `site` becomes a server page; `nav.section_of("/site/x")` returns
  `"/host/exposure"` (the server switcher of `base.html` links to that section on another server, and `/site` alone
  is not a route). `nav.parent_of("/site/x")` stays `None`: the template draws its own back link, as the old page did.
- `sentinel/menu.py`: a site page lights the menu item `exposure`.
- New partial `sentinel/templates/_soft404.html`, macros `badge()` and `not_counted()`.
- UI sentences (exact): badge `Answers 200 for any address`; replacement text `not counted`; under the title of a
  soft-404 site: `A request for an address that cannot exist got a 200 answer, so attack hits are not counted for
  this site.`; exposure block without findings: `No open finding on this site.`; link for owner/manager:
  `Open the exposure check`; next to it: `Run now is on the Exposure page.`
- Design §5 item 3 says `"Check now" where the old page had it`. The old page (`sentinel/templates/exposure_site.html`)
  has no such button; "Run now" exists only on the list page `/host/exposure` (`POST /host/exposure/run`, a whole-server
  run). So this plan adds no button and no POST route: owner and manager get a link to the list page.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_sitepage.py`:

```python
def test_owner_opens_the_site_page(app):
    a, s, c = app
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}")
    assert html.status_code == 200
    html = html.text
    assert f"<h1>{ALPHA}</h1>" in html and 'data-test="verdict"' in html
    for block in ("site-identity", "site-exposure", "exp-hosts", "exp-headers"):
        assert f'data-test="{block}"' in html, block
    assert "git-head exposed" in html and "Open the exposure check" in html
    assert '/project/alpha"' in html


def test_viewer_of_alpha_gets_404_for_beta_site(app):
    a, s, c = app
    vv = as_user(a, "vv")
    ok = vv.get(f"{S}/site/{ALPHA}")
    assert ok.status_code == 200 and "Open the exposure check" not in ok.text and "Accept host" not in ok.text
    assert vv.get(f"{S}/site/{BETA}").status_code == 404
    assert vv.get(f"{S}/site/{HOSTSITE}").status_code == 404          # a site of the server: host viewers only
    assert as_user(a, "v0").get(f"{S}/site/{ALPHA}").status_code == 404
    assert as_user(a, "out").get(f"{S}/site/{ALPHA}").status_code == 404
    assert as_user(a, "mm").get(f"{S}/site/{BETA}").status_code == 200


def test_unknown_and_hostile_site_names_are_404(app):
    a, s, c = app
    tc = as_user(a, "own")
    for name in ("nope.example.com", "%3Cscript%3Ealert(1)%3C%2Fscript%3E", "a" * 300, "'%20OR%201=1--",
                 "ALPHA.EXAMPLE.COM%20"):
        r = tc.get(f"{S}/site/{name}")
        assert r.status_code == 404, name
        assert "<script>alert(1)" not in r.text


def test_empty_site_renders(app):
    a, s, c = app
    r = as_user(a, "own").get(f"{S}/site/{BETA}")                     # no finding, no traffic, no certificate
    assert r.status_code == 200 and "No open finding on this site." in r.text
    assert "Nothing urgent." in r.text
    for block in ("site-cert", "site-traffic", "site-attacks", "soft404", "not-counted"):
        assert f'data-test="{block}"' not in r.text, block


def test_full_site_renders_every_block(app, monkeypatch):
    a, s, c = app
    monkeypatch.setattr(live, "site_states", lambda conn, sid: {ALPHA: {"bad": 0, "down": False, "cert": 9}})
    _traffic_rows(c, ALPHA)
    label = _hit(c, ALPHA)
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    for block in ("site-cert", "site-traffic", "site-attacks"):
        assert f'data-test="{block}"' in html, block
    assert "9 days left" in html and "1,000" in html and "5.0%" in html and "GET /app/etc/env.php" in html
    assert label                                                     # the pattern has a label; the row shows it escaped
    assert f'href="{S}/traffic?period=7d&amp;site={ALPHA}"' in html


def test_soft404_site_shows_badge_and_not_counted(app):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (ALPHA,))
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="soft404"' in html and "Answers 200 for any address" in html
    assert 'data-test="not-counted"' in html and "not counted" in html
    assert 'data-test="site-attacks"' not in html


def test_no_traffic_block_without_traffic_access(app, monkeypatch):
    a, s, c = app
    _traffic_rows(c, ALPHA)
    _hit(c, ALPHA)
    c.commit()
    monkeypatch.setattr(trafficpages, "sites_for", lambda conn, user, srv: {})
    html = as_user(a, "vv").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="site-traffic"' not in html and 'data-test="site-attacks"' not in html
    assert "/traffic?" not in html and "answered with 2xx" not in html
```

  And in `tests/test_nav.py`, directly after the line
  `    assert nav.section_of("/host/exposure/site/a.example.com") == "/host/exposure"` (near line 29) add, with the same
  indentation:

```python
    assert nav.section_of("/site/a.example.com") == "/host/exposure"      # next6 plan 04
    assert nav.is_server_page("/site/a.example.com") and nav.parent_of("/site/a.example.com") is None
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_owner_opens_the_site_page` with `assert 404 == 200`.

- [ ] **Step 3: `sentinel/nav.py`.** Directly after the line
  `SERVER_PAGES = SERVER_PAGES | {"layer"}    # /layer/<kind>: one layer of the server on a page of its own` add:

```python
SERVER_PAGES = SERVER_PAGES | {"site"}     # next6 plan 04: /site/<site>, one page per site
```

  Then inside `def section_of(tail: str) -> str:`, directly before its last line
  `    return "/" + LIST_OF.get(first, first) if first else "/"`, add:

```python
    if first == "site":
        return "/host/exposure"         # next6 plan 04: a site page sits under the exposure list
```

- [ ] **Step 4: `sentinel/menu.py`.** Directly after the line `_SERVER_ACTIVE["layer"] = "targets"` add:

```python
_SERVER_ACTIVE["site"] = "exposure"  # next6 plan 04: /site/<site>
```

- [ ] **Step 5: `sentinel/routes/exposure.py`.** Directly before the line `def register(app: FastAPI, h) -> None:` add
  (two blank lines before and after, as between the other functions of the file):

```python
def site_or_404(conn, user, srv, site: str) -> dict:
    """The exposure_sites row of a site the user may see. 404 for no server, a site the server does not know, or a
    site outside the user's projects (the rule of the old site page; used by /site/<site> and by the old URL)."""
    row = exposure.site_row(conn, srv["id"], site) if srv else None
    sites = allowed_sites(conn, user, srv) if row else set()
    if row is None or (sites is not None and site not in sites):
        raise HTTPException(404, "Not found.")
    return row
```

- [ ] **Step 6: Create `sentinel/routes/site.py`** with exactly:

```python
"""One page per site (sentinel/sitepage.py, next6 plan 04): /site/<site> under the server prefix."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import sitepage
from .exposure import site_or_404


def register(app: FastAPI, h) -> None:
    @app.get("/site/{site}", response_class=HTMLResponse)
    def site_page(request: Request, site: str, user=Depends(h.current_user),
                  conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        site_or_404(conn, user, srv, site)
        sp = sitepage.build(conn, h.settings, user, srv, site)
        return h.render(request, "site.html", user, conn=conn, srv=srv, site=site, sp=sp, verdict=sp["verdict"],
                        host=useraccess.can(conn, user, srv, "host_view"))
```

- [ ] **Step 7: `sentinel/web.py`.** Directly after the line `from .routes import exposure as exposure_routes` (near line
  47) add:

```python
from .routes import site as site_routes          # next6 plan 04
```

  Directly after the line that starts with `    exposure_routes.register(app, h)` (near line 1991) add:

```python
    site_routes.register(app, h)           # next6 plan 04: one page per site
```

- [ ] **Step 8: Create `sentinel/templates/_soft404.html`** with exactly:

```html
{#- next6 plan 04: a site that answers 200 for any address (exposure_sites.soft404 = 1). -#}
{% macro badge() %}<span class="chip info" data-test="soft404">Answers 200 for any address</span>{% endmacro %}
{% macro not_counted() %}<span class="muted" data-test="not-counted">not counted</span> {{ badge() }}{% endmacro %}
```

- [ ] **Step 9: Create `sentinel/templates/site.html`** with exactly:

```html
{% extends "base.html" %}
{% set css = ['server', 'watch'] %}
{% from "_m2.html" import ic, empty_row with context %}
{% from "_soft404.html" import badge, not_counted %}
{#- One site on one page (next6 plan 04). Context: site, sp = sitepage.build(...), verdict = sp.verdict, host (the
    user sees the host pages). A block of sp that is None shows nothing. Works without JavaScript. -#}
{% block title %}{{ site }} · site{% endblock %}
{% set back = '/host/exposure' ~ ('?project=' ~ sp.identity.project if sp.identity.project and not host else '') %}
{% block crumbs %}<a href="{{ u(back) }}">Exposure</a><b>{{ site }}</b>{% endblock %}
{% block content %}
{% set inv = sp.hosts.inventory %}
<div class="sv">
<a class="backlink" href="{{ u(back) }}">{{ ic('arrow-left', 's') }} Seen from the internet</a>
<div class="head">
  <div>
    <div class="eyebrow">Site{% if sp.identity.project %} · project {{ sp.identity.project }}{% endif %}</div>
    <h1>{{ site }}</h1>
    {% include "_verdict.html" %}
    {% if sp.soft404 %}<p class="small">{{ badge() }} <span class="muted">A request for an address that cannot exist got a 200 answer, so attack hits are not counted for this site.</span></p>{% endif %}
  </div>
</div>
{% if flash %}<div class="note {{ 'bad' if flash.kind == 'bad' else 'ok' }} sec">{{ flash.msg }}</div>{% endif %}

<section class="card sec" data-test="site-identity">
  <div class="card-h"><span class="tile sm">{{ ic('globe', 's') }}</span><h2>Identity</h2></div>
  <dl class="kv">
    <dt>Project</dt><dd>{% if sp.identity.project_url %}<a href="{{ sp.identity.project_url }}">{{ sp.identity.project }}</a>{% elif sp.identity.project %}{{ sp.identity.project }}{% else %}<span class="muted">none: a site of the server itself</span>{% endif %}</dd>
    <dt>Area</dt><dd class="mono">{{ sp.identity.area or 'server' }}</dd>
    {% if sp.identity.live %}<dt>Live state</dt><dd>{% if sp.identity.live.down %}<span class="chip bad">down</span>{% else %}<span class="chip good">up</span>{% endif %}{% if sp.identity.live.bad %} <span class="small muted">{{ sp.identity.live.bad }} failed checks in a row</span>{% endif %}</dd>{% endif %}
  </dl>
</section>

<section class="card flush sec" data-test="site-exposure">
  <div class="card-h"><span class="tile sm">{{ ic('alert', 's') }}</span><h2>Open findings of this site</h2><span class="sub">{% if sp.exposure.checked_at %}last check {{ sp.exposure.checked_at[:16]|replace('T', ' ') }} UTC{% else %}not checked yet{% endif %}</span></div>
  {% if sp.exposure.rows %}
  <div class="scroll-x"><table class="t stack">
    <tbody>{% for r in sp.exposure.rows %}<tr><td class="lead"><span class="sev {{ r.severity }}">{{ r.severity }}</span></td><td class="main"><a class="tt" href="{{ u('/host/exposure/' ~ r.id) }}"><b>{{ r.title }}</b></a>{% if r.detail %}<span class="sub clip" title="{{ r.detail }}">{{ r.detail }}</span>{% endif %}</td></tr>{% endfor %}</tbody>
  </table></div>
  {% else %}{{ empty_row('No open finding on this site.') }}{% endif %}
  {% if sp.exposure.can_run %}<p class="small"><a class="btn sm" href="{{ u('/host/exposure') }}">Open the exposure check</a> <span class="muted">Run now is on the Exposure page.</span></p>{% endif %}
</section>

{% if sp.cert %}
<section class="card sec" data-test="site-cert">
  <div class="card-h"><span class="tile sm">{{ ic('file-text', 's') }}</span><h2>Certificate</h2></div>
  {% if sp.cert.days is not none %}<p class="small">Certificate served: {% if sp.cert.days < 0 %}<span class="chip bad">expired</span>{% else %}<b>{{ sp.cert.days }} days left</b>{% endif %}</p>{% endif %}
  {% if sp.cert.issued %}<p class="small muted" data-test="site-ct-count">Certificates issued, from Certificate Transparency: {{ sp.cert.issued|length }}.</p>{% endif %}
  {#- CT-BLOCK next6 plan 04 Task 10: the "Certificates issued" block of plan 03 goes directly below this line -#}
</section>
{% endif %}

{% if sp.traffic %}
<section class="card sec" data-test="site-traffic">
  <div class="card-h"><span class="tile sm">{{ ic('activity', 's') }}</span><h2>Traffic</h2><span class="sub">last 7 days</span></div>
  <dl class="kv">
    <dt>Requests</dt><dd class="num">{{ '{:,}'.format(sp.traffic.reqs) }}</dd>
    <dt>Suspicious</dt><dd class="num">{{ '%.1f'|format(sp.traffic.share) }}%</dd>
    <dt>Attack hits</dt><dd class="num">{% if sp.traffic.not_counted %}{{ not_counted() }}{% else %}{{ '{:,}'.format(sp.traffic.attack_hits) }}{% endif %}</dd>
    <dt>Wave hours</dt><dd class="num">{{ sp.traffic.waves }}</dd>
  </dl>
  <p class="small"><a href="{{ sp.traffic.url }}">Traffic of this site {{ ic('arrow', 's') }}</a></p>
</section>
{% endif %}

{% if sp.attacks %}
<section class="card flush sec" data-test="site-attacks">
  <div class="card-h"><span class="tile sm">{{ ic('threats', 's') }}</span><h2>Attacks answered with 2xx</h2><span class="sub">last 7 days · a known attack address got a normal answer</span></div>
  <div class="scroll-x"><table class="t stack">
    <thead><tr><th class="main">Attack</th><th>Kind</th><th class="r">Requests</th><th>Last day</th></tr></thead>
    <tbody>{% for x in sp.attacks %}<tr><td class="main wrap">{% if x.url %}<a class="tt" href="{{ x.url }}"><b>{{ x.label }}</b></a>{% else %}<b>{{ x.label }}</b>{% endif %}{% if x.sample %}<span class="sub mono clip" title="{{ x.sample }}">{{ x.sample }}</span>{% endif %}</td><td class="small nowrap" data-l="Kind">{{ x.family }}</td><td class="r num" data-l="Requests">{{ '{:,}'.format(x.hits) }}</td><td class="small nowrap" data-l="Last day">{{ x.last_day }}</td></tr>{% endfor %}</tbody>
  </table></div>
</section>
{% endif %}

<section class="card flush sec" data-test="exp-hosts">
  <div class="card-h"><span class="tile sm">{{ ic('globe', 's') }}</span><h2>Script and form hosts</h2><span class="sub">external hosts only · the first inventory is the accepted baseline</span></div>
  {% if sp.hosts.rows %}
  <div class="scroll-x"><table class="t stack">
    <thead><tr><th>Kind</th><th class="main">Host</th><th>First seen (UTC)</th><th>Accepted</th></tr></thead>
    <tbody>
    {% for x in sp.hosts.rows %}
    <tr>
      <td class="small nowrap" data-l="Kind">{{ x.kind }}</td>
      <td class="main wrap"><b class="mono">{{ x.host }}</b>{% if x.url %}<span class="sub mono clip" title="{{ x.url }}">{{ x.url }}</span>{% endif %}</td>
      <td class="small nowrap" data-l="First seen">{{ (x.first_seen or '')[:16]|replace('T', ' ') }}</td>
      <td class="small nowrap end">{% if x.accepted_at %}{{ 'baseline' if x.accepted_by == 'baseline' else 'by ' ~ x.accepted_by }} <span class="tiny muted">{{ x.accepted_at[:10] }}</span>
        {% elif sp.hosts.can_accept %}<form method="post" action="{{ u('/host/exposure/site/' ~ site ~ '/accept') }}">
          <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="{{ x.kind }}"><input type="hidden" name="hostname" value="{{ x.host }}">
          <button class="btn sm" type="submit">{{ ic('check', 's') }} Accept host</button></form>
        {% else %}<span class="chip warn">not accepted</span>{% endif %}</td>
    </tr>
    {% endfor %}
    </tbody>
  </table></div>
  {% else %}{{ empty_row('No external host: the pages load scripts and post forms only to the site itself.') }}{% endif %}
</section>

<div class="grid g-main sec">
  <section class="card" data-test="exp-headers">
    <div class="card-h"><span class="tile sm">{{ ic('file-text', 's') }}</span><h2>Response headers</h2><span class="sub">home page · sanitised: no cookie value is kept</span></div>
    {% if sp.hosts.headers %}
    <dl class="kv">{% for k, v in sp.hosts.headers|dictsort %}<dt class="mono">{{ k }}</dt><dd class="small mono">{{ v or '(present)' }}</dd>{% endfor %}</dl>
    {% else %}<p class="small muted">Not read yet.</p>{% endif %}
  </section>
  <section class="card">
    <div class="card-h"><span class="tile sm">{{ ic('help', 's') }}</span><h2>How it is read</h2></div>
    <p class="small">One GET of the home page and one of <span class="mono">/checkout/cart/</span>, at the same one request a second as the rest of the check. Kept: the hosts of <span class="mono">&lt;script src&gt;</span> and <span class="mono">&lt;form action&gt;</span>, and a SHA-256 of each inline script ({{ (inv.inline or [])|length }} last time; shown only, they change with every deploy). Nothing else of the page is stored.</p>
    <p class="small muted">Magecart hosts: the maltrail Trails list <span class="mono">magentocore.txt</span> frozen at commit {{ sp.hosts.list_commit }} (MIT). Accepting a host closes its “new host” and “look-alike” findings; a Magecart or non-existing domain stays a finding.</p>
    <p class="small muted">Once per check, one more request asks for an address that cannot exist. A 200 answer means the site answers 200 for any address{% if sp.exposure.soft404_at %} (last asked {{ sp.exposure.soft404_at[:16]|replace('T', ' ') }} UTC){% endif %}.</p>
    {% if inv.pages %}<p class="tiny muted">Pages read: {% for p in inv.pages %}<span class="mono">{{ p }}</span>{{ ', ' if not loop.last %}{% endfor %}</p>{% endif %}
  </section>
</div>
</div>
{% endblock %}
```

  The sections "Open findings", "Script and form hosts", "Response headers" and "How it is read" are the content of
  the old `sentinel/templates/exposure_site.html`, with `rows` → `sp.exposure.rows`, `hosts` → `sp.hosts.rows`,
  `row.headers` → `sp.hosts.headers`, `row.inventory` → `sp.hosts.inventory`, `list_commit` →
  `sp.hosts.list_commit`, `can_accept` → `sp.hosts.can_accept`, `page` → the literal `/host/exposure`. Nothing of the
  old page is lost. If an icon name does not exist in `sentinel/static/v2/icons.svg` (check each of `globe`, `alert`,
  `file-text`, `activity`, `threats`, `help`, `arrow`, `arrow-left`, `check` with
  `grep -c '<symbol id="i-NAME"' sentinel/static/v2/icons.svg`; expected `1`), use `file-text` instead of the missing
  one. `tests/test_style.py` checks this, and also that no template holds ` style="`, an inline `<script>` or an
  `on...=` attribute: the template above holds none; keep it so.

- [ ] **Step 10: Run the tests.** Same command as Step 2 (expected: `18 passed`), then the same command form for
  `tests/test_nav.py` and for `tests/test_style.py` (expected: all pass).

- [ ] **Step 11: Commit.**
  `git add sentinel/routes/site.py sentinel/routes/exposure.py sentinel/templates/site.html sentinel/templates/_soft404.html sentinel/nav.py sentinel/web.py sentinel/menu.py tests/test_sitepage.py tests/test_nav.py && git commit -m "site page: /site/<site> with every block (next6 plan 04)"`

---

## Task 9: `links.site` points to the new page; the old URL answers 303

**Files:**
- Modify: `sentinel/links.py` (shared: added lines only)
- Modify: `sentinel/routes/exposure.py`
- Modify: `sentinel/templates/exposure.html`, `sentinel/templates/exposure_finding.html`
- Modify: `tests/test_sitepage.py`, `tests/test_links.py`, `tests/test_report_links.py`,
  `tests/test_project_routes.py`, `tests/test_seed_rich.py`

**Interfaces:**
- `links.site(slug: str, site: str) -> str` returns `/s/<slug>/site/<quoted site>` (before: `/s/<slug>/host/exposure/site/<quoted site>`).
  Its callers need no change: `sentinel/projectmap.py`, `sentinel/trafficpages.py`, `sentinel/livepages.py`,
  `sentinel/live.py`, `sentinel/projectview.py`, `sentinel/routes/search.py`.
- `GET /host/exposure/site/{site}` (function `exposure_site` in `sentinel/routes/exposure.py`): first
  `site_or_404(conn, user, srv, site)` (Task 8), then `303` to `links.site(srv["slug"], site)`. The server prefix is
  kept because `links.site` builds the URL from `srv["slug"]`. A site outside the user's projects is `404`, not `303`.
- `POST /host/exposure/site/{site}/accept` keeps its URL and its checks; after it, the browser goes to the new page.
- Not changed on purpose: `sentinel/exposure.py` `headers_check` keeps the event ref `f"{PAGE}/site/{site}"`. Events
  already stored carry the old URL too, and the old URL redirects.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_sitepage.py`:

```python
def test_old_url_redirects_and_keeps_the_server_prefix(app):
    a, s, c = app
    from sentinel import links
    assert links.site("redwood-staging", ALPHA) == f"{S}/site/{ALPHA}"
    assert links.site("meridian", "a b.example.com") == "/s/meridian/site/a%20b.example.com"
    r = as_user(a, "own").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{S}/site/{ALPHA}"
    r = as_user(a, "vv").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{S}/site/{ALPHA}"


def test_old_url_404_for_other_project(app):
    a, s, c = app
    vv = as_user(a, "vv")
    for url in (f"{S}/host/exposure/site/{BETA}", f"{S}/site/{BETA}", f"{S}/host/exposure/site/nope.example.com"):
        assert vv.get(url, follow_redirects=False).status_code == 404, url
    assert as_user(a, "out").get(f"{S}/host/exposure/site/{ALPHA}", follow_redirects=False).status_code == 404


def test_lists_link_to_the_new_page(app):
    a, s, c = app
    html = as_user(a, "own").get(f"{S}/host/exposure").text
    assert f'href="{S}/site/{ALPHA}"' in html and "/host/exposure/site/" not in html
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_old_url_redirects_and_keeps_the_server_prefix` on the first `links.site` assert.

- [ ] **Step 3: `sentinel/links.py`.** The file is shared: do not edit the existing `def site`. Append at the END of the
  file (two blank lines before it):

```python
def site(slug: str, site: str) -> str:      # noqa: F811 - next6 plan 04: replaces the definition above (added lines only)
    """The page of one site (sentinel/sitepage.py): /s/<slug>/site/<site>."""
    return _sp(slug, f"/site/{_q(site)}")
```

  Python keeps the LAST definition of a name in a module, so every caller of `links.site` now gets the new URL.

- [ ] **Step 4: `sentinel/routes/exposure.py`, the old page.** Find `def exposure_site(request: Request, site: str,` (near
  line 118). Replace its whole body — every line from `        row = exposure.site_row(conn, srv["id"], site) if srv
  else None` to the end of the `return h.render(request, "exposure_site.html", ...)` statement (the statement ends at
  the line that holds `list_commit=storefront.LIST_COMMIT)`; if plan 03 added one more keyword argument to that
  `h.render` call, it goes away too) — with these two lines:

```python
        site_or_404(conn, user, srv, site)          # next6 plan 04: the same 404 as the new page, before the redirect
        return RedirectResponse(links.site(srv["slug"], site), status_code=303)
```

  Keep the decorator `@app.get(PAGE + "/site/{site}", response_class=HTMLResponse)` and the `def` lines as they are.

- [ ] **Step 5: `sentinel/routes/exposure.py`, the accept redirect and the imports.** In `def exposure_accept(`, replace
  the line `        return RedirectResponse(nav.server_path(srv["slug"], f"{PAGE}/site/{site}"), status_code=303)` with
  `        return RedirectResponse(links.site(srv["slug"], site), status_code=303)`. At the top of the file, in the line
  `from .. import exposure, exposure_ports, hostaudit, nav, storefront, triage`, add `links` after `hostaudit`
  (keep any name another plan added to that line). Then run
  `grep -n "storefront\.\|nav\.\|ctwatch" sentinel/routes/exposure.py`. If no line uses `storefront.`, remove
  `storefront` from that import line; the same for `nav.` and `nav`; and if `ctwatch` is imported but no line uses
  `ctwatch.`, remove that import.

- [ ] **Step 6: The two templates.** In `sentinel/templates/exposure.html` (near line 70) replace
  `href="{{ u(exp.page ~ '/site/' ~ x) }}"` with `href="{{ u('/site/' ~ x) }}"`. In
  `sentinel/templates/exposure_finding.html` (near line 41) replace `href="{{ u('/host/exposure/site/' ~ f.site) }}"`
  with `href="{{ u('/site/' ~ f.site) }}"`. Change nothing else on those lines.

- [ ] **Step 7: The tests that name the old URL.** Make exactly these replacements:
  - `tests/test_links.py` (near line 19): `"/s/meridian/host/exposure/site/alpha.example.com"` → `"/s/meridian/site/alpha.example.com"`.
  - `tests/test_report_links.py` (near line 12): `f'href="{S}/host/exposure/site/{ALPHA_SITE}"'` → `f'href="{S}/site/{ALPHA_SITE}"'`.
  - `tests/test_project_routes.py` (near lines 117 and 160, two lines): `/s/redwood-staging/host/exposure/site/{ALPHA_SITE}` → `/s/redwood-staging/site/{ALPHA_SITE}`.
  - `tests/test_seed_rich.py` (near line 13): `f"/host/exposure/site/{ALPHA_SITE}"` → `f"/site/{ALPHA_SITE}"`.
  Do NOT change `tests/test_nav.py` line `nav.section_of("/host/exposure/site/a.example.com")`, nor
  `tests/test_menu_links.py` line `nav.list_parent("/host/exposure/site/a.example.com")`, nor
  `tests/test_exposure_web.py` `site = f"{PAGE}/site/alpha.example.com"`: they stay true (the test client follows
  the redirect and the new page holds `data-test="exp-hosts"`, the hosts, the headers and "Accept host").

- [ ] **Step 8: Run the tests.** Same command as Step 2 (expected: `21 passed`). Then, one file at a time with the same
  command form: `tests/test_links.py`, `tests/test_exposure_web.py`, `tests/test_report_links.py`,
  `tests/test_project_routes.py`, `tests/test_seed_rich.py`. Expected: all pass.

- [ ] **Step 9: Commit.**
  `git add sentinel/links.py sentinel/routes/exposure.py sentinel/templates/exposure.html sentinel/templates/exposure_finding.html tests/ && git commit -m "site page: links.site and the old URL point to /site/<site> (next6 plan 04)"`

---

## Task 10: Move the "Certificates issued" block of plan 03 out of `exposure_site.html`

**Files:**
- Modify: `sentinel/templates/site.html`
- Modify: `sentinel/templates/exposure_site.html` (it is deleted in Task 15)
- Modify: `sentinel/routes/site.py` (only when the block reads a variable the old route passed, Step 4 item 4)
- Modify: `tests/test_sitepage.py`

**Interfaces:**
- Plan 03 (design §4.2) shows the list of `ctwatch.for_site(conn, server_id, site, limit=20)` "as a block at the end
  of the existing `exposure_site.html`" until this plan exists. Its heading is "Certificates issued".
- Target: in `sentinel/templates/site.html`, directly below the marker line
  `{#- CT-BLOCK next6 plan 04 Task 10: the "Certificates issued" block of plan 03 goes directly below this line -#}`.
- In `site.html` the rows are `sp.cert.issued`: a list of the dicts of `ctwatch.for_site`, or `None`. The marker
  line sits inside `{% if sp.cert %}`, so the block is drawn only when the site has a certificate fact to show.
- The design does not name the template variables of plan 03's block. This task finds them in the block itself
  (Step 2) and sets them in `site.html` (Step 4); it does not rely on a name.

- [ ] **Step 1: Is plan 03 there?** Run `test -f sentinel/ctwatch.py && echo PLAN03 || echo NO-PLAN03` and
  `grep -n "Certificates issued" sentinel/templates/exposure_site.html`.
  - `NO-PLAN03`, or the `grep` prints nothing: plan 03 was skipped or put its block elsewhere. Tick every step of
    this task as "not applicable", commit nothing, go to Task 11. The site page already works without it (Task 7
    `test_issued_is_none_without_plan_03`).
  - Otherwise continue.

- [ ] **Step 2: Find the block.** Open `sentinel/templates/exposure_site.html`. The block is the `<section ...>` element
  that holds the heading text `Certificates issued`, from its `<section` line to its matching `</section>` line,
  PLUS, when present: the `{% if ... %}` line directly above that `<section` and the `{% endif %}` line directly
  below that `</section>` (a pair that wraps only this section), and a Jinja comment `{#- ... -#}` directly above
  that names plan 03 or `ct`. Note two things:
  - the NAME of the template variable the block loops over: the name after `in` in its `{% for ... in NAME %}` line
    (for example `ct`, `certs` or `issued`);
  - every OTHER template variable the block reads that the old page did not have at commit `bb48e76`. The old page
    had exactly these: `site`, `row`, `hosts`, `rows`, `area`, `host`, `can_accept`, `page`, `list_commit`, `flash`,
    `inv`, `back`. A name used in a `{% if ... %}` or `{{ ... }}` of the block that is not in this list, is not NAME
    and is not a loop variable of the block is such a variable (for example a switch like `ct_on`). For each one,
    find the keyword argument with the same name in the `h.render(request, "exposure_site.html", ...)` call of plan
    03 and copy its value expression: run `git log -p -S"exposure_site.html" -- sentinel/routes/exposure.py | grep -n "^-.*NAME2="`
    with NAME2 = that variable name (Task 9 removed the call, so it is in the history).

- [ ] **Step 3: Write the failing test.** Append to `tests/test_sitepage.py`:

```python
def test_certificates_issued_block_moved(app, monkeypatch):
    import pathlib
    a, s, c = app
    old = pathlib.Path("sentinel/templates/exposure_site.html")
    assert not old.exists() or "Certificates issued" not in old.read_text()
    assert "CT-BLOCK" in pathlib.Path("sentinel/templates/site.html").read_text()
    if not sitepage._has_ct():
        return
    c.execute("INSERT INTO ct_certs(server_id, site, serial, issuer, names, not_before, not_after, first_seen, baseline)"
              " VALUES(1, ?, '0a1b2c', 'C=US, O=Test CA', '[\"alpha.example.com\"]', '2026-11-01T00:00:00+00:00',"
              " '2027-02-01T00:00:00+00:00', '2026-11-02T00:00:00+00:00', 1)", (ALPHA,))
    c.commit()
    html = as_user(a, "own").get(f"{S}/site/{ALPHA}").text
    assert 'data-test="site-cert"' in html and 'data-test="site-ct-count"' in html
    assert "0a1b2c" in html or "Test CA" in html                    # a row of plan 03's block is on the new page
    assert as_user(a, "vv").get(f"{S}/site/{ALPHA}").status_code == 200
```

  Run `.venv/bin/python -m pytest tests/test_sitepage.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`.
  Expected: FAIL on the first assert (`"Certificates issued"` is still in the old template).

- [ ] **Step 4: Move it.** Cut the block found in Step 2 out of `sentinel/templates/exposure_site.html` and paste it into
  `sentinel/templates/site.html` directly below the `CT-BLOCK` marker line (inside the `<section ... data-test="site-cert">`).
  Then make these changes to the pasted block, and no other:
  1. Directly above the pasted block add `{% set NAME = sp.cert.issued or [] %}` with NAME = the variable name noted in
     Step 2. If the block reads that variable through another object (for example `row.ct`), replace that expression
     in the pasted block with `(sp.cert.issued or [])` instead.
  2. Change the pasted block's outer `<section ...>` and `</section>` tags to `<div class="sec-s">` and `</div>` (a
     `<section>` inside the certificate `<section>` would draw a card inside a card). Keep every attribute
     `data-test="..."` of the old `<section>` on the new `<div>`.
  3. If the pasted block uses a macro that `site.html` does not import (look at the `{% from ... import ... %}` lines
     at the top of `exposure_site.html` that plan 03 added or changed), add the same name to the matching
     `{% from ... import ... %}` line at the top of `site.html`.
  4. For each OTHER variable noted in Step 2: in `sentinel/routes/site.py`, inside `def site_page(`, add it as one
     more keyword argument at the end of the `h.render(request, "site.html", ...)` call, with the value expression
     copied in Step 2 (write `h.settings` where the old call had `h.settings`; `conn`, `srv`, `site`, `user` have
     the same names in `site_page`). If the old expression used a module that `sentinel/routes/site.py` does not
     import, add that import at the top of the file. Example: a switch `ct_on=h.settings.ct` in the old call becomes
     `ct_on=h.settings.ct` in the new call. If Step 2 found no value for a variable, write
     `{% set NAME2 = true %}` directly above the pasted block instead and say so in the task report.

- [ ] **Step 5: The route.** Plan 03 passed the rows to the old template from `exposure_site` in
  `sentinel/routes/exposure.py`; Task 9 removed that `h.render` call. Run
  `grep -n "ctwatch" sentinel/routes/exposure.py`: expected no output. If a line still imports `ctwatch` and no
  line uses `ctwatch.`, remove the import.

- [ ] **Step 6: Run the tests.** Same command as Step 3 (expected: `22 passed`), then the same command form for
  `tests/test_style.py`. If plan 03 has a test file that opens `/host/exposure/site/<site>` and looks for
  "Certificates issued" (find it with `grep -ln "Certificates issued" tests/`), run that file too: the test client
  follows the `303`, so it must still pass; if it asserts on the old template's file content, change that assert to
  read `sentinel/templates/site.html`.

- [ ] **Step 7: Commit.**
  `git add sentinel/templates/site.html sentinel/templates/exposure_site.html sentinel/routes/exposure.py sentinel/routes/site.py tests/ && git commit -m "site page: certificates issued moved from the old storefront page (next6 plan 04)"`

---

## Task 11: Badge on the exposure site list; "not counted" in the per-site traffic table

**Files:**
- Modify: `sentinel/routes/exposure.py`
- Modify: `sentinel/trafficpages.py`
- Modify: `sentinel/templates/exposure.html`, `sentinel/templates/traffic.html`
- Modify: `tests/test_soft404.py`

**Interfaces:**
- `sentinel/routes/exposure.py` `section(conn, user, srv, project=None) -> dict | None`: the dict gains the key
  `"soft404": set[str]` = `exposure.soft404_sites(conn, srv["id"])`.
- `sentinel/trafficpages.py` `traffic_page`: each row of `per_site` gains `"soft404": bool`.
- Macros of `sentinel/templates/_soft404.html` (Task 8): `badge()` renders
  `<span class="chip info" data-test="soft404">Answers 200 for any address</span>`; `not_counted()` renders
  `<span class="muted" data-test="not-counted">not counted</span>` followed by the badge.

- [ ] **Step 1: Write the failing tests.** In `tests/test_soft404.py`, replace the import block at the top (the lines from
  `import datetime as dt` to `from tests.test_exposure import SEAMS, _server, transport`) with:

```python
import datetime as dt
import time

import httpx
import pytest

from sentinel import exposure, hostaudit, traffic, trafficpages
from tests.roles_fixture import as_user, make_roles_db, roles_app
from tests.test_exposure import SEAMS, _server, transport
```

  and append at the end of the file:

```python
A, B = "alpha.example.com", "beta.example.com"
SRV = "/s/redwood-staging"


@pytest.fixture
def web(tmp_path, monkeypatch):
    """Two sites with traffic in the last hour; alpha answers 200 for any address."""
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: {A: "alpha", B: "beta"} if sid == 1 else {})
    app, s, c = roles_app(tmp_path)
    h = int(time.time()) // 3600 - 1
    for site, hits in ((A, 7), (B, 5)):
        exposure.save_site(c, 1, site)
        c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips) "
                  "VALUES(1, ?, ?, 500, 40, ?, 10)", (site, h, hits))
    c.execute("UPDATE exposure_sites SET soft404 = 1 WHERE server_id = 1 AND site = ?", (A,))
    c.commit()
    return app, c


def test_exposure_list_shows_the_badge(web):
    app, c = web
    html = as_user(app, "own").get(f"{SRV}/host/exposure").text
    assert html.count('data-test="soft404"') == 1 and "Answers 200 for any address" in html
    assert f'href="{SRV}/site/{A}"' in html and f'href="{SRV}/site/{B}"' in html
    vv = as_user(app, "vv").get(f"{SRV}/host/exposure?project=alpha").text
    assert vv.count('data-test="soft404"') == 1 and B not in vv


def test_traffic_table_says_not_counted(web):
    app, c = web
    html = as_user(app, "own").get(f"{SRV}/traffic?period=24h").text
    assert html.count('data-test="not-counted"') == 1
    assert 'data-l="Attack hits">5</td>' in html and 'data-l="Attack hits">7</td>' not in html
    vv = as_user(app, "vv").get(f"{SRV}/traffic?period=24h").text
    assert vv.count('data-test="not-counted"') == 1 and B not in vv
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_soft404.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_exposure_list_shows_the_badge` with `assert 0 == 1`.

- [ ] **Step 3: The exposure list.** In `sentinel/routes/exposure.py`, inside `def section(`, in the `return {...}`, find
  the line `            "running": exposure.running(), "project": project, "page": PAGE,` and add directly after it:

```python
            "soft404": exposure.soft404_sites(conn, srv["id"]),          # next6 plan 04: the badge of the site list
```

  In `sentinel/templates/exposure.html`: directly after the first `{% from "_m2.html" import ... %}` line at the top add
  `{% from "_soft404.html" import badge %}`. Then, in the line that starts with `  <ul class="site-list">` (near line
  70), replace `{{ x }}</a></li>` with `{{ x }}</a>{% if x in exp.soft404 %} {{ badge() }}{% endif %}</li>`.

- [ ] **Step 4: The per-site traffic table.** In `sentinel/trafficpages.py`:
  1. In the line `from . import access, hostaudit, links, projecthub, svg, traffic` add `exposure` after `access`
     (result: `from . import access, exposure, hostaudit, links, projecthub, svg, traffic`).
  2. Inside `def traffic_page(`, directly before the line `        per_site = []`, add:

```python
        soft_set = exposure.soft404_sites(conn, srv["id"])          # next6 plan 04
```

  3. In the `per_site.append({...})` call, replace `"attack_hits": r[2],` with
     `"attack_hits": r[2], "soft404": s in soft_set,`.

  In `sentinel/templates/traffic.html`: directly after the line `{% from "_traffic.html" import body with context %}`
  add `{% from "_soft404.html" import not_counted %}`. Then (near line 24) replace
  `<td class="r num" data-l="Attack hits">{{ '{:,}'.format(s.attack_hits) }}</td>` with
  `<td class="r num" data-l="Attack hits">{% if s.soft404 %}{{ not_counted() }}{% else %}{{ '{:,}'.format(s.attack_hits) }}{% endif %}</td>`.

- [ ] **Step 5: Check the import.** Run `.venv/bin/python -c "import sentinel.trafficpages, sentinel.web; print('ok')"`.
  Expected: `ok`. If it reports a circular import, undo change 1 of Step 4 and write `from . import exposure` as the
  first line inside `traffic_page` instead (and, in Task 12, as the first line inside `summary`).

- [ ] **Step 6: Run the tests.** Same command as Step 2 (expected: `11 passed`), then the same command form for
  `tests/test_traffic_pages.py` and `tests/test_exposure_web.py` (expected: all pass).

- [ ] **Step 7: Commit.**
  `git add sentinel/routes/exposure.py sentinel/trafficpages.py sentinel/templates/exposure.html sentinel/templates/traffic.html tests/test_soft404.py && git commit -m "soft 404: badge on the site list, not counted in the traffic table (next6 plan 04)"`

---

## Task 12: "not counted" in the traffic summary (project Traffic tab and the Traffic page)

**Files:**
- Modify: `sentinel/trafficpages.py`
- Modify: `sentinel/templates/_traffic.html`
- Modify: `tests/test_soft404.py`

**Interfaces:**
- `trafficpages.summary(conn, server_id: int, sites: list[str], period: str, now_hour: int, slug: str,
  ip_links: bool = True) -> dict` — same signature. Changes of the result:
  - `attack_hits` no longer holds the attack hits of the soft-404 sites among `sites`;
  - new key `soft_sites: list[str]` — the soft-404 sites among `sites`, sorted;
  - new key `not_counted: bool` — true when EVERY site of `sites` is a soft-404 site.
- The macro `body(t)` of `sentinel/templates/_traffic.html` is used by the project Traffic tab
  (`sentinel/templates/project/traffic.html`) and by the Traffic page (`sentinel/templates/traffic.html`). With
  `t.not_counted` the stat "Attack hits" shows `not counted` and the line `Answers 200 for any address`. With some but
  not all sites soft-404 it shows the number of the other sites and, under the stats, the sentence
  `Attack hits are not counted for <site>, <site>.` followed by the badge.
- The project report block `projreports.b_traffic` (a stored monthly report, not a page number per site) is not
  changed by this plan.

- [ ] **Step 1: Write the failing tests.** Append to `tests/test_soft404.py`:

```python
def test_summary_leaves_out_soft404_sites(web):
    app, c = web
    now_hour = int(time.time()) // 3600
    t = trafficpages.summary(c, 1, [A, B], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 5 and t["soft_sites"] == [A] and t["not_counted"] is False
    t = trafficpages.summary(c, 1, [A], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 0 and t["soft_sites"] == [A] and t["not_counted"] is True
    t = trafficpages.summary(c, 1, [B], "24h", now_hour, "redwood-staging")
    assert t["attack_hits"] == 5 and t["soft_sites"] == [] and t["not_counted"] is False
    assert t["reqs"] == 500                                          # requests are still counted


def test_project_tab_says_not_counted(web):
    app, c = web
    alpha = as_user(app, "vv").get(f"{SRV}/project/alpha/traffic?period=24h").text
    assert "not counted" in alpha and "Answers 200 for any address" in alpha
    beta = as_user(app, "own").get(f"{SRV}/project/beta/traffic?period=24h").text
    assert "not counted" not in beta and "Answers 200 for any address" not in beta


def test_traffic_page_summary_names_the_sites_left_out(web):
    app, c = web
    own = as_user(app, "own")
    both = own.get(f"{SRV}/traffic?period=24h").text
    assert 'data-test="soft-sites"' in both and "Attack hits are not counted for" in both
    one = own.get(f"{SRV}/traffic?period=24h&site={A}").text
    assert 'data-test="soft-sites"' not in one and "not counted" in one
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_soft404.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL in `test_summary_leaves_out_soft404_sites` with `assert 12 == 5` (or `KeyError: 'soft_sites'`).

- [ ] **Step 3: `summary`.** In `sentinel/trafficpages.py`, inside `def summary(`, directly before the line
  `    labels = [_label(start + i * per, per) for i in range(n)]`, add:

```python
    soft = sorted(set(sites) & exposure.soft404_sites(conn, server_id))          # next6 plan 04
    if soft:        # a site that answers 200 for any address: its attack hits mean nothing
        q2 = ",".join("?" * len(soft))
        total["attack_hits"] -= conn.execute(
            f"SELECT COALESCE(SUM(attack_hits), 0) FROM traffic_site_hours WHERE server_id = ? AND site IN ({q2}) "
            f"AND hour >= ? AND hour <= ?", (server_id, *soft, start, now_hour)).fetchone()[0]
```

  In the `return {**total, ...}` of the same function, directly after the line `            "waves": waves,` add:

```python
            "soft_sites": soft, "not_counted": bool(soft) and len(soft) == len(set(sites)),      # next6 plan 04
```

- [ ] **Step 4: `_traffic.html`.** In `sentinel/templates/_traffic.html`:
  1. Directly after the line `{% from "_m2.html" import ic, sevs, stat %}` add `{% from "_soft404.html" import badge %}`.
  2. Replace the line (near line 7)
     `  {{ stat('Attack hits', '{:,}'.format(t.attack_hits), 'requests that match a pattern', 's1' if t.attack_hits else '', 'threats') }}`
     with:

```html
  {% if t.not_counted %}{{ stat('Attack hits', 'not counted', 'Answers 200 for any address', 'txt', 'threats') }}{% else %}{{ stat('Attack hits', '{:,}'.format(t.attack_hits), 'requests that match a pattern', 's1' if t.attack_hits else '', 'threats') }}{% endif %}
```

  3. Directly after the `</div>` line that closes `<div class="grid g4 sec-s" data-test="traffic-stats">` (near line 9,
     the first `</div>` line of the file) add:

```html
{% if t.soft_sites and not t.not_counted %}<p class="small muted" data-test="soft-sites">Attack hits are not counted for {% for s in t.soft_sites %}<span class="mono">{{ s }}</span>{% if not loop.last %}, {% endif %}{% endfor %}. {{ badge() }}</p>{% endif %}
```

- [ ] **Step 5: Run the tests.** Same command as Step 2 (expected: `14 passed`), then the same command form for
  `tests/test_traffic_pages.py`, `tests/test_traffic_templates.py` and `tests/test_traffic_scope_leaks.py` (expected:
  all pass).

- [ ] **Step 6: Commit.**
  `git add sentinel/trafficpages.py sentinel/templates/_traffic.html tests/test_soft404.py && git commit -m "soft 404: not counted in the traffic summary (next6 plan 04)"`

---

## Task 13: `tests/seed_rich.py` gains one soft-404 site

**Files:**
- Modify: `tests/seed_rich.py` (shared: added lines only)
- Modify: `tests/test_seed_rich.py`

**Interfaces:**
- New in `tests/seed_rich.py`: constant `SOFT_SITE = "catchall.example.com"` and
  `_seed_soft404(c) -> None`, called once from `seed_rich(c, s)`. The site belongs to no project (only users who see
  the host see it), has an `exposure_sites` row with `soft404 = 1` and one hour of traffic with 25 attack hits.
- `tests/test_links_crawl.py` then reaches `/s/redwood-staging/site/catchall.example.com` for the roles that see the
  host, through the per-site table of the Traffic page and the site list of the Exposure page. No line of
  `tests/test_links_crawl.py` changes: `ROUTE_ALLOW` is only for GET routes without a `{parameter}`, and both site
  routes have one; `KNOWN` must stay empty.

- [ ] **Step 1: Write the failing test.** Append to `tests/test_seed_rich.py`:

```python
def test_seed_has_a_soft404_site(tmp_path):
    from tests.seed_rich import SOFT_SITE
    app, s, c = rich_app(tmp_path)
    assert c.execute("SELECT soft404 FROM exposure_sites WHERE server_id = 1 AND site = ?",
                     (SOFT_SITE,)).fetchone()[0] == 1
    own = as_user(app, "own")
    page = own.get(f"/s/redwood-staging/site/{SOFT_SITE}")
    assert page.status_code == 200 and 'data-test="soft404"' in page.text and 'data-test="not-counted"' in page.text
    assert 'data-test="not-counted"' in own.get("/s/redwood-staging/traffic?period=24h").text
    assert 'data-test="soft404"' in own.get("/s/redwood-staging/host/exposure").text
    assert as_user(app, "vv").get(f"/s/redwood-staging/site/{SOFT_SITE}").status_code == 404
```

- [ ] **Step 2: Run, expect a failure.**
  `.venv/bin/python -m pytest tests/test_seed_rich.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
  Expected: FAIL with `ImportError: cannot import name 'SOFT_SITE'`.

- [ ] **Step 3: Add the seed lines.** In `tests/seed_rich.py`, inside `def seed_rich(c, s) -> dict:`, find the LAST line
  before `    return {` that calls a `_seed_...` function (at commit `bb48e76` it is
  `    fix_order = _seed_links(c)                    # plan 10: links, a suggestion, a token, a fix order`; an earlier
  plan of this batch may have added one after it) and add directly after it:

```python
    _seed_soft404(c)                              # next6 plan 04: one site that answers 200 for any address
```

  Append at the END of the file (two blank lines before it):

```python
SOFT_SITE = "catchall.example.com"                # next6 plan 04


def _seed_soft404(c) -> None:
    """next6 plan 04: a site of no project with exposure_sites.soft404 = 1 and traffic ("not counted" has a row)."""
    exposure.save_site(c, 1, SOFT_SITE)
    c.execute("UPDATE exposure_sites SET soft404 = 1, soft404_at = checked_at WHERE server_id = 1 AND site = ?",
              (SOFT_SITE,))
    c.execute("INSERT OR REPLACE INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips)"
              " VALUES(1, ?, ?, 900, 30, 25, 40)", (SOFT_SITE, int(time.time()) // 3600 - 2))
    c.commit()
```

  (`exposure` and `time` are already imported at the top of `tests/seed_rich.py`; if `import time` is missing, add
  it among the `import` lines at the top.)

- [ ] **Step 4: Run the tests.** Same command as Step 2. Expected: all pass (5 tests).

- [ ] **Step 5: Run the crawl.** `.venv/bin/python -m pytest tests/test_links_crawl.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 30 /tmp/t.log`
  Expected: all pass. If it reports a URL under `/site/` with a status of 400 or more for one role: that role sees a
  link to a site page it may not open. Find the page that holds the link (the report names it) and make the link
  appear only when the site is in `exp.sites` of `sentinel/routes/exposure.py` `section(...)` for that user; do not
  add the URL to `KNOWN` or `SKIP`.

- [ ] **Step 6: Commit.**
  `git add tests/seed_rich.py tests/test_seed_rich.py && git commit -m "seed: one soft-404 site (next6 plan 04)"`

---

## Task 14: README lines

**Files:**
- Modify: `README.md` (shared: added lines only)

**Interfaces:** none (documentation).

- [ ] **Step 1: Add the lines.** In `README.md`, directly after the line
  ``- Traffic of the whole server: `/s/<slug>/traffic`.`` (near line 259) add these two list items:

```markdown
- Each site has one page, `/s/<slug>/site/<site>`: one sentence that says what matters, then the project, the open
  exposure findings, the certificate, the traffic of the last 7 days, the attacks answered with 2xx and the script
  and form hosts. The old address `/s/<slug>/host/exposure/site/<site>` redirects to it.
- A site that answers `200` for any address: the exposure check asks each site once per run for an address that
  cannot exist (`/<16 random hex>-sentinel-check`, redirects not followed). When the answer is `200` the site gets
  the badge "Answers 200 for any address", its attack hits show as "not counted" and no "attack hit" event is
  raised for it. The flag clears by itself at the first run that gets another status; a failed request changes
  nothing.
```

- [ ] **Step 2: Check.** Run `grep -c "sentinel-check" README.md`. Expected: `1`.

- [ ] **Step 3: Commit.** `git add README.md && git commit -m "readme: the site page and the soft-404 check (next6 plan 04)"`

---

## Task 15: Delete the old template `exposure_site.html`

**Files:**
- Delete: `sentinel/templates/exposure_site.html`

**Interfaces:**
- At commit `bb48e76` exactly one place uses the file: `sentinel/routes/exposure.py`, function `exposure_site`,
  `h.render(request, "exposure_site.html", ...)`. No template includes, extends or imports it. Task 9 replaced that
  call with a redirect, and Task 8 moved its content to `site.html`. Plan 03 may have added a block to it; Task 10
  moved that block.

- [ ] **Step 1: Check that nothing uses it.** Run both commands:
  `grep -rn "exposure_site.html" sentinel/ tests/ --include=*.py --include=*.html`
  `grep -c "Certificates issued" sentinel/templates/exposure_site.html`
  Expected: the first prints nothing; the second prints `0`.
  - The second prints `1` or more: Task 10 was not done. Do Task 10 now, then come back.
  - The first prints a line that is a comment or a docstring: change the words `exposure_site.html` in it to
    `site.html`, run the command again.
  - The first prints a line with `render(`, `include`, `extends` or `import`: STOP. Do not delete the file. Write
    in the task report which file and line still uses it, and go to Task 16.

- [ ] **Step 2: Delete.** `git rm sentinel/templates/exposure_site.html`

- [ ] **Step 3: Run the tests.** One file at a time, with
  `.venv/bin/python -m pytest tests/test_x.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`:
  `tests/test_sitepage.py`, `tests/test_exposure_web.py`, `tests/test_style.py`. Expected: all pass.

- [ ] **Step 4: Commit.** `git commit -m "exposure: the old storefront template is gone, /site/<site> holds its content (next6 plan 04)"`

---

## Task 16: Guard tests

**Files:**
- Modify: only what a failing guard test names.

**Interfaces:** none. This task runs the cross-cutting test files that see every route, link, template and role.

- [ ] **Step 1: Run each file, one at a time,** with
  `.venv/bin/python -m pytest tests/test_x.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 30 /tmp/t.log`:
  1. `tests/test_links_crawl.py` — every link of every role answers below 400; every GET route without a parameter is
     reached; `KNOWN` is empty.
  2. `tests/test_style.py` — no inline code, every icon in the sprite, no class an ad blocker hides.
  3. `tests/test_scope_leaks.py`, `tests/test_traffic_scope_leaks.py`, `tests/test_links_scope_leaks.py`,
     `tests/test_client_leaks.py`, `tests/test_project_model_leaks.py` — nobody sees another project.
  4. `tests/test_nav.py`, `tests/test_menu_links.py`, `tests/test_links.py`, `tests/test_report_links.py`,
     `tests/test_project_routes.py`, `tests/test_seed_rich.py`.
  5. `tests/test_exposure.py`, `tests/test_exposure_more.py`, `tests/test_exposure_web.py`, `tests/test_storefront.py`.
  6. `tests/test_traffic_pages.py`, `tests/test_traffic_templates.py`, `tests/test_traffic_run.py`,
     `tests/test_traffic_wave.py`, `tests/test_live_pages.py`.
  7. `tests/test_soft404.py`, `tests/test_verdict.py`, `tests/test_sitepage.py`.
  Expected: every file passes.

- [ ] **Step 2: Fix what they report, with these rules.**
  - A test that still expects the URL `/host/exposure/site/<site>` as an `href`: change the expected text to
    `/site/<site>` (the same replacement as Task 9 Step 7). A test that only OPENS the old URL needs no change.
  - A scope-leak test that finds `catchall.example.com` on a page of a user who does not see the host: the page
    lists sites without asking `trafficpages.sites_for` or `allowed_sites`; filter that list with the same function
    the page already uses for its other sites. Do not rename the seed site.
  - A count in a test that grew by one because of the seed site (`exposure_sites` rows, `traffic_site_hours` rows,
    sites on a page): raise the expected number by one and add the comment `# next6 plan 04: the soft-404 seed site`.
  - Never add a URL to `KNOWN` or `SKIP` of `tests/test_links_crawl.py`, never weaken a role assert, never delete a test.

- [ ] **Step 3: Run the changed files again** until every file of Step 1 passes.

- [ ] **Step 4: Commit.** `git add -A sentinel tests && git commit -m "next6 plan 04: guard tests green"` (skip the
  commit when Step 2 changed nothing).

---

## Self-review

Run when the plan was written; every design item has a task.

| Design item (§5, §6.2, §8, scope notes) | Task |
|---|---|
| New page `/site/{site}` under the server prefix | 8 |
| `links.site(slug, site)` points to it | 9 |
| Old `/host/exposure/site/{site}` answers `303`, server prefix kept | 9 (`test_old_url_redirects_and_keeps_the_server_prefix`) |
| Access = the rule of the old page; unknown site or other project → `404` on both URLs | 8 (`site_or_404`, `test_viewer_of_alpha_gets_404_for_beta_site`), 9 (`test_old_url_404_for_other_project`) |
| `sitepage.build(conn, settings, user, srv, site) -> dict`, a block is `None` without data | 5, 6, 7 |
| Block 1 verdict line | 4, 7, 8 |
| Block 2 identity: project link, area, live state | 5, 8 |
| Block 3 exposure: open findings, last check time, "Check now" | 5, 8 (link to the list page: the old page had no button) |
| Block 4 certificate served + "Certificates issued" | 7, 8, 10 |
| Block 5 traffic of 7 days + link only when the user may open it | 6, 8 (`test_no_traffic_block_without_traffic_access`) |
| Block 6 attacks answered with 2xx, link to the attack page | 6, 8 (link only when that page exists for the user) |
| Block 7 storefront hosts; nothing of the old template lost | 5, 8, 15 |
| Soft-404 request: `/<16 random hex>-sentinel-check`, no redirect, same transport and limiter | 2 |
| Random path from an injectable function | 2 (`soft404_path(rand)`, `run_server(..., rand=None)`) |
| `200` → 1, else 0, `soft404_at`; failed request keeps the old value; columns via `_add_column` | 1, 2 (tests for 200, 404, 301, timeout) |
| Badge "Answers 200 for any address" on the site page and the exposure site list | 8, 11 |
| `traffic._catch_all` true for the site: no `attack_hit` events | 3 |
| "not counted" on the three places: per-site traffic table, project traffic block, site page | 11, 12, 8 |
| `tests/seed_rich.py` gains one soft-404 site (added lines only) | 13 |
| `verdict.site(...)`, table-driven test with exact sentences | 4 |
| Partial `_verdict.html` | 4 |
| Every block has an empty-state test | 5, 6, 7 (block is `None`), 8 (`test_empty_site_renders`) |
| Hostile input (the `site` path parameter) | 8 (`test_unknown_and_hostile_site_names_are_404`) |
| Old template deleted only if nothing else includes it | 15 |
| Plan 03 skipped: guard by a check that the module exists | 7 (`_has_ct`), 10 Step 1 |
| Guard tests last | 16 |

Checks made on this plan:
- No "TBD", no "handle edge cases", no "similar to task N", no "add tests as needed".
- Every task repeats the signatures it uses; every code step shows the code; every test step names one file.
- Shared files (`sentinel/db.py`, `sentinel/web.py`, `sentinel/menu.py`, `sentinel/links.py`, `tests/seed_rich.py`,
  `README.md`) get added lines only; `tests/test_links_crawl.py` gets no line.
- Names are the same in every task: `soft404_sites`, `soft404_path`, `soft404_probe`, `SOFT404_SUFFIX`,
  `site_or_404`, `sitepage.build`, `_has_ct`, `_issued`, `verdict.site`, `_n`, `_join`, `_verdict`, `badge`,
  `not_counted`, `SOFT_SITE`, template variable `sp`, classes `vline` / `vline-<tone>`.

Things this plan defines that the design leaves open:
- the signature and the eight facts of `verdict.site`, and the helpers `_n`, `_join`, `_verdict`;
- the class `vline` (the design names no class; `.verdict` is taken by `sentinel/static/v2/app.css` near line 582);
- `exposure.soft404_sites`, `exposure.soft404_path`, `exposure.soft404_probe`, `run_server(..., rand=None)`;
- `site_or_404` in `sentinel/routes/exposure.py`, the route file `sentinel/routes/site.py`, the partial `_soft404.html`;
- "the user may see the traffic" = `site in trafficpages.sites_for(conn, user, srv)`;
- in a traffic summary over several sites, the attack hits of the soft-404 sites are left out and the sites are named.

Where the design and the source disagree, and what the plan does:
- Design §5 item 3 "Check now where the old page had it": `sentinel/templates/exposure_site.html` has no such button
  and `sentinel/routes/exposure.py` has only the whole-server `POST /host/exposure/run`. The plan adds a link to the
  list page for owner and manager, no new POST route (Task 8).
- Design §5 item 6 "each linking to its attack page": `/threats/attack/<label>` is a page of CrowdSec labels, `404`
  without `host_view` and for a label CrowdSec never reported (`sentinel/routes/attacks.py` near lines 15-20), and
  traffic pattern labels are another vocabulary. The plan links only when that page exists for the user (Task 6).
- Design §8 says `links.site` changes; `sentinel/links.py` is an "added lines only" file. The plan redefines the
  function with lines added at the end of the file (Task 9).
- Design §4.2 does not define the keys of the rows of `ctwatch.for_site`. The plan reads none of them: it counts the
  rows and moves plan 03's own markup (Tasks 7 and 10).
