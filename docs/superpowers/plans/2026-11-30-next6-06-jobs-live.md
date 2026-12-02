# Next six — `jobs` table and one live stream with real progress (plan 06) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show the real progress of long work (the exposure check, a rescan asked from Sentinel, an approved action)
on a `/jobs` page and in a small "Running now" strip, fed by one server-sent-events stream `GET /live` that also
announces new alerts.

**Architecture:** One new table `jobs`, written only through `sentinel/jobs.py`. The three places that do long work
call it through `jobs.safe(...)`, which swallows every error, so a jobs failure never breaks the work. A new async
generator in `sentinel/livestream.py` reads the table every 2 s in a worker thread and yields server-sent events;
`sentinel/routes/jobs.py` serves it as `GET /live` with a session check and two caps, plus the page `/jobs` and its
JSON twin `/jobs.json`. `sentinel/static/v2/live.js` opens the stream on every signed-in page.

**Tech Stack:** Python 3, FastAPI 0.165 / Starlette `StreamingResponse`, SQLite (`sqlite3`), Jinja2 templates,
plain browser JavaScript (`EventSource`, `fetch`), pytest with `fastapi.testclient.TestClient`.

**Spec:** `docs/superpowers/specs/2026-11-30-next-six-design.md` section 7 (and the rules of section 1).
Base commit `bb48e76`, executed on branch `next6`.

### Consumes from earlier plans

| From | What |
|---|---|
| plans 01–05 | nothing |

### Produces for later plans

| What | Where |
|---|---|
| `jobs.start`, `jobs.advance`, `jobs.finish`, `jobs.find`, `jobs.advance_ref`, `jobs.finish_ref`, `jobs.safe`, `jobs.visible`, `jobs.strip`, `jobs.sweep` | `sentinel/jobs.py` |
| table `jobs` | `sentinel/db.py` (`JOB_TABLES`, `migrate_jobs`) |
| `GET /live` (server-sent events), `GET /jobs`, `GET /jobs.json` | `sentinel/routes/jobs.py` |
| `livestream.stream`, `livestream.acquire`, `livestream.release` | `sentinel/livestream.py` |

## Global Constraints

- No new Python dependency (`requirements.txt` stays as it is) and no JavaScript library.
- The web app never runs a command on a server. Nothing under `probe/` changes and `PROBE_VERSION` stays.
- The page security policy is `script-src 'self'; style-src 'self'`: no inline `<script>`, no `style="..."`, no
  `onclick=` / `onchange=` / `onsubmit=` in a template. JavaScript lives only under `sentinel/static/v2/`. Icons come
  only from `sentinel/static/v2/icons.svg` (this plan uses `activity`, which is already there).
- Every page works without JavaScript: `/jobs` reloads itself (a `<meta http-equiv="refresh">` inside `<noscript>`)
  while a job is unfinished.
- Tables are created with `CREATE TABLE IF NOT EXISTS`, no foreign keys. Timestamps are UTC ISO strings from
  `sentinel.db.now()`.
- A user sees only what `sentinel/access.py` allows. A job is visible to staff of its server and to the user who
  started it, to nobody else. A user who is not staff never gets the `by_user` name of a job.
- Job texts (`step`, `message`) are fixed sentences written in this plan. Never put a site name, an action summary,
  an action result or any text from a server into a job row.
- UI text is English, short plain sentences.
- These files are shared with the other five plans: `sentinel/db.py`, `sentinel/web.py`, `sentinel/watch.py`,
  `sentinel/menu.py`, `sentinel/access.py`, `sentinel/links.py`, `tests/seed_rich.py`, `tests/test_links_crawl.py`,
  `README.md`. In them only ADD lines, exactly where a step says. Never change or delete a line that is there.
  Treat `sentinel/templates/base.html` and `sentinel/static/v2/app.css` the same way.
- The module `sentinel/live.py` already exists (it reads probe beats). Do not touch it. The stream of this plan
  lives in `sentinel/livestream.py`.
- Do not change the AI note polling in `sentinel/static/v2/app.js`. This plan does not edit `app.js` at all.
- Never run the whole test suite (it takes about 105 minutes). Run only the file or the test a step names, with:
  `.venv/bin/python -m pytest <target> -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
- Line numbers in this plan are hints ("near line N at commit `bb48e76`"). The anchor is always the quoted line or
  the function name. If a quoted line is not found, search the file for its first 30 characters before you stop.
- Commit after every task with the message the task gives. Commit only the files the task lists.

## Review Focus

- **A jobs error must never break the work.** Task 4 `test_a_jobs_error_never_stops_the_exposure_run` makes
  `jobs.advance` raise and the exposure run still returns its result.
- **Who sees a job.** Task 3 `test_visible_by_role` checks four users: staff of the server, a client who started
  the job, a client who did not, a user of another server. Task 9 `test_jobs_page_by_role` checks the same on the page.
- **The stream is not buffered and ends by itself.** Task 1 `test_live_first_bytes_arrive_before_the_end` and
  Task 8 `test_live_stream_ends_by_itself`.
- **A closed stream frees its slot.** Task 8 `test_closed_stream_frees_its_slot` and `test_caps_answer_503`.
- **Hostile text in a job row and in the query string.** Task 9 `test_hostile_text_is_escaped` and
  `test_jobs_json_bad_since`.
- **The strip and the script never break a page.** Task 10 `test_running_strip_escapes_and_survives_a_jobs_error`
  (a raising `jobs.strip` still gives a `200` page) and Task 11 `test_live_js_is_csp_safe`.

---

## Task list

1. Spike: a minimal `GET /live` that passes every middleware unbuffered
2. Table `jobs` and the writers in `sentinel/jobs.py`
3. `jobs.visible`, `jobs.strip`, and `jobs.sweep` in the watcher
4. Writer (a): the exposure run
5. Writer (b): a rescan asked from Sentinel
6. Writer (c): an approved action
7. `sentinel/livestream.py`: caps and the event generator
8. `GET /live` for real: caps `503`, the generator, the end by itself
9. Page `/jobs`, `/jobs.json` and the Jobs menu entry
10. "Running now" strip in the base layout
11. `sentinel/static/v2/live.js` and its CSS
12. README lines
13. Guard tests
14. MANUAL (Alix): watch the bar move on staging

---

### Task 1: Spike: a minimal `GET /live` that passes every middleware unbuffered

The app wraps every request in four layers: `ClientIPMiddleware`, the `@app.middleware("http")` function
`security_headers`, `nav.ServerPrefix`, `SessionMiddleware`. This task proves with a test that a streamed answer
reaches the client piece by piece through all four. (The plan writer ran this once on Starlette 1.10.0: the pieces
arrived 0.2 s apart, so the expected result is PASS. The fallback in Step 5 is for the case it does not.)

**Files:**
- Create: `sentinel/routes/jobs.py`
- Modify: `sentinel/web.py` (2 added lines)
- Modify: `tests/test_links_crawl.py` (1 added line)
- Test: `tests/test_live_stream.py` (create)

**Interfaces:**
- Consumes: `h.current_user(request, conn)` and `h.settings` from `sentinel/web.py`; `sentinel.db.connect`.
- Produces: `sentinel.routes.jobs.register(app, h) -> None`; route `GET /live`; constant
  `sentinel.routes.jobs.SSE_HEADERS`.

- [ ] **Step 1: Write the failing test.** Create `tests/test_live_stream.py` with exactly this content:

```python
"""The live stream GET /live (sentinel/routes/jobs.py, sentinel/livestream.py)."""
import time

from fastapi.testclient import TestClient

from tests.roles_fixture import as_user, roles_app


def read(tc, url="/live"):
    """Open the stream and read it to its end: (response headers, [(seconds since start, chunk)])."""
    got, t0 = [], time.monotonic()
    with tc.stream("GET", url) as r:
        assert r.status_code == 200, r.status_code
        for chunk in r.iter_raw():
            got.append((time.monotonic() - t0, chunk))
        return r.headers, got


def test_live_first_bytes_arrive_before_the_end(tmp_path):
    app, s, c = roles_app(tmp_path)
    headers, got = read(as_user(app, "mm"))
    assert headers["content-type"].startswith("text/event-stream")
    assert headers["x-accel-buffering"] == "no"
    assert headers["cache-control"] in ("no-cache", "no-store")
    assert headers["x-content-type-options"] == "nosniff"          # the security headers are still there
    assert len(got) >= 2 and b": ping" in got[0][1]
    assert got[-1][0] - got[0][0] >= 0.2                             # the first piece came well before the last


def test_live_needs_a_session(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = TestClient(app).get("/live", follow_redirects=False)
    assert r.status_code == 401 and "Sign in" in r.text


def test_live_is_not_a_server_page(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert as_user(app, "mm").get("/s/redwood-staging/live", follow_redirects=False).status_code == 404
```

- [ ] **Step 2: Run it and see it fail.**

Run: `.venv/bin/python -m pytest tests/test_live_stream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL, the first test stops at `assert r.status_code == 200, r.status_code` with `404`.

- [ ] **Step 3: Create the route module.** Create `sentinel/routes/jobs.py` with exactly this content:

```python
"""Jobs: the one live stream GET /live, the page /jobs and /jobs.json (plan next6-06)."""
from __future__ import annotations

import asyncio

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response, StreamingResponse

from ..db import connect

SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
SPIKE_PAUSE = 0.3


def register(app: FastAPI, h) -> None:
    def who(request: Request):
        """(user id, session token) of the signed-in user, or None. Runs in a worker thread."""
        conn = connect(h.settings.db_path)
        try:
            u = h.current_user(request, conn)
            return u["id"], u["session_token"]
        except Exception:  # noqa: BLE001 - LoginRequired (web.py) or anything else: not signed in
            return None
        finally:
            conn.close()

    @app.get("/live")
    async def live(request: Request):
        if await run_in_threadpool(who, request) is None:
            return Response("Sign in first.\n", status_code=401, media_type="text/plain")

        async def spike():
            yield b": ping\n\n"
            await asyncio.sleep(SPIKE_PAUSE)
            yield b": end\n\n"
        return StreamingResponse(spike(), media_type="text/event-stream", headers=SSE_HEADERS)
```

- [ ] **Step 4: Register it (two added lines in `sentinel/web.py`).**

  1. Near line 72, after the line `from .routes import automations as automation_routes`, add the line:

     ```python
     from .routes import jobs as job_routes
     ```

  2. Inside `def create_app`, near line 2004, after the line that starts with
     `    automation_routes.register(app, h)     # automation rules`, add the line (4 spaces of indent):

     ```python
         job_routes.register(app, h)            # next6-06: /live (server-sent events), /jobs, /jobs.json
     ```

  3. In `tests/test_links_crawl.py`, inside the dict `ROUTE_ALLOW`, after the line `    "/favicon.ico": "browser",`
     add the line:

     ```python
         "/live": "the live stream (server-sent events), opened by live.js",
     ```

- [ ] **Step 5: Run the test.**

Run: `.venv/bin/python -m pytest tests/test_live_stream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `3 passed`. A `StarletteDeprecationWarning` about httpx in the output is normal.

Note on `Cache-Control`: the design asks for `no-cache`; the `security_headers` function in `sentinel/web.py`
overwrites it with `no-store` on every non-static answer. Both stop caching, so the test accepts either. Do not
change `security_headers`.

**Only if `test_live_first_bytes_arrive_before_the_end` fails on its last line** (`got[-1][0] - got[0][0] >= 0.2`,
or `len(got) >= 2`): the `security_headers` layer holds the body back. Then, and only then, do the fallback below
and run the test again. If the test passed, skip to Step 6.

  Fallback (a raw ASGI layer that answers `/live` before `security_headers` sees it). In
  `sentinel/routes/jobs.py`:

  1. Add to the imports: `from starlette.middleware.sessions import SessionMiddleware`.
  2. Add this class above `def register`:

     ```python
     SECURITY = {"Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                            "script-src 'self'; frame-ancestors 'none'; form-action 'self'",
                 "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


     class LiveBypass:
         """Answers GET /live itself (own session layer, own security headers); everything else passes through."""

         def __init__(self, app, endpoint, session_kw):
             self.app = app

             async def inner(scope, receive, send):
                 resp = await endpoint(Request(scope, receive))
                 for k, v in SECURITY.items():
                     resp.headers[k] = v
                 await resp(scope, receive, send)
             self.inner = SessionMiddleware(inner, **session_kw)

         async def __call__(self, scope, receive, send):
             if scope["type"] == "http" and scope["method"] == "GET" and scope["path"] == "/live":
                 await self.inner(scope, receive, send)
             else:
                 await self.app(scope, receive, send)
     ```

  3. At the very end of `def register`, add (4 spaces of indent):

     ```python
         app.add_middleware(LiveBypass, endpoint=live, session_kw=dict(
             secret_key=h.settings.secret_key, session_cookie="sentinel", max_age=h.settings.session_hours * 3600,
             same_site="lax", https_only=h.settings.cookie_secure))
     ```

  `register` runs after `security_headers` is added and before `ClientIPMiddleware`, so the bypass sits between
  them. Run Step 5 again; expected `3 passed`. Keep the `@app.get("/live")` route too (the route guard test reads it).

- [ ] **Step 6: Commit.**

```bash
git add sentinel/routes/jobs.py sentinel/web.py tests/test_links_crawl.py tests/test_live_stream.py
git commit -m "feat(jobs): spike, GET /live streams through every middleware"
```

---

### Task 2: Table `jobs` and the writers in `sentinel/jobs.py`

**Files:**
- Modify: `sentinel/db.py` (added lines only)
- Create: `sentinel/jobs.py`
- Test: `tests/test_jobs.py` (create)

**Interfaces:**
- Consumes: `sentinel.db.now() -> str` (UTC ISO string, seconds).
- Produces (all in `sentinel/jobs.py`):
  - `ACTIVE = ("queued", "running")`, `LABELS: dict[str, str]`
  - `safe(fn, *args, **kw)` — calls `fn`, returns its result; on ANY exception logs a warning and returns `None`
  - `start(conn, kind, server_id=None, total=0, by_user="", ref="", step="", state="running") -> int`
  - `advance(conn, job_id, done=None, total=None, step=None, message=None) -> None`
  - `finish(conn, job_id, ok=True, message="") -> None`
  - `find(conn, kind, ref) -> int | None` — the newest unfinished job of that kind and ref
  - `advance_ref(conn, kind, ref, **kw) -> None`, `finish_ref(conn, kind, ref, ok=True, message="", step=None) -> None`
  - Rules: `advance` turns a `queued` job into `running`; a finished job (`done` / `failed`) never changes;
    `job_id=None` does nothing; a call inside the caller's open transaction does not commit, a call outside one
    commits at once.

- [ ] **Step 1: Write the failing test.** Create `tests/test_jobs.py` with exactly this content:

```python
"""The jobs table, its writers, who sees a job, the sweep (sentinel/jobs.py)."""
import datetime as dt
import sqlite3

import pytest

from sentinel import jobs
from tests.roles_fixture import make_roles_db


@pytest.fixture
def jc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def row(c, jid):
    return dict(c.execute("SELECT * FROM jobs WHERE id = ?", (jid,)).fetchone())


def test_start_advance_finish(jc):
    s, c = jc
    jid = jobs.start(c, "exposure", 2, total=3, by_user="mm", step="checking the sites")
    r = row(c, jid)
    assert (r["kind"], r["server_id"], r["state"], r["done"], r["total"], r["by_user"]) == \
        ("exposure", 2, "running", 0, 3, "mm")
    assert r["started_at"] == r["updated_at"] and r["finished_at"] is None and r["ref"] == ""
    jobs.advance(c, jid, done=2)
    assert row(c, jid)["done"] == 2 and row(c, jid)["step"] == "checking the sites"
    jobs.advance(c, jid, step="checking the open ports", message="almost")
    assert row(c, jid)["step"] == "checking the open ports" and row(c, jid)["message"] == "almost"
    jobs.finish(c, jid, True, "3 of 3 sites checked.")
    r = row(c, jid)
    assert r["state"] == "done" and r["done"] == 3 and r["finished_at"] and r["message"] == "3 of 3 sites checked."
    jobs.advance(c, jid, done=1, step="again")                 # a finished job never changes
    jobs.finish(c, jid, False, "late")
    r = row(c, jid)
    assert r["state"] == "done" and r["done"] == 3 and r["step"] != "again" and r["message"] != "late"


def test_queued_then_running_then_failed(jc):
    s, c = jc
    jid = jobs.start(c, "rescan", 1, total=2, by_user="mm", ref="7", step="asked", state="queued")
    assert row(c, jid)["state"] == "queued" and jobs.find(c, "rescan", "7") == jid
    jobs.advance_ref(c, "rescan", 7, done=1, step="picked up by the probe")
    assert row(c, jid)["state"] == "running" and row(c, jid)["done"] == 1
    jobs.finish_ref(c, "rescan", "7", False, "The server did not run it.", step="failed")
    r = row(c, jid)
    assert r["state"] == "failed" and r["step"] == "failed" and r["done"] == 1
    assert jobs.find(c, "rescan", "7") is None
    jobs.advance_ref(c, "rescan", "nope", done=1)              # no such job: nothing happens, nothing raises
    jobs.finish_ref(c, "rescan", "nope")
    jobs.advance(c, None, done=1)
    jobs.finish(c, None)
    assert c.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_values_are_clipped(jc):
    s, c = jc
    jid = jobs.start(c, "k" * 100, 1, total=-5, by_user="u" * 500, ref="r" * 500, step="s" * 500, state="bogus")
    jobs.advance(c, jid, done="abc", total=10 ** 30, message="m" * 5000)
    r = row(c, jid)
    assert len(r["kind"]) == 40 and len(r["by_user"]) == 120 and len(r["ref"]) == 120 and len(r["step"]) == 80
    assert r["state"] == "running" and r["done"] == 0 and r["total"] == 10 ** 9 and len(r["message"]) == 300


def test_writers_keep_the_callers_transaction(jc):
    """Inside a caller's open transaction a jobs call does not commit it; alone it commits at once."""
    s, c = jc
    c.execute("UPDATE servers SET note = 'x' WHERE id = 1")
    assert c.in_transaction
    jid = jobs.start(c, "action", 1, ref="a1")
    jobs.advance(c, jid, done=1)
    assert c.in_transaction
    c.rollback()
    assert c.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0
    jobs.start(c, "action", 1, ref="a1")
    assert not c.in_transaction
    other = sqlite3.connect(str(s.db_path))
    assert other.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1
    other.close()


def test_safe_swallows_everything(jc, monkeypatch):
    s, c = jc

    def boom(*a, **k):
        raise RuntimeError("no")
    monkeypatch.setattr(jobs, "advance", boom)
    assert jobs.safe(jobs.advance, c, 1, done=1) is None
    assert jobs.safe(jobs.start, c, "exposure", 1) > 0
    assert jobs.safe(len) is None                               # wrong arguments: the TypeError is swallowed too
```

- [ ] **Step 2: Run it and see it fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: an error while collecting, `ImportError: cannot import name 'jobs' from 'sentinel'`.

- [ ] **Step 3: Add the table (added lines in `sentinel/db.py`).**

  1. At the very end of the file (after the last line of `def migrate_reads`), add two empty lines and then:

     ```python
     JOB_TABLES = """
     CREATE TABLE IF NOT EXISTS jobs(
       id INTEGER PRIMARY KEY, kind TEXT NOT NULL, server_id INTEGER, ref TEXT NOT NULL DEFAULT '',
       state TEXT NOT NULL,            -- 'queued' | 'running' | 'done' | 'failed'
       step TEXT NOT NULL DEFAULT '', done INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
       message TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '',
       started_at TEXT NOT NULL, updated_at TEXT NOT NULL, finished_at TEXT);
     CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, updated_at);
     CREATE INDEX IF NOT EXISTS jobs_ref ON jobs(kind, ref);
     """


     def migrate_jobs(conn: sqlite3.Connection) -> None:
         """next6-06: the jobs table (long work with real progress, sentinel/jobs.py); idempotent."""
         conn.executescript(JOB_TABLES)
         conn.commit()
     ```

     (If another plan already added code at the end of the file, add yours after it.)

  2. Inside `def _setup(conn: sqlite3.Connection, path: Path) -> None:`, find the line `    migrate_links_api(conn)`
     (4 spaces of indent, near line 601; it is the last line of `_setup` at commit `bb48e76`). Add after it, and after
     any other `    migrate_...(conn)` lines another plan added below it, the line:

     ```python
         migrate_jobs(conn)
     ```

- [ ] **Step 4: Create the module.** Create `sentinel/jobs.py` with exactly this content:

```python
"""Long work with real progress (next6-06): one row per job in the `jobs` table.

The code that does the work writes the row: start() when it begins, advance() as it moves, finish() at the end.
Every call site wraps the call in safe(), so an error here never breaks the work it describes. The texts of a
job (step, message) are fixed sentences: never a site name, an action summary or anything a server sent.
Who sees a job: visible(). The watcher calls sweep() once a round."""
from __future__ import annotations

import logging
import sqlite3

from .db import now as db_now

log = logging.getLogger(__name__)

ACTIVE = ("queued", "running")          # the unfinished states; the other two are 'done' and 'failed'
LABELS = {"exposure": "Exposure check", "rescan": "Rescan", "action": "Action"}
MAX_NUM = 10 ** 9


def safe(fn, *args, **kw):
    """Run one jobs call; whatever goes wrong, log it and return None."""
    try:
        return fn(*args, **kw)
    except Exception as e:  # noqa: BLE001 - a jobs failure never breaks the work it describes
        log.warning("jobs.%s failed: %s", getattr(fn, "__name__", "?"), e)
        return None


def _clip(value, n: int) -> str:
    return str(value if value is not None else "")[:n]


def _num(value) -> int:
    try:
        return min(max(0, int(value)), MAX_NUM)
    except (TypeError, ValueError, OverflowError):
        return 0


def _write(conn: sqlite3.Connection, sql: str, args: tuple):
    """One statement. Commits only when the caller had no transaction open (else the caller's commit takes it)."""
    own = not conn.in_transaction
    cur = conn.execute(sql, args)
    if own:
        conn.commit()
    return cur


def start(conn: sqlite3.Connection, kind: str, server_id: int | None = None, total: int = 0, by_user: str = "",
          ref: str = "", step: str = "", state: str = "running") -> int:
    """A new job; returns its id. state 'queued' = it waits for someone else (the probe) to pick it up."""
    ts = db_now()
    cur = _write(conn, "INSERT INTO jobs(kind, server_id, ref, state, step, total, by_user, started_at, updated_at)"
                       " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (_clip(kind, 40), server_id, _clip(ref, 120), "queued" if state == "queued" else "running",
                  _clip(step, 80), _num(total), _clip(by_user, 120), ts, ts))
    return cur.lastrowid


def advance(conn: sqlite3.Connection, job_id: int | None, done: int | None = None, total: int | None = None,
            step: str | None = None, message: str | None = None) -> None:
    """Move an unfinished job (a queued one becomes running). Only the given fields change."""
    if job_id is None:
        return
    sets, args = ["state = 'running'", "updated_at = ?"], [db_now()]
    for col, value in (("done", done), ("total", total)):
        if value is not None:
            sets.append(f"{col} = ?")
            args.append(_num(value))
    for col, value, n in (("step", step, 80), ("message", message, 300)):
        if value is not None:
            sets.append(f"{col} = ?")
            args.append(_clip(value, n))
    _write(conn, f"UPDATE jobs SET {', '.join(sets)} WHERE id = ? AND state IN ('queued', 'running')",
           (*args, job_id))


def finish(conn: sqlite3.Connection, job_id: int | None, ok: bool = True, message: str = "") -> None:
    """End an unfinished job: 'done' (the bar goes to its end) or 'failed'."""
    if job_id is None:
        return
    ts = db_now()
    _write(conn, "UPDATE jobs SET state = ?, message = ?, finished_at = ?, updated_at = ?,"
                 " done = CASE WHEN ? = 1 AND total > 0 THEN total ELSE done END"
                 " WHERE id = ? AND state IN ('queued', 'running')",
           ("done" if ok else "failed", _clip(message, 300), ts, ts, 1 if ok else 0, job_id))


def find(conn: sqlite3.Connection, kind: str, ref) -> int | None:
    """The newest unfinished job of this kind about this ref (a rescans id, an actions id)."""
    row = conn.execute("SELECT id FROM jobs WHERE kind = ? AND ref = ? AND state IN ('queued', 'running')"
                       " ORDER BY id DESC LIMIT 1", (kind, str(ref))).fetchone()
    return row[0] if row else None


def advance_ref(conn: sqlite3.Connection, kind: str, ref, **kw) -> None:
    advance(conn, find(conn, kind, ref), **kw)


def finish_ref(conn: sqlite3.Connection, kind: str, ref, ok: bool = True, message: str = "",
               step: str | None = None) -> None:
    job_id = find(conn, kind, ref)
    if job_id is not None and step is not None:
        advance(conn, job_id, step=step)
    finish(conn, job_id, ok, message)
```

- [ ] **Step 5: Run the test.**

Run: `.venv/bin/python -m pytest tests/test_jobs.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `5 passed`.

- [ ] **Step 6: Commit.**

```bash
git add sentinel/db.py sentinel/jobs.py tests/test_jobs.py
git commit -m "feat(jobs): table jobs and its writers (start, advance, finish, safe)"
```

---

### Task 3: `jobs.visible`, `jobs.strip`, and `jobs.sweep` in the watcher

Who sees a job (design section 7): staff of the server see its jobs; any other user sees only the jobs he started.
In code: "staff of the server" = `auth.is_staff(user)` is true AND the server is in
`access.visible_servers(conn, user)`. A job on a server the user can no longer see is hidden even from the user
who started it. A job with no server (`server_id` NULL) is seen by the owner and by the user who started it.

**Files:**
- Modify: `sentinel/jobs.py` (append at the end)
- Modify: `sentinel/watch.py` (7 added lines)
- Test: `tests/test_jobs.py` (append)

**Interfaces:**
- Consumes: `access.visible_servers(conn, user) -> list[sqlite3.Row]`, `auth.is_staff(user) -> bool`,
  `auth.is_superadmin(user) -> bool`; Task 2's `start`, `finish`, `ACTIVE`, `LABELS`, `_num`.
- Produces:
  - `visible(conn, user, since_id=0, limit=50) -> list[dict]` — newest first; each dict has the keys `id`, `kind`,
    `label`, `server` (name), `slug`, `state`, `active` (bool), `step`, `done`, `total`, `message`, `by_user`
    (`""` for a user who is not staff), `started_at`, `updated_at`, `finished_at`
  - `strip(conn, user) -> dict | None` — `{"n": <unfinished jobs the user sees>, "job": <one of them>}` or `None`
  - `sweep(conn, now=None) -> int` — `now` is a timezone-aware `datetime` (UTC); returns rows failed + rows deleted
  - constants `STALE_MINUTES = 30`, `QUEUED_MINUTES = {"rescan": 60}`, `QUEUED_DEFAULT = 24 * 60`, `KEEP_DAYS = 14`,
    `STOPPED = "Stopped without an answer."`

- [ ] **Step 1: Write the failing tests.** In `tests/test_jobs.py` change the import line
  `from tests.roles_fixture import make_roles_db` to
  `from tests.roles_fixture import make_client, make_roles_db, user` and add `from sentinel import access, watch`
  below the line `from sentinel import jobs`. Then append at the end of the file:

```python


# ---------------------------------------------------------------- who sees a job

def seed_jobs(c):
    """Two jobs on server 1 (redwood-staging), one on server 2 (meridian), one on no server."""
    a = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")          # the nightly run
    b = jobs.start(c, "rescan", 1, total=2, by_user="vv", ref="1", step="asked", state="queued")
    d = jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    e = jobs.start(c, "exposure", None, by_user="mm")
    return a, b, d, e


def ids(rows):
    return {r["id"] for r in rows}


def test_visible_by_role(jc):
    s, c = jc
    a, b, d, e = seed_jobs(c)
    assert ids(jobs.visible(c, user(c, "own"))) == {a, b, d, e}            # the owner: everything
    assert ids(jobs.visible(c, user(c, "mm"))) == {a, b, e}                # staff of server 1, plus his own
    assert ids(jobs.visible(c, user(c, "vv"))) == {a, b}                   # staff of server 1 (a viewer there)
    assert ids(jobs.visible(c, user(c, "out"))) == {d}                     # a user of another server
    make_client(c, "vv")                                                   # vv and dd become external clients
    make_client(c, "dd")
    assert ids(jobs.visible(c, user(c, "vv"))) == {b}                      # a client who started the job
    assert ids(jobs.visible(c, user(c, "dd"))) == set()                    # a client who did not
    access.remove_member(c, user(c, "vv")["id"], 1)
    assert ids(jobs.visible(c, user(c, "vv"))) == set()                    # he left the server: his job is hidden
    assert jobs.visible(c, None) == []


def test_by_user_only_for_staff(jc):
    s, c = jc
    seed_jobs(c)
    assert {r["by_user"] for r in jobs.visible(c, user(c, "mm"))} == {"", "vv", "mm"}
    make_client(c, "vv")
    assert [r["by_user"] for r in jobs.visible(c, user(c, "vv"))] == [""]


def test_visible_shape_since_and_limit(jc):
    s, c = jc
    a, b, d, e = seed_jobs(c)
    own = user(c, "own")
    rows = jobs.visible(c, own)
    assert [r["id"] for r in rows] == [e, d, b, a]                         # newest first
    r = rows[-1]
    assert (r["label"], r["slug"], r["state"], r["active"], r["done"], r["total"]) == \
        ("Exposure check", "redwood-staging", "running", True, 0, 4)
    assert r["server"] and rows[0]["server"] == "" and rows[0]["slug"] == ""
    assert set(r) == {"id", "kind", "label", "server", "slug", "state", "active", "step", "done", "total", "message",
                      "by_user", "started_at", "updated_at", "finished_at"}
    assert ids(jobs.visible(c, own, since_id=b)) == {d, e}
    assert [x["id"] for x in jobs.visible(c, own, limit=2)] == [e, d]
    assert ids(jobs.visible(c, own, since_id="x", limit="y")) == {a, b, d, e}    # hostile numbers: the defaults


def test_strip(jc):
    s, c = jc
    assert jobs.strip(c, user(c, "mm")) is None                            # no job at all
    a, b, d, e = seed_jobs(c)
    st = jobs.strip(c, user(c, "mm"))
    assert st["n"] == 3 and st["job"]["id"] == e                           # the newest running one
    assert jobs.strip(c, user(c, "out"))["job"]["id"] == d                 # only a queued one: that one
    for j in (a, b, d, e):
        jobs.finish(c, j)
    assert jobs.strip(c, user(c, "mm")) is None and jobs.strip(c, None) is None


# ---------------------------------------------------------------- the sweep

NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)


def aged(c, kind, state, minutes):
    """A job of `kind` in `state`, started and last updated `minutes` before NOW."""
    jid = jobs.start(c, kind, 1)
    ts = (NOW - dt.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    c.execute("UPDATE jobs SET state = ?, updated_at = ?, started_at = ? WHERE id = ?", (state, ts, ts, jid))
    c.commit()
    return jid


def test_sweep(jc):
    s, c = jc
    fresh, stale = aged(c, "exposure", "running", 29), aged(c, "exposure", "running", 31)
    q_new, q_old = aged(c, "rescan", "queued", 59), aged(c, "rescan", "queued", 61)
    a_new, a_old = aged(c, "action", "queued", 23 * 60), aged(c, "action", "queued", 25 * 60)
    old_done, kept_done = aged(c, "exposure", "done", 15 * 24 * 60), aged(c, "exposure", "done", 13 * 24 * 60)
    assert jobs.sweep(c, NOW) == 4                                         # 3 failed + 1 deleted
    st = {r["id"]: r for r in c.execute("SELECT * FROM jobs")}
    assert old_done not in st and kept_done in st
    assert [st[i]["state"] for i in (fresh, stale, q_new, q_old, a_new, a_old)] == \
        ["running", "failed", "queued", "failed", "queued", "failed"]
    assert st[stale]["message"] == "Stopped without an answer." and st[stale]["finished_at"]
    assert jobs.sweep(c, NOW) == 0


def test_the_watcher_sweeps(jc):
    s, c = jc
    jid = jobs.start(c, "exposure", 1)
    c.execute("UPDATE jobs SET updated_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (jid,))
    c.commit()
    assert watch.run_once(s, mail=False).get("jobs_swept") == 1
    assert row(c, jid)["state"] == "failed"
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_visible_by_role` with `AttributeError: module 'sentinel.jobs' has no attribute 'visible'`.

- [ ] **Step 3: Add `visible`, `strip`, `sweep`.** In `sentinel/jobs.py`:

  1. Change the line `import logging` to the two lines `import datetime as dt` and `import logging` (keep the
     alphabetical order: `datetime` first).
  2. Below the line `MAX_NUM = 10 ** 9` add:

     ```python
     STALE_MINUTES = 30                      # a running job with no update for this long: failed by sweep()
     QUEUED_MINUTES = {"rescan": 60}         # a queued job nobody picked up, per kind (a rescan expires after 1 h)
     QUEUED_DEFAULT = 24 * 60                # ... every other kind (an approved action waits up to a day)
     KEEP_DAYS = 14
     STOPPED = "Stopped without an answer."
     ```

  3. Append at the end of the file:

```python


def _public(r: sqlite3.Row, srv, staff: bool) -> dict:
    total = r["total"]
    return {"id": r["id"], "kind": r["kind"], "label": LABELS.get(r["kind"], r["kind"]),
            "server": (srv["name"] or srv["slug"]) if srv is not None else "",
            "slug": srv["slug"] if srv is not None else "",
            "state": r["state"], "active": r["state"] in ACTIVE, "step": r["step"],
            "done": min(r["done"], total) if total else r["done"], "total": total, "message": r["message"],
            "by_user": r["by_user"] if staff else "",          # a client never gets a person's name
            "started_at": r["started_at"], "updated_at": r["updated_at"], "finished_at": r["finished_at"]}


def visible(conn: sqlite3.Connection, user, since_id: int = 0, limit: int = 50) -> list[dict]:
    """The jobs `user` may see, newest first: staff of a server see its jobs, anyone else only the jobs he
    started (on a server he still sees). A job without a server: the owner, and the user who started it."""
    if user is None:
        return []
    from . import access, auth            # local import: every module that does long work imports this one
    owner, staff, name = auth.is_superadmin(user), auth.is_staff(user), user["username"]
    servers = {s["id"]: s for s in access.visible_servers(conn, user)}
    cap = min(_num(limit) or 50, 200)
    out: list[dict] = []
    for r in conn.execute("SELECT * FROM jobs WHERE id > ? ORDER BY id DESC LIMIT 500", (_num(since_id),)):
        mine = bool(name) and r["by_user"] == name
        srv = servers.get(r["server_id"]) if r["server_id"] is not None else None
        if (owner or mine) if r["server_id"] is None else (srv is not None and (staff or mine)):
            out.append(_public(r, srv, staff))
            if len(out) >= cap:
                break
    return out


def strip(conn: sqlite3.Connection, user) -> dict | None:
    """The "Running now" strip of every page: None when the user sees no unfinished job (the usual case costs
    one indexed query)."""
    if user is None or not conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued', 'running') LIMIT 1").fetchone():
        return None
    rows = [j for j in visible(conn, user, limit=200) if j["active"]]
    if not rows:
        return None
    return {"n": len(rows), "job": next((j for j in rows if j["state"] == "running"), rows[0])}


def sweep(conn: sqlite3.Connection, now: dt.datetime | None = None) -> int:
    """Once a watcher round: a running job with no update for STALE_MINUTES and a queued job nobody picked up
    become 'failed'; rows started more than KEEP_DAYS ago are deleted. Returns how many rows it touched."""
    now_ = now or dt.datetime.now(dt.timezone.utc)
    ts = now_.isoformat(timespec="seconds")

    def before(minutes: int) -> str:
        return (now_ - dt.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    n = 0
    for r in conn.execute("SELECT id, kind, state, updated_at FROM jobs WHERE state IN ('queued', 'running')").fetchall():
        limit = STALE_MINUTES if r["state"] == "running" else QUEUED_MINUTES.get(r["kind"], QUEUED_DEFAULT)
        if r["updated_at"] < before(limit):
            n += conn.execute("UPDATE jobs SET state = 'failed', message = ?, finished_at = ?, updated_at = ?"
                              " WHERE id = ? AND state = ?", (STOPPED, ts, ts, r["id"], r["state"])).rowcount
    n += conn.execute("DELETE FROM jobs WHERE started_at < ?", (before(KEEP_DAYS * 24 * 60),)).rowcount
    conn.commit()
    return n
```

- [ ] **Step 4: Call the sweep from the watcher (added lines in `sentinel/watch.py`).** Inside `def run_once`, find
  the line `            log.warning("project reports failed: %s", e)` (12 spaces of indent, near line 158). Add
  directly after it these 7 lines (the `try` has 8 spaces of indent, like the `try` blocks above it):

```python
        try:     # next6-06: end the jobs that stopped answering, forget the old ones (sentinel/jobs.py)
            from . import jobs
            if n := jobs.sweep(conn):
                out["jobs_swept"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("jobs sweep failed: %s", e)
```

- [ ] **Step 5: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `11 passed`.

- [ ] **Step 6: Commit.**

```bash
git add sentinel/jobs.py sentinel/watch.py tests/test_jobs.py
git commit -m "feat(jobs): who sees a job, the Running now data, the sweep in the watcher"
```

---

### Task 4: Writer (a): the exposure run

One job per server per run. `total` = number of sites + 1 (the last unit is the port check); `done` moves by one at
the start of every site. The job is started and ended in `run_all` (it knows the server and who asked);
`run_server` only moves it.

**Files:**
- Modify: `sentinel/exposure.py`
- Test: `tests/test_jobs_writers.py` (create)

**Interfaces:**
- Consumes: `jobs.safe`, `jobs.start(conn, kind, server_id=None, total=0, by_user="", ref="", step="", state="running") -> int`,
  `jobs.advance(conn, job_id, done=None, total=None, step=None, message=None)`, `jobs.finish(conn, job_id, ok=True, message="")`;
  `exposure.sites(conn, srv) -> list[str]`.
- Produces: `exposure.run_server(..., job: int | None = None)` (new keyword, last in the list); jobs of kind
  `"exposure"` with steps `checking the sites` → `checking the open ports`, end message
  `"<checked> of <sites> sites checked."` or `"The check stopped with an error."`.

- [ ] **Step 1: Write the failing tests.** Create `tests/test_jobs_writers.py` with exactly this content:

```python
"""The three writers of the jobs table: the exposure run, a rescan asked from Sentinel, an approved action."""
import datetime as dt
import json

import pytest

from sentinel import actions, exposure, hostaudit, jobs, metaprobe, rescan, servers
from tests.roles_fixture import make_roles_db, user
from tests.test_actions_server import META, on_probe
from tests.test_exposure import SEAMS, _server, transport

T0 = dt.datetime(2026, 11, 26, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def wc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def job_rows(c, kind):
    return [dict(r) for r in c.execute("SELECT * FROM jobs WHERE kind = ? ORDER BY id", (kind,))]


def boom(*a, **k):
    raise RuntimeError("jobs is broken")


def break_jobs(monkeypatch, *names):
    for name in names:
        monkeypatch.setattr(jobs, name, boom)


# ---------------------------------------------------------------- (a) the exposure run

def run_exposure(s, by_user=None):
    """The check of server 2 (meridian) with every network seam faked, the way the route starts it."""
    return exposure.run_all(s, [2], "manual" if by_user else "night", by_user, transport=transport({}),
                            resolver=lambda h: ["93.184.216.34"], opener=lambda a, p: False, **SEAMS)


def test_exposure_run_writes_one_job(wc, monkeypatch):
    s, c = wc
    srv = _server(c, domains="shop.example.com\nshop2.example.com")
    n = len(exposure.sites(c, srv))
    assert n >= 2
    seen, real = [], jobs.advance

    def spy(conn, job_id, **kw):
        seen.append(kw)
        real(conn, job_id, **kw)
    monkeypatch.setattr(jobs, "advance", spy)
    out = run_exposure(s, "mm")
    assert [r["server"] for r in out] == ["meridian"]
    [j] = job_rows(c, "exposure")
    assert (j["server_id"], j["by_user"], j["state"], j["total"], j["done"]) == (2, "mm", "done", n + 1, n + 1)
    assert j["step"] == "checking the open ports" and j["finished_at"]
    assert j["message"] == f"{out[0]['checked']} of {n} sites checked."
    assert seen == [{"done": i} for i in range(n)] + [{"done": n, "step": "checking the open ports"}]
    assert "example.com" not in json.dumps(j)                       # a job row never names a site


def test_night_run_has_no_user(wc):
    s, c = wc
    _server(c)
    run_exposure(s)
    [j] = job_rows(c, "exposure")
    assert j["by_user"] == "" and j["state"] == "done"


@pytest.mark.parametrize("broken", [("advance",), ("start", "advance", "finish")])
def test_a_jobs_error_never_stops_the_exposure_run(wc, monkeypatch, broken):
    s, c = wc
    _server(c)
    break_jobs(monkeypatch, *broken)
    out = run_exposure(s, "mm")
    assert [r["server"] for r in out] == ["meridian"] and out[0]["run"]
    assert exposure.last_run(c, 2)["finished_at"]
    assert len(job_rows(c, "exposure")) == (0 if "start" in broken else 1)


def test_a_failed_run_ends_its_job_as_failed(wc, monkeypatch):
    s, c = wc
    _server(c)
    monkeypatch.setattr(exposure, "port_targets", boom)
    assert run_exposure(s, "mm") == []
    [j] = job_rows(c, "exposure")
    assert j["state"] == "failed" and j["message"] == "The check stopped with an error." and j["finished_at"]
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_exposure_run_writes_one_job` at the line `[j] = job_rows(c, "exposure")` with
`ValueError: not enough values to unpack (expected 1, got 0)`.

- [ ] **Step 3: Change `sentinel/exposure.py`** (five small edits; this file is not shared with other plans).

  1. Near line 31, after the line `from . import exposure_ports, hostaudit, inbox, intel, nav, servers, storefront`
     add the line:

     ```python
     from . import jobs
     ```

  2. In the signature of `def run_server` (near line 972) change its second line from
     `               resolver=None, tls=None, opener=None, wait=None, dns=None, certs=None) -> dict:` to:

     ```python
                    resolver=None, tls=None, opener=None, wait=None, dns=None, certs=None,
                    job: int | None = None) -> dict:
     ```

  3. Inside `run_server`, change the line `        for site in names:` (near line 1000; it is the only such line
     in the file) to these two lines:

     ```python
             for nth, site in enumerate(names):
                 jobs.safe(jobs.advance, conn, job, done=nth)        # next6-06: one unit per site
     ```

  4. Inside `run_server`, before the line `        addrs, tgts = port_targets(conn, settings, srv, site_ips)`
     (8 spaces of indent, right after the loop) add the line:

     ```python
             jobs.safe(jobs.advance, conn, job, done=len(names), step="checking the open ports")
     ```

  5. Inside `def run_all` (near line 1162) replace these five lines:

     ```python
                     try:
                         out.append({"server": srv["slug"], **run_server(conn, settings, srv, trigger, by_user, **seams)})
                     except Exception as e:  # noqa: BLE001
                         conn.rollback()
                         log.warning("exposure check of %s failed: %s", srv["slug"], e)
     ```

     with these eleven lines (same indent: `try` has 16 spaces):

     ```python
                     job = None
                     try:
                         job = jobs.safe(jobs.start, conn, "exposure", srv["id"], total=len(sites(conn, srv)) + 1,
                                         by_user=by_user or "", step="checking the sites")
                         res = run_server(conn, settings, srv, trigger, by_user, job=job, **seams)
                         out.append({"server": srv["slug"], **res})
                         jobs.safe(jobs.finish, conn, job, True, f"{res['checked']} of {res['sites']} sites checked.")
                     except Exception as e:  # noqa: BLE001
                         conn.rollback()
                         log.warning("exposure check of %s failed: %s", srv["slug"], e)
                         jobs.safe(jobs.finish, conn, job, False, "The check stopped with an error.")
     ```

- [ ] **Step 4: Run the new tests, then the old exposure tests (they must stay green).**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `5 passed`.

Run: `.venv/bin/python -m pytest tests/test_exposure.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes (the last line starts with a number followed by `passed`), none fails.

- [ ] **Step 5: Commit.**

```bash
git add sentinel/exposure.py tests/test_jobs_writers.py
git commit -m "feat(jobs): the exposure run reports its progress site by site"
```

---

### Task 5: Writer (b): a rescan asked from Sentinel

Steps of a rescan job: `asked` (state `queued`, done 0 of 2) → `picked up by the probe` (state `running`, 1 of 2) →
`results imported` (state `done`, 2 of 2). The job's `ref` is the id of the `rescans` row, as text.

**Files:**
- Modify: `sentinel/rescan.py`
- Test: `tests/test_jobs_writers.py` (append)

**Interfaces:**
- Consumes: `jobs.safe`, `jobs.start(..., state="queued")`, `jobs.advance_ref(conn, kind, ref, **kw)`,
  `jobs.finish_ref(conn, kind, ref, ok=True, message="", step=None)`.
- Produces: jobs of kind `"rescan"`; no change to the signatures of `rescan.request`, `rescan.pick`,
  `rescan.on_upload`.

- [ ] **Step 1: Write the failing tests.** Append at the end of `tests/test_jobs_writers.py`:

```python


# ---------------------------------------------------------------- (b) a rescan asked from Sentinel

@pytest.fixture
def rc(wc):
    """Server 1 (redwood-staging) run by a probe that knows the rescan command and uploaded 20 minutes ago."""
    s, c = wc
    c.execute("UPDATE servers SET probe_info = ?, collector = 'probe', last_upload_at = ? WHERE id = 1",
              ('{"commands": ["pause", "rescan"]}', (T0 - dt.timedelta(minutes=20)).isoformat()))
    c.commit()
    return s, c


def test_rescan_job_steps(rc):
    s, c = rc
    rid = rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    [j] = job_rows(c, "rescan")
    assert (j["server_id"], j["ref"], j["by_user"], j["state"], j["step"], j["done"], j["total"]) == \
        (1, str(rid), "mm", "queued", "asked", 0, 2)
    assert rescan.pick(c, servers.get(c, 1), {"commands": ["rescan"]}, now=T0) == rid
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"], j["done"]) == ("running", "picked up by the probe", 1)
    rescan.on_upload(c, 1, now=T0 + dt.timedelta(minutes=3))
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"], j["done"], j["message"]) == \
        ("done", "results imported", 2, "The fresh inventory is in.")


def test_an_upload_without_a_picked_rescan_changes_nothing(rc):
    s, c = rc
    rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    rescan.on_upload(c, 1, now=T0)                                  # nothing was handed out yet
    rescan.on_upload(c, 2, now=T0)                                  # another server
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"]) == ("queued", "asked")


def test_a_jobs_error_never_stops_a_rescan(rc, monkeypatch):
    s, c = rc
    break_jobs(monkeypatch, "start", "advance", "finish", "find")
    rid = rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    assert rid and rescan.pick(c, servers.get(c, 1), {"commands": ["rescan"]}, now=T0) == rid
    rescan.on_upload(c, 1, now=T0 + dt.timedelta(minutes=3))
    assert rescan.state(c, 1, now=T0 + dt.timedelta(minutes=4))["state"] == "done"
    assert job_rows(c, "rescan") == []
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider -k rescan > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_rescan_job_steps` with `ValueError: not enough values to unpack (expected 1, got 0)`.

- [ ] **Step 3: Change `sentinel/rescan.py`** (four edits; the file is not shared).

  1. After the line `from . import access, probeapi, servers` (near line 15) add the line:

     ```python
     from . import jobs
     ```

  2. Inside `def request`, before its last line `    return cur.lastrowid` add:

     ```python
         jobs.safe(jobs.start, conn, "rescan", srv["id"], total=2, by_user=user["username"], ref=str(cur.lastrowid),
                   step="asked", state="queued")
     ```

  3. Inside `def pick`, before its last line `    return row["id"] if n else None` add:

     ```python
         if n:
             jobs.safe(jobs.advance_ref, conn, "rescan", row["id"], done=1, step="picked up by the probe")
     ```

  4. Replace the body of `def on_upload` (keep its `def` line and its docstring). The function becomes:

     ```python
     def on_upload(conn: sqlite3.Connection, server_id: int, now: dt.datetime | None = None) -> None:
         """A bundle arrived: the handed-out rescans of this server are done."""
         ids = [r[0] for r in conn.execute("SELECT id FROM rescans WHERE server_id = ? AND picked_at IS NOT NULL"
                                           " AND done_at IS NULL", (server_id,))]
         conn.execute("UPDATE rescans SET done_at = ? WHERE server_id = ? AND picked_at IS NOT NULL AND done_at IS NULL",
                      (_iso(_now(now)), server_id))
         conn.commit()
         for rid in ids:
             jobs.safe(jobs.finish_ref, conn, "rescan", rid, True, "The fresh inventory is in.", step="results imported")
     ```

- [ ] **Step 4: Run the new tests, then the old rescan tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `8 passed`.

Run: `.venv/bin/python -m pytest tests/test_rescan.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails.

- [ ] **Step 5: Commit.**

```bash
git add sentinel/rescan.py tests/test_jobs_writers.py
git commit -m "feat(jobs): a rescan asked from Sentinel shows asked, picked up, imported"
```

---

### Task 6: Writer (c): an approved action

Steps of an action job: `approved` (state `queued`, 0 of 2) → `sent to the server` (state `running`, 1 of 2) →
`done` or `failed` (2 of 2 when done). The job's `ref` is the id of the `actions` row (a text id). A proposal that
nobody approved yet has no job. On the server Sentinel itself runs on (no probe) the root agent gets the request
file at approval, so that job is `sent to the server` at once; its result arrives in
`hostaudit.sync_requests`. Every other end of an action (the probe's answer, never fetched, cancelled) goes
through `actions._finish`.

**Files:**
- Modify: `sentinel/actions.py`, `sentinel/hostaudit.py`
- Test: `tests/test_jobs_writers.py` (append)

**Interfaces:**
- Consumes: `jobs.safe`, `jobs.start(..., state="queued")`, `jobs.advance`, `jobs.advance_ref`, `jobs.finish_ref`;
  `servers.uses_probe(server) -> bool`.
- Produces: jobs of kind `"action"`; private helper `actions._job_approved(conn, server, aid: str, username: str) -> None`.
  End messages: `"The server ran it."` / `"The server did not run it."` (never the result text of the server).

- [ ] **Step 1: Write the failing tests.** Append at the end of `tests/test_jobs_writers.py`:

```python


# ---------------------------------------------------------------- (c) an approved action

@pytest.fixture
def ac(wc, monkeypatch):
    """No authenticator prompt, and the probe's project list faked (like the `meta` fixture of test_actions_server)."""
    s, c = wc
    monkeypatch.setattr(metaprobe, "view", lambda conn, settings, server: META)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    return s, c


def approved_on_probe(s, c):
    srv = on_probe(c)                                               # server 1 run by a 2.0 probe
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)
    assert job_rows(c, "action") == []                              # a proposal is not a job yet
    actions.approve(c, s, aid, user(c, "own"), "123456")
    return aid


@pytest.mark.parametrize("ok", [True, False])
def test_action_job_on_a_probe_server(ac, ok):
    s, c = ac
    aid = approved_on_probe(s, c)
    [j] = job_rows(c, "action")
    assert (j["server_id"], j["ref"], j["by_user"], j["state"], j["step"], j["done"], j["total"]) == \
        (1, aid, "own", "queued", "approved", 0, 2)
    assert [i["id"] for i in actions.pending_for(c, s, servers.get(c, 1))] == [aid]
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"]) == ("running", "sent to the server", 1)
    assert actions.record_result(c, servers.get(c, 1), aid, ok, "<b>alpha-php</b> says hello")
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"], j["message"]) == \
        (("done", "done", 2, "The server ran it.") if ok else ("failed", "failed", 1, "The server did not run it."))
    assert "alpha-php" not in json.dumps(j)                         # neither the summary nor the result text


def test_action_job_on_this_host(ac):
    s, c = ac
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "own")
    actions.approve(c, s, aid, user(c, "own"), "123456")
    [j] = job_rows(c, "action")
    assert (j["ref"], j["state"], j["step"], j["done"]) == (aid, "running", "sent to the server", 1)
    results = s.host_dir / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / f"{aid}.json").write_text(json.dumps({"ok": True, "detail": "banned"}))
    hostaudit.sync_requests(c, s)
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"], j["message"]) == ("done", "done", 2, "The server ran it.")


def test_a_jobs_error_never_stops_an_action(ac, monkeypatch):
    s, c = ac
    break_jobs(monkeypatch, "start", "advance", "finish", "find")
    aid = approved_on_probe(s, c)
    assert [i["id"] for i in actions.pending_for(c, s, servers.get(c, 1))] == [aid]
    assert actions.record_result(c, servers.get(c, 1), aid, True, "ok")
    assert actions.get(c, aid)["status"] == "done" and job_rows(c, "action") == []
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider -k action > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_action_job_on_a_probe_server` with `ValueError: not enough values to unpack (expected 1, got 0)`.

- [ ] **Step 3: Change `sentinel/actions.py`** (six edits; the file is not shared).

  1. After the line `from . import access, auth, hostaudit, servers` (near line 23) add the line:

     ```python
     from . import jobs
     ```

  2. Directly above the line `def approve(conn: sqlite3.Connection, settings: Settings, aid: str, user, code: str, ip: str = "",`
     (near line 414) add this function, followed by two empty lines:

     ```python
     def _job_approved(conn: sqlite3.Connection, server, aid: str, username: str) -> None:
         """next6-06: the job row of an approved action. On this host the root agent already has the request file;
         a probe fetches the action at its next poll (pending_for moves the job then)."""
         job = jobs.start(conn, "action", server["id"], total=2, by_user=username, ref=aid, step="approved",
                          state="queued")
         if not servers.uses_probe(server):
             jobs.advance(conn, job, done=1, step="sent to the server")
     ```

  3. Inside `def approve`, before the line `    audit(conn, user["username"], ip, "action approved",` that has
     exactly 4 spaces of indent (near line 444; the same text with 8 spaces is in `_approve_group`, leave that one)
     add:

     ```python
         jobs.safe(_job_approved, conn, server, aid, user["username"])
     ```

  4. Inside `def _approve_group`, before the line `    for r, server, _ in cleaned:` (near line 482) add:

     ```python
         for r, server, _ in cleaned:
             jobs.safe(_job_approved, conn, server, r["id"], user["username"])
     ```

  5. Inside `def pending_for`, after the line
     `                        "expires_at": _later(r["decided_at"], settings.action_hours)})` (near line 586; the one
     with `decided_at`, not the one with `requested_at`) add, with 12 spaces of indent:

     ```python
                 jobs.safe(jobs.advance_ref, conn, "action", r["id"], done=1, step="sent to the server")
     ```

  6. Inside `def _finish(conn: sqlite3.Connection, a, ok: bool, text: str) -> None:` (near line 633), after its last
     line `                        server_id=a["server_id"])` add, with 4 spaces of indent:

     ```python
         jobs.safe(jobs.finish_ref, conn, "action", a["id"], ok,
                   "The server ran it." if ok else "The server did not run it.", step="done" if ok else "failed")
     ```

- [ ] **Step 4: Change `sentinel/hostaudit.py`** (two edits; the file is not shared).

  1. After the line `from . import intel, mutes, posture, servers` (near line 15) add the line:

     ```python
     from . import jobs
     ```

  2. Inside `def sync_requests`, before the line
     `            add_event(conn, "action", "action_done" if res.get("ok") else "action_failed",` (12 spaces of
     indent, near line 150) add:

     ```python
                 jobs.safe(jobs.finish_ref, conn, "action", path.stem, bool(res.get("ok")),
                           "The server ran it." if res.get("ok") else "The server did not run it.",
                           step="done" if res.get("ok") else "failed")
     ```

- [ ] **Step 5: Run the new tests, then the old action tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs_writers.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `12 passed`.

Run: `.venv/bin/python -m pytest tests/test_actions_server.py tests/test_remote_actions.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails.

- [ ] **Step 6: Commit.**

```bash
git add sentinel/actions.py sentinel/hostaudit.py tests/test_jobs_writers.py
git commit -m "feat(jobs): an approved action shows approved, sent, done or failed"
```

---

### Task 7: `sentinel/livestream.py`: caps and the event generator

The generator is tested here without HTTP (driven with `asyncio.run`), with the timings shrunk. All SQLite work
runs in a worker thread (`run_in_threadpool`), so the one uvicorn event loop never waits for the database.

**Files:**
- Create: `sentinel/livestream.py`
- Test: `tests/test_livestream.py` (create)

**Interfaces:**
- Consumes: `jobs.visible(conn, user, since_id=0, limit=50) -> list[dict]` (Task 3), `access.visible_servers`,
  `access.view_scope(conn, user, srv)`, `access.sees_event(scope, event_scope) -> bool`, `sentinel.db.connect`.
- Produces:
  - constants `TICK = 2.0`, `PING = 15.0`, `MAX_SECONDS = 600.0`, `RETRY_MS = 5000`, `PER_USER = 3`, `TOTAL = 60`
    (read at call time: a test changes them with `monkeypatch.setattr(livestream, "TICK", 0.05)`)
  - `acquire(uid: int, now: float | None = None) -> float | None` — a slot token, or `None` when over a cap
  - `release(uid: int, token: float | None) -> None`, `open_count() -> int`
  - `stream(db_path, uid: int, tok: str, token: float | None = None)` — async generator of `bytes`; its `finally`
    calls `release(uid, token)`
  - wire format: first chunk `retry: 5000\n\n: ping\n\n`; `event: job\ndata: <one job of jobs.visible as JSON>\n\n`;
    `event: alerts\ndata: {"new":<n>}\n\n`; `: ping\n\n`

- [ ] **Step 1: Write the failing tests.** Create `tests/test_livestream.py` with exactly this content:

```python
"""The caps and the event generator of the live stream (sentinel/livestream.py), without HTTP."""
import asyncio
import json
import threading
import time

import pytest

from sentinel import jobs, livestream
from sentinel.db import now as db_now
from tests.roles_fixture import make_client, make_roles_db, user


@pytest.fixture
def lc(tmp_path, monkeypatch):
    """A database where every user is signed in; tick 0.05 s, ping 0.1 s, the stream ends after 0.6 s."""
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE users SET session_token = 'tok-' || username")
    c.commit()
    monkeypatch.setattr(livestream, "TICK", 0.05)
    monkeypatch.setattr(livestream, "PING", 0.1)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 0.6)
    livestream._open.clear()
    yield s, c
    livestream._open.clear()
    c.close()


def run_stream(s, c, name, during=None, at=0.2):
    """Read the whole stream of user `name`; `during(c)` runs once, `at` seconds in. Returns (text, seconds)."""
    u = user(c, name)
    token = livestream.acquire(u["id"])

    async def main():
        out, t0, fired = [], time.monotonic(), during is None
        async for chunk in livestream.stream(s.db_path, u["id"], u["session_token"], token):
            out.append(chunk)
            if not fired and time.monotonic() - t0 >= at:
                fired = True
                during(c)
        return b"".join(out).decode(), time.monotonic() - t0
    return asyncio.run(main())


def events(text, name):
    """The JSON payload of every `event: <name>` in the stream text, in order."""
    out = []
    for block in text.split("\n\n"):
        lines = block.split("\n")
        if lines[0] == f"event: {name}":
            out.append(json.loads(lines[1][len("data: "):]))
    return out


def add_event(c, server_id, scope):
    c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id, scope)"
              " VALUES(?, 'test', 'k', 'high', 't', ?, ?)", (db_now(), server_id, scope))
    c.commit()


def test_caps(lc, monkeypatch):
    held = [livestream.acquire(7, now=100.0) for _ in range(3)]
    assert None not in held and livestream.acquire(7, now=100.0) is None          # 3 per user
    assert livestream.acquire(8, now=100.0) is not None                           # another user is not touched
    livestream.release(7, held[0])
    assert livestream.open_count() == 3 and livestream.acquire(7, now=100.0) is not None
    livestream.release(7, None)                                                    # unknown tokens: no error
    livestream.release(99, 1.0)
    monkeypatch.setattr(livestream, "TOTAL", 4)
    assert livestream.acquire(9, now=100.0) is None                               # the total cap (60, here 4)
    assert livestream.acquire(9, now=100.0 + livestream.MAX_SECONDS + 31) is not None   # a forgotten slot heals
    assert livestream.open_count() == 1


def test_stream_sends_jobs_alerts_pings_and_ends(lc, monkeypatch):
    s, c = lc
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    jobs.finish(c, jobs.start(c, "rescan", 1, total=2, by_user="mm"))             # finished before the stream
    add_event(c, 1, "server")                                                     # older than the stream
    on_loop, real = set(), livestream._snapshot

    def spy(*a):
        on_loop.add(threading.current_thread() is threading.main_thread())
        return real(*a)
    monkeypatch.setattr(livestream, "_snapshot", spy)

    def during(c):
        jobs.advance(c, jid, done=2)
        add_event(c, 1, "server")
    text, secs = run_stream(s, c, "mm", during)
    assert text.startswith("retry: 5000\n\n: ping\n\n")
    got = events(text, "job")
    assert [(j["id"], j["done"], j["total"]) for j in got] == [(jid, 0, 4), (jid, 2, 4)]
    assert got[0]["label"] == "Exposure check" and got[0]["active"] is True
    assert events(text, "alerts") == [{"new": 1}]
    assert text.count(": ping\n\n") >= 3
    assert 0.5 <= secs < 5                                           # it ended by itself
    assert on_loop == {False}                                        # SQLite ran in a worker thread
    assert livestream.open_count() == 0                              # the finally gave the slot back


@pytest.mark.parametrize("name, n_jobs, n_alerts", [("mm", 2, 3), ("vv", 2, 1), ("vv-client", 0, 1), ("out", 1, 0)])
def test_stream_by_role(lc, name, n_jobs, n_alerts):
    s, c = lc
    if name.endswith("-client"):
        name = name[:-7]
        make_client(c, name)                                         # not Redwood staff any more
    jobs.start(c, "exposure", 1, total=4)                            # the nightly run on server 1
    jobs.start(c, "rescan", 1, total=2, by_user="mm", state="queued")
    jobs.start(c, "action", 2, total=2, by_user="out", state="queued")

    def during(c):
        for server_id, scope in ((1, "server"), (1, "alpha"), (1, "beta"), (2, "server")):
            add_event(c, server_id, scope)
    text, _ = run_stream(s, c, name, during)
    assert len({j["id"] for j in events(text, "job")}) == n_jobs
    assert events(text, "alerts") == ([{"new": n_alerts}] if n_alerts else [])


def test_a_newline_in_a_job_text_cannot_forge_an_event(lc):
    s, c = lc
    jobs.start(c, "exposure", 1, by_user="mm", step='x\n\nevent: alerts\ndata: {"new": 99}')
    text, _ = run_stream(s, c, "mm")
    assert events(text, "alerts") == [] and len(events(text, "job")) == 1


def test_stream_ends_when_the_session_ends(lc, monkeypatch):
    s, c = lc
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)

    def sign_out(c):
        c.execute("UPDATE users SET session_token = NULL WHERE username = 'mm'")
        c.commit()
    _, secs = run_stream(s, c, "mm", sign_out, at=0.1)
    assert secs < 5 and livestream.open_count() == 0


def test_a_closed_generator_frees_its_slot(lc, monkeypatch):
    s, c = lc
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)
    u = user(c, "mm")
    token = livestream.acquire(u["id"])

    async def main():
        agen = livestream.stream(s.db_path, u["id"], u["session_token"], token)
        assert (await agen.__anext__()).startswith(b"retry: 5000")
        assert livestream.open_count() == 1
        await agen.aclose()                                          # what Starlette does when the client goes away
    asyncio.run(main())
    assert livestream.open_count() == 0
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_livestream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: an error while collecting: `ImportError: cannot import name 'livestream' from 'sentinel'`.

- [ ] **Step 3: Create the module.** Create `sentinel/livestream.py` with exactly this content:

```python
"""The one live stream (next6-06): the caps and the async generator behind GET /live.

One uvicorn process serves everything, so the generator never touches SQLite on the event loop: each look at
the database is one call of _snapshot() in a worker thread. The stream ends by itself after MAX_SECONDS (the
browser's EventSource reconnects), when the user's session ends, and when the client goes away (Starlette
cancels the generator; the finally frees the slot)."""
from __future__ import annotations

import asyncio
import json
import logging
import time

from fastapi.concurrency import run_in_threadpool

from . import access, jobs
from .db import connect

log = logging.getLogger(__name__)

TICK = 2.0             # seconds between two looks at the database
PING = 15.0            # a ": ping" comment after this long without one (keeps proxies from closing the stream)
MAX_SECONDS = 600.0    # the stream ends by itself after this long
RETRY_MS = 5000        # the browser waits this long before it reconnects
PER_USER = 3           # open streams per user ...
TOTAL = 60             # ... and for everyone together

_open: dict[int, list[float]] = {}     # user id -> one deadline (time.monotonic) per open stream


def acquire(uid: int, now: float | None = None) -> float | None:
    """Take one stream slot for this user: the slot's token (give it to release), or None when over a cap.
    Call it on the event loop (no await inside, so two requests cannot both take the last slot)."""
    now_ = time.monotonic() if now is None else now
    for k in list(_open):                  # a slot nobody released heals when its deadline passes
        _open[k] = [d for d in _open[k] if d > now_]
        if not _open[k]:
            del _open[k]
    if len(_open.get(uid, ())) >= PER_USER or open_count() >= TOTAL:
        return None
    token = now_ + MAX_SECONDS + 30
    _open.setdefault(uid, []).append(token)
    return token


def release(uid: int, token: float | None) -> None:
    held = _open.get(uid)
    if held is None:
        return
    if token in held:
        held.remove(token)
    if not held:
        del _open[uid]


def open_count() -> int:
    return sum(len(v) for v in _open.values())


def _snapshot(db_path, uid: int, tok: str, mark: int | None):
    """One look at the database, in a worker thread. None = the session ended. Else (the jobs the user sees,
    how many events he may see are newer than `mark`, the mark). mark None = the stream just opened: the
    newest event id of now becomes the mark."""
    conn = connect(db_path)
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ? AND session_token = ?", (uid, tok)).fetchone()
        if user is None:
            return None
        rows = jobs.visible(conn, user, limit=200)
        if mark is None:
            return rows, 0, conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        servers = {s["id"]: s for s in access.visible_servers(conn, user)}
        scopes, n = {}, 0
        for r in conn.execute("SELECT server_id, scope FROM events WHERE id > ? ORDER BY id LIMIT 500", (mark,)):
            srv = servers.get(r["server_id"])
            if srv is None:
                continue
            if srv["id"] not in scopes:
                scopes[srv["id"]] = access.view_scope(conn, user, srv)
            n += 1 if access.sees_event(scopes[srv["id"]], r["scope"]) else 0
        return rows, n, mark
    finally:
        conn.close()


def _sse(event: str, data) -> bytes:
    """One server-sent event. json.dumps escapes every newline, so a text can never start a second event."""
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()


async def stream(db_path, uid: int, tok: str, token: float | None = None):
    """The body of GET /live for one signed-in user. `token` is his slot from acquire()."""
    try:
        t0 = last_ping = time.monotonic()
        yield f"retry: {RETRY_MS}\n\n: ping\n\n".encode()
        seen: dict[int, tuple] = {}
        alerts, mark, first = 0, None, True
        while time.monotonic() - t0 < MAX_SECONDS:
            try:
                snap = await run_in_threadpool(_snapshot, db_path, uid, tok, mark)
            except Exception as e:  # noqa: BLE001 - a database error ends this stream; the browser reconnects
                log.warning("live stream: %s", e)
                return
            if snap is None:
                return                                   # signed out
            rows, n, mark = snap
            for j in reversed(rows):                     # oldest first
                sig = (j["updated_at"], j["state"], j["done"], j["total"], j["step"])
                if seen.get(j["id"]) == sig:
                    continue
                seen[j["id"]] = sig
                if first and not j["active"]:
                    continue                             # a job that was finished before the stream is not news
                yield _sse("job", j)
            first = False
            if n != alerts:
                alerts = n
                yield _sse("alerts", {"new": n})
            if time.monotonic() - last_ping >= PING:
                last_ping = time.monotonic()
                yield b": ping\n\n"
            await asyncio.sleep(TICK)
    finally:
        release(uid, token)
```

- [ ] **Step 4: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_livestream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `9 passed`.

- [ ] **Step 5: Commit.**

```bash
git add sentinel/livestream.py tests/test_livestream.py
git commit -m "feat(jobs): the live stream generator and its caps"
```

---

### Task 8: `GET /live` for real: caps `503`, the generator, the end by itself

**Files:**
- Modify: `sentinel/routes/jobs.py`
- Test: `tests/test_live_stream.py` (change the top, append)

**Interfaces:**
- Consumes: `livestream.acquire(uid) -> float | None`, `livestream.release`, `livestream.open_count`,
  `livestream.stream(db_path, uid, tok, token)` (Task 7); `who(request)` and `SSE_HEADERS` (Task 1).
- Produces: `GET /live` → `401` text `Sign in first.` (no session), `503` text
  `Too many live streams are open. The page asks again by itself.` with `Retry-After: 5` (over a cap), else `200`
  `text/event-stream`.

- [ ] **Step 1: Write the failing tests.** In `tests/test_live_stream.py` replace the lines from `import time`
  down to `from tests.roles_fixture import as_user, roles_app` (the import block) with:

```python
import time

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs, livestream
from tests.roles_fixture import as_user, roles_app, user


@pytest.fixture(autouse=True)
def short_stream(monkeypatch):
    """Tick 0.05 s, ping 0.1 s, the stream ends by itself after 0.6 s; no slot is taken when a test starts."""
    monkeypatch.setattr(livestream, "TICK", 0.05)
    monkeypatch.setattr(livestream, "PING", 0.1)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 0.6)
    livestream._open.clear()
    yield
    livestream._open.clear()
```

  Then append at the end of the file:

```python


def body(tc):
    return b"".join(chunk for _, chunk in read(tc)[1]).decode()


def test_live_stream_ends_by_itself(tmp_path):
    app, s, c = roles_app(tmp_path)
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    headers, got = read(as_user(app, "mm"))
    text = b"".join(chunk for _, chunk in got).decode()
    assert text.startswith("retry: 5000\n\n: ping\n\n")
    assert f'event: job\ndata: {{"id":{jid},' in text
    assert 0.5 <= got[-1][0] < 5                                     # MAX_SECONDS (0.6 here) ended it
    assert livestream.open_count() == 0


def test_live_sends_only_the_jobs_the_user_may_see(tmp_path):
    app, s, c = roles_app(tmp_path)
    jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    assert "event: job" in body(as_user(app, "out"))
    assert "event: job" not in body(as_user(app, "mm"))              # mm is not on server 2


def test_closed_stream_frees_its_slot(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    monkeypatch.setattr(livestream, "MAX_SECONDS", 30.0)             # only the close can end it
    with as_user(app, "mm").stream("GET", "/live") as r:
        assert next(r.iter_raw()).startswith(b"retry: 5000")
        assert livestream.open_count() == 1
    t0 = time.monotonic()
    while livestream.open_count() and time.monotonic() - t0 < 3:
        time.sleep(0.05)
    assert livestream.open_count() == 0


def test_caps_answer_503(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    mm, dd, uid = as_user(app, "mm"), as_user(app, "dd"), user(c, "mm")["id"]
    held = [livestream.acquire(uid) for _ in range(3)]
    r = mm.get("/live")
    assert r.status_code == 503 and "Too many live streams" in r.text and r.headers["retry-after"] == "5"
    assert "retry: 5000" in body(dd)                                 # another user still gets his stream
    monkeypatch.setattr(livestream, "TOTAL", 3)
    assert dd.get("/live").status_code == 503                        # the total cap
    livestream.release(uid, held[0])
    assert "retry: 5000" in body(mm) and livestream.open_count() == 2
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_live_stream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_live_stream_ends_by_itself` at `assert text.startswith("retry: 5000\n\n: ping\n\n")`
(the spike sends only `: ping`).

- [ ] **Step 3: Replace the spike in `sentinel/routes/jobs.py`** (four edits).

  1. Delete the line `import asyncio` (and the empty line after it) and the line `SPIKE_PAUSE = 0.3`.
  2. Above the line `from ..db import connect` add the line `from .. import livestream`.
  3. Below the line that starts with `SSE_HEADERS = ` add the line:

     ```python
     BUSY = "Too many live streams are open. The page asks again by itself.\n"
     ```

  4. Replace the whole function `live` (from the line `    @app.get("/live")` to the line
     `        return StreamingResponse(spike(), media_type="text/event-stream", headers=SSE_HEADERS)`) with:

     ```python
         @app.get("/live")
         async def live(request: Request):
             me = await run_in_threadpool(who, request)             # the session is checked when the stream opens
             if me is None:
                 return Response("Sign in first.\n", status_code=401, media_type="text/plain")
             token = livestream.acquire(me[0])
             if token is None:
                 return Response(BUSY, status_code=503, media_type="text/plain", headers={"Retry-After": "5"})
             return StreamingResponse(livestream.stream(h.settings.db_path, me[0], me[1], token),
                                      media_type="text/event-stream", headers=SSE_HEADERS)
     ```

  If Task 1 added the fallback class `LiveBypass`, leave the class and its `app.add_middleware(LiveBypass, ...)`
  line as they are; the `app.add_middleware` line stays the last line of `register`.

- [ ] **Step 4: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_live_stream.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `7 passed`.

- [ ] **Step 5: Commit.**

```bash
git add sentinel/routes/jobs.py tests/test_live_stream.py
git commit -m "feat(jobs): GET /live streams jobs and alerts, 3 streams per user, 60 in total"
```

---

### Task 9: Page `/jobs`, `/jobs.json` and the Jobs menu entry

`/jobs` is a global page (not under `/s/<slug>/`). A job row has no link of its own; the server name links to the
server. The menu entry is in this task because the guard test `test_every_get_route_reached` wants every page
reachable by a link.

**Files:**
- Modify: `sentinel/routes/jobs.py`, `sentinel/templates/base.html` (1 added line), `sentinel/menu.py` (3 added
  lines), `tests/test_links_crawl.py` (1 added line), `tests/seed_rich.py` (added lines)
- Create: `sentinel/templates/jobs.html`
- Test: `tests/test_jobs_page.py` (create)

**Interfaces:**
- Consumes: `jobs.visible(conn, user, since_id=0, limit=50)` (keys `id`, `label`, `server`, `slug`, `state`,
  `active`, `step`, `done`, `total`, `message`, `by_user`, `started_at`), `auth.is_staff(user)`, `h.render`,
  `h.current_user`, `h.db`; `menu.Item(key, label, url, icon)`.
- Produces: `GET /jobs` (HTML), `GET /jobs.json?since=<id>` → `{"jobs": [...]}` (the dicts of `jobs.visible`, only
  jobs with an id above `since`); template context value `reload_every` (seconds; `base.html` turns it into a
  `<noscript>` reload); markup hooks for `live.js`: `[data-jobs-page]` with `data-last`, `tr[data-job-row]`,
  `progress[data-job]`, `[data-job-count]`, `[data-job-step]`, `[data-job-state]`, `[data-job-msg]`.

- [ ] **Step 1: Write the failing tests.** Create `tests/test_jobs_page.py` with exactly this content:

```python
"""The page /jobs, its JSON twin /jobs.json and the "Running now" strip of every page."""
import re

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs, menu
from tests.roles_fixture import as_user, make_client, roles_app

REFRESH = '<noscript><meta http-equiv="refresh" content="5"></noscript>'


@pytest.fixture
def ja(tmp_path):
    app, s, c = roles_app(tmp_path)
    return app, c


def seed(c):
    """a: the nightly exposure run on server 1; b: a rescan vv asked on server 1; d: an action of `out` on server 2."""
    a = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")
    b = jobs.start(c, "rescan", 1, total=2, by_user="vv", ref="1", step="asked", state="queued")
    d = jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    return a, b, d


def shown(html):
    return {int(n) for n in re.findall(r'data-job-row="(\d+)"', html)}


def test_jobs_page_by_role(ja):
    app, c = ja
    a, b, d = seed(c)
    assert shown(as_user(app, "own").get("/jobs").text) == {a, b, d}
    mm = as_user(app, "mm").get("/jobs").text
    assert shown(mm) == {a, b} and "Started by" in mm                     # staff of server 1
    assert shown(as_user(app, "out").get("/jobs").text) == {d}            # a user of another server
    make_client(c, "vv")
    make_client(c, "dd")
    tc = as_user(app, "vv")
    vv = tc.get("/jobs").text
    assert shown(vv) == {b} and "Started by" not in vv                    # a client who started the job
    assert {j["id"] for j in tc.get("/jobs.json").json()["jobs"]} == {b}
    dd = as_user(app, "dd").get("/jobs")                                  # a client who did not
    assert dd.status_code == 200 and shown(dd.text) == set() and "No jobs yet" in dd.text
    assert TestClient(app).get("/jobs", follow_redirects=False).status_code == 303
    assert TestClient(app).get("/jobs.json", follow_redirects=False).status_code == 303


def test_jobs_page_progress_and_reload(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert REFRESH not in mm.get("/jobs").text                             # no job at all
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    jobs.advance(c, jid, done=3)
    html = mm.get("/jobs").text
    assert REFRESH in html and REFRESH not in mm.get("/").text             # only /jobs reloads itself
    assert f'<progress class="job-bar" data-job="{jid}" value="3" max="4"' in html
    assert "3 of 4" in html and ">Running<" in html and "checking the sites" in html
    jobs.finish(c, jid, True, "3 of 3 sites checked.")
    html = mm.get("/jobs").text
    assert REFRESH not in html and ">Done<" in html and "3 of 3 sites checked." in html


def test_hostile_text_is_escaped(ja):
    app, c = ja
    evil = '<script>alert(1)</script>"><img src=x>'
    jid = jobs.start(c, evil, 1, total=1, by_user="mm", step=evil)
    jobs.advance(c, jid, message=evil)
    html = as_user(app, "mm").get("/jobs").text
    assert "<script>alert(1)" not in html and "<img src=x>" not in html and "&lt;script&gt;" in html


def test_jobs_json_bad_since(ja):
    app, c = ja
    a, b, d = seed(c)
    mm = as_user(app, "mm")
    for since, want in (("abc", {a, b}), ("-5", {a, b}), ("", {a, b}), ("1%27%20OR%201=1", {a, b}),
                        (str(a), {b}), ("99999999999999999999", set())):
        r = mm.get(f"/jobs.json?since={since}")
        assert r.status_code == 200 and {j["id"] for j in r.json()["jobs"]} == want, since


def test_jobs_is_a_global_page_in_the_home_menu(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert 'href="/jobs"' in mm.get("/").text
    assert menu.active_key("home", "/jobs") == "jobs"
    assert mm.get("/s/redwood-staging/jobs", follow_redirects=False).status_code == 404
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_jobs_page_by_role` (`/jobs` answers 404, so `shown(...)` is an empty set).

- [ ] **Step 3: Add the two routes to `sentinel/routes/jobs.py`.**

  1. Change the import lines at the top so they read (the other lines stay):

     ```python
     import sqlite3

     from fastapi import Depends, FastAPI, Request
     from fastapi.concurrency import run_in_threadpool
     from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

     from .. import auth, jobs, livestream
     from ..db import connect
     ```

  2. Inside `def register`, directly after the function `live` (after its last line
     `                                 media_type="text/event-stream", headers=SSE_HEADERS)`; if the fallback
     `app.add_middleware(LiveBypass, ...)` line exists, before that line) add, with 4 spaces of indent:

     ```python

         @app.get("/jobs", response_class=HTMLResponse)
         def jobs_page(request: Request, user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
             rows = jobs.visible(conn, user)
             return h.render(request, "jobs.html", user, conn=conn, rows=rows, staff=auth.is_staff(user),
                             reload_every=5 if any(j["active"] for j in rows) else 0)

         @app.get("/jobs.json")
         def jobs_json(since: str = "0", user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
             return JSONResponse({"jobs": jobs.visible(conn, user, since_id=since)})
     ```

     (`since` is text on purpose: `jobs.visible` turns anything that is not a number into 0, so a bad value never
     answers 422 or 500.)

- [ ] **Step 4: Create the template.** Create `sentinel/templates/jobs.html` with exactly this content (the
  neighbour it copies is `sentinel/templates/muted.html`):

```html
{% extends "base.html" %}
{% set css = ['home', 'server'] %}
{% from "_m2.html" import ic, empty with context %}
{% set words = {'queued': 'Waiting', 'running': 'Running', 'done': 'Done', 'failed': 'Failed'} %}
{% set tones = {'queued': '', 'running': ' info', 'done': ' good', 'failed': ' bad'} %}
{% block title %}Jobs{% endblock %}
{% block crumbs %}<b>Jobs</b>{% endblock %}
{% block content %}
<div class="sv" data-jobs-page data-last="{{ rows[0].id if rows else 0 }}">
  <div class="head"><div><div class="eyebrow">Across servers</div><h1>Jobs</h1>
    <p class="lead">Long work and how far it is: exposure checks, rescans and approved actions. Jobs are kept for 14 days.</p></div></div>
  <section class="card{{ ' flush' if rows }}">
  {% if not rows %}{{ empty('activity', 'No jobs yet', 'A job shows up here when an exposure check, a rescan or an approved action starts.') }}
  {% else %}
  <div class="scroll-x"><table class="t stack">
    <thead><tr><th>Job</th><th>Server</th><th>Progress</th><th>State</th>{% if staff %}<th>Started by</th>{% endif %}<th class="r">Started</th></tr></thead>
    <tbody>
    {% for j in rows %}
    <tr data-job-row="{{ j.id }}" data-state="{{ j.state }}">
      <td class="main" data-l="Job">{{ j.label }}<span class="sub" data-job-step="{{ j.id }}">{{ j.step }}</span></td>
      <td class="small nowrap" data-l="Server">{% if j.slug %}<a href="/s/{{ j.slug }}/">{{ j.server }}</a>{% else %}<span class="muted">All servers</span>{% endif %}</td>
      <td class="nowrap" data-l="Progress">{% if j.total %}<progress class="job-bar" data-job="{{ j.id }}" value="{{ j.done }}" max="{{ j.total }}" aria-label="Progress of this job"></progress>
        <span class="small muted" data-job-count="{{ j.id }}">{{ j.done }} of {{ j.total }}</span>{% else %}<span class="muted">No steps</span>{% endif %}</td>
      <td data-l="State"><span class="chip{{ tones.get(j.state, '') }}" data-job-state="{{ j.id }}">{{ words.get(j.state, j.state) }}</span><span class="sub" data-job-msg="{{ j.id }}">{{ j.message }}</span></td>
      {% if staff %}<td class="small" data-l="Started by">{{ j.by_user or 'Sentinel' }}</td>{% endif %}
      <td class="r end small nowrap" data-l="Started">{{ j.started_at[:16] | replace('T', ' ') }} UTC</td>
    </tr>
    {% endfor %}
    </tbody>
  </table></div>
  {% endif %}
  </section>
</div>
{% endblock %}
```

- [ ] **Step 5: The reload without JavaScript (one added line in `sentinel/templates/base.html`).** Directly
  before the line `</head>` (near line 16) add the line:

```html
  {% if reload_every %}<noscript><meta http-equiv="refresh" content="{{ reload_every }}"></noscript>{% endif %}
```

  (Inside `<noscript>`, so a browser with JavaScript is not reloaded: there `live.js` moves the bars.)

- [ ] **Step 6: The menu entry (three added lines in `sentinel/menu.py`).**

  1. After the line that starts with `READY.add("traffic")` (near line 39) add:

     ```python
     READY.add("jobs")                    # next6-06: the Jobs page
     ```

  2. After the line `                "/software": "software", "/muted": "muted"}` (the end of `_HOME_ACTIVE`,
     near line 57) add:

     ```python
     _HOME_ACTIVE["/jobs"] = "jobs"
     ```

  3. Inside `def home_menu`, between the line
     `                                 Item("software", "Where do we run…", "/software", "search"),` and the line
     `                                 Item("muted", "Accepted & muted", "/muted", "accepted")]),` add (33 spaces
     of indent, like its neighbours):

     ```python
                                      Item("jobs", "Jobs", "/jobs", "activity"),
     ```

- [ ] **Step 7: The guard list and the seed.**

  1. In `tests/test_links_crawl.py`, inside the dict `ROUTE_ALLOW`, after the line
     `    "/live": "the live stream (server-sent events), opened by live.js",` add:

     ```python
         "/jobs.json": "asked by live.js when the live stream is not available",
     ```

  2. In `tests/seed_rich.py`, inside `def seed_rich`, after the line that starts with `    _seed_traffic(c)` add:

     ```python
         _seed_jobs(c)                                 # next6-06: one finished job, so /jobs has a row to crawl
     ```

     and append at the end of the file (two empty lines before it):

     ```python
     def _seed_jobs(c) -> None:
         from sentinel import jobs
         jobs.finish(c, jobs.start(c, "exposure", 1, total=3, by_user="mm", step="checking the open ports"), True,
                     "2 of 2 sites checked.")
     ```

- [ ] **Step 8: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `5 passed`.

Run: `.venv/bin/python -m pytest tests/test_style.py tests/test_v2_menu.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails.

- [ ] **Step 9: Commit.**

```bash
git add sentinel/routes/jobs.py sentinel/templates/jobs.html sentinel/templates/base.html sentinel/menu.py tests/test_links_crawl.py tests/seed_rich.py tests/test_jobs_page.py
git commit -m "feat(jobs): the Jobs page with real progress, /jobs.json, the menu entry"
```

---

### Task 10: "Running now" strip in the base layout

The strip is drawn by the server, on every signed-in page, from `jobs.strip` (Task 3). It shows when the user sees
at least one unfinished job: the chip says "Running now" for a running job and "Waiting" for a queued one (Task 3
picks the newest running job, else the newest queued one). The bar uses the same `<progress class="job-bar"
data-job>` and the same `data-job-*` hooks as `/jobs`, so `live.js` (Task 11) moves both with one code path. A job
that starts after the page loaded shows on the next page; the strip is not built in the browser.

**Files:**
- Modify: `sentinel/web.py` (2 added lines)
- Modify: `sentinel/templates/base.html` (added lines only, inside `<main class="content">`)
- Test: `tests/test_jobs_page.py` (append)

**Interfaces:**
- Consumes: `jobs.strip(conn, user) -> dict | None` (`{"n": int, "job": <one dict of jobs.visible>}`) and
  `jobs.safe(fn, *args, **kw)` (Tasks 2–3); the macro `ic(name, cls='')` of `sentinel/templates/_m2.html`; the
  fixtures `ja`, `seed(c)` of `tests/test_jobs_page.py` (Task 9).
- Produces: template context value `running_now` (the dict of `jobs.strip`, or `None`), set by `render()` for every
  signed-in page; markup `<section class="run-now" data-running aria-label="Unfinished jobs">`; the CSS classes
  `run-now` and `job-bar` get their rules in Task 11.

- [ ] **Step 1: Write the failing tests.** Append at the end of `tests/test_jobs_page.py`:

```python


# ---------------------------------------------------------------- the "Running now" strip (Task 10)

STRIP = "data-running"


def test_running_strip_only_with_an_unfinished_job(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert STRIP not in mm.get("/").text                                  # no job: no strip
    jid = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")
    jobs.advance(c, jid, done=1)
    html = mm.get("/").text
    assert STRIP in html and "<span>Running now</span>" in html and "checking the sites" in html
    assert f'<progress class="job-bar" data-job="{jid}" value="1" max="4"' in html and "1 of 4" in html
    assert STRIP in mm.get("/s/redwood-staging/").text                      # a server page has it too
    assert STRIP not in as_user(app, "out").get("/").text                 # a user of another server
    jobs.finish(c, jid, True, "4 of 4 sites checked.")
    assert STRIP not in mm.get("/").text                                  # finished: gone


def test_running_strip_waiting_and_more(ja):
    app, c = ja
    seed(c)                                       # a: running on server 1, b: queued on server 1, d: queued on server 2
    mm = as_user(app, "mm").get("/").text
    assert "<span>Running now</span>" in mm and ">1 more</a>" in mm      # mm sees a and b
    out = as_user(app, "out").get("/").text
    assert "<span>Waiting</span>" in out and "<span>Running now</span>" not in out
    assert not re.search(r">\d+ more</a>", out)                           # out sees only d


def test_running_strip_escapes_and_survives_a_jobs_error(ja, monkeypatch):
    app, c = ja
    jobs.start(c, "exposure", 1, total=1, by_user="mm", step="<script>alert(1)</script>")
    html = as_user(app, "mm").get("/").text
    assert STRIP in html and "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html

    def boom(*a, **kw):
        raise RuntimeError("no such table: jobs")
    monkeypatch.setattr(jobs, "strip", boom)
    r = as_user(app, "mm").get("/")
    assert r.status_code == 200 and STRIP not in r.text                  # jobs.safe swallowed it
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: FAIL in `test_running_strip_only_with_an_unfinished_job` on the line
`assert STRIP in html and "<span>Running now</span>" in html ...` (`AssertionError`); the 5 tests of Task 9 pass.

- [ ] **Step 3: Give `render()` the strip (two added lines in `sentinel/web.py`).**

  1. After the line `from . import links` (near line 60 at commit `bb48e76`) add the line:

     ```python
     from . import jobs  # next6-06: the "Running now" strip of render()
     ```

  2. Inside `def render` (inside `create_app`, near line 558), after the line
     `                ctx.setdefault("viewer", links.viewer(c, user))` (16 spaces of indent, near line 586) add the
     line (16 spaces of indent):

     ```python
                     ctx.setdefault("running_now", jobs.safe(jobs.strip, c, user))  # next6-06: None for most users
     ```

  (It sits inside the `try` that only runs for a signed-in user. On the `NoServer` path `running_now` is not set; the
  template reads an undefined name as false. `jobs.strip` costs one indexed query when nothing runs.)

- [ ] **Step 4: Draw the strip (added lines in `sentinel/templates/base.html`).** Inside `<main class="content">`,
  directly after the line `    {% if shell.denied %}<div class="note bad">{{ shell.denied }}</div>{% endif %}`
  (near line 109) add exactly these lines:

```html
    {% if running_now %}{% set rj = running_now.job %}
    <section class="run-now" data-running aria-label="Unfinished jobs">
      <span class="chip{{ ' info' if rj.state == 'running' else '' }}">{{ ic('activity', 's') }}<span>{{ 'Running now' if rj.state == 'running' else 'Waiting' }}</span></span>
      <a href="/jobs">{{ rj.label }}</a>{% if rj.server %}<span class="sub">{{ rj.server }}</span>{% endif %}
      <span class="sub" data-job-step="{{ rj.id }}">{{ rj.step }}</span>
      {% if rj.total %}<progress class="job-bar" data-job="{{ rj.id }}" value="{{ rj.done }}" max="{{ rj.total }}" aria-label="Progress of this job"></progress>
      <span class="small muted" data-job-count="{{ rj.id }}">{{ rj.done }} of {{ rj.total }}</span>{% endif %}
      <span class="sub" data-job-msg="{{ rj.id }}">{{ rj.message }}</span>
      {% if running_now.n > 1 %}<a href="/jobs">{{ running_now.n - 1 }} more</a>{% endif %}
    </section>
    {% endif %}
```

  No `data-job-state` in the strip: its chip holds an icon, and `live.js` would replace the whole chip text. No
  `data-job-row` either: the tests of Task 9 count rows by that attribute.

- [ ] **Step 5: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `8 passed`.

Run: `.venv/bin/python -m pytest tests/test_style.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails (the strip has no inline style or script, and `activity` is in the sprite).

- [ ] **Step 6: Commit.**

```bash
git add sentinel/web.py sentinel/templates/base.html tests/test_jobs_page.py
git commit -m "feat(jobs): the Running now strip on every signed-in page"
```

---

### Task 11: `sentinel/static/v2/live.js` and its CSS

There is no browser in the test suite. The repo tests its other scripts by reading the file as text
(`tests/test_logs_tab.py` `test_logs_script_is_csp_safe`, `tests/test_project_routes.py` reads `APP_JS`) and its
CSS by checking that a rule exists (`tests/test_style.py`). This task does the same; Task 14 watches it in a real
browser.

The toast: `sentinel/static/v2/app.js` lines 16–24 define `function toast(text)` inside its IIFE, so no other file
can call it, and this plan does not edit `app.js`. `live.js` reuses the same element (`<div class="toast"
id="toast" role="status">`, `sentinel/templates/base.html` near line 126) and the same `.show` class
(`sentinel/static/v2/app.css` lines 439–440): the look and the motion of the toast are the existing ones.

**Files:**
- Create: `sentinel/static/v2/live.js`
- Modify: `sentinel/templates/base.html` (one added line in `<head>`)
- Modify: `sentinel/static/v2/app.css` (added lines at the end)
- Test: `tests/test_live_js.py` (create)

**Interfaces:**
- Consumes: the wire format of `GET /live` (Tasks 7–8): `event: job` with one dict of `jobs.visible`,
  `event: alerts` with `{"new": n}` (n counts from 0 for each new stream), `retry: 5000`; `401` signed out, `503`
  over a cap. `GET /jobs.json` → `{"jobs": [...]}` (Task 9; asked WITHOUT `since`, because `since` keeps only new
  ids and the bars of older jobs would stop). The hooks of Task 9 and Task 10: `progress[data-job]`,
  `[data-job-count]`, `[data-job-step]`, `[data-job-state]`, `[data-job-msg]` (value: the job id),
  `[data-jobs-page]` with `data-last`; `#toast` and its class `show`.
- Produces: `sentinel/static/v2/live.js` (constants `MAX_ERRORS = 3`, `POLL_MS = 5000`, `TOAST_MS = 6000`); CSS
  rules `.run-now`, `@keyframes run-in`, `progress.job-bar`.

- [ ] **Step 1: Write the failing tests.** Create `tests/test_live_js.py` with exactly this content:

```python
"""live.js and its CSS. There is no browser in the tests: check that the files say what they must, as
tests/test_logs_tab.py does for logs.js and tests/test_style.py does for app.css."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.roles_fixture import as_user, roles_app

V2 = Path(__file__).parent.parent / "sentinel" / "static" / "v2"
JS = (V2 / "live.js").read_text()
CSS = (V2 / "app.css").read_text()
TAG = '<script src="/static/v2/live.js?v='


def test_live_js_is_csp_safe():
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
        assert bad not in JS, bad
    assert "'use strict'" in JS and "textContent" in JS


def test_live_js_opens_the_stream_and_falls_back_to_polling():
    assert "new EventSource('/live')" in JS and "EventSource.CLOSED" in JS
    for name in ("'open'", "'job'", "'alerts'", "'error'"):
        assert f"addEventListener({name}" in JS, name
    assert "MAX_ERRORS = 3" in JS and "POLL_MS = 5000" in JS and "setInterval(poll, POLL_MS)" in JS
    assert "fetch('/jobs.json'" in JS and "credentials: 'same-origin'" in JS and "es.close()" in JS
    assert "/jobs.json?since" not in JS                          # since keeps only new ids: the bars would stop


def test_live_js_moves_the_bars_and_reuses_the_toast():
    for hook in ("'data-job'", "'data-job-count'", "'data-job-step'", "'data-job-state'", "'data-job-msg'",
                 "[data-jobs-page]", "data-last"):
        assert hook in JS, hook
    assert "getElementById('toast')" in JS and "classList.add('show')" in JS and "TOAST_MS = 6000" in JS


def test_live_js_is_loaded_on_signed_in_pages_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert TAG in as_user(app, "mm").get("/").text
    anon = TestClient(app)
    assert TAG not in anon.get("/login").text
    assert anon.get("/static/v2/live.js").status_code == 200


def test_bar_and_strip_css_move_only_opacity_and_transform():
    assert re.search(r"progress\.job-bar\s*{[^}]*appearance: none", CSS)
    assert "progress.job-bar::-webkit-progress-value" in CSS and "progress.job-bar::-moz-progress-bar" in CSS
    m = re.search(r"@keyframes run-in\s*{(.*?)}\s*}", CSS, re.S)
    assert m and set(re.findall(r"([a-z-]+)\s*:", m.group(1))) == {"opacity", "transform"}
    assert re.search(r"\.run-now\s*{[^}]*animation: run-in", CSS)
    assert not re.search(r"(?:job-bar|run-now)[^{]*{[^}]*transition", CSS)     # no width or colour animation
    assert re.search(r"@media \(prefers-reduced-motion: reduce\) {\s*\*\s*{[^}]*animation: none !important;", CSS)
```

- [ ] **Step 2: Run them and see them fail.**

Run: `.venv/bin/python -m pytest tests/test_live_js.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: an error while collecting, `FileNotFoundError: ... sentinel/static/v2/live.js`.

- [ ] **Step 3: Create the script.** Create `sentinel/static/v2/live.js` with exactly this content:

```javascript
/* Sentinel UI v2: the live stream (next6 plan 06). No framework, CSP-safe (no inline code, no eval, text only).
   One EventSource on /live per signed-in page: `job` events move the bars and their texts, `alerts` events show
   the toast. After MAX_ERRORS errors in a row the stream is closed and /jobs.json is asked every POLL_MS instead
   (only on a page that has a bar). Hooks: progress[data-job], [data-job-count], [data-job-step],
   [data-job-state], [data-job-msg] (value: the job id), [data-jobs-page] with data-last, #toast (base.html). */
(function () {
  'use strict';
  var MAX_ERRORS = 3;           // errors in a row before the stream is given up
  var POLL_MS = 5000;           // then /jobs.json every 5 s; also the wait before a refused stream is opened again
  var TOAST_MS = 6000;          // an alert is read, not glanced at: longer than the 2.2 s of app.js
  var WORDS = {queued: 'Waiting', running: 'Running', done: 'Done', failed: 'Failed'};   // as jobs.html
  var TONES = {queued: '', running: ' info', done: ' good', failed: ' bad'};
  var es = null, errors = 0, alerts = 0, poller = null, toastTimer;

  var $$ = function (sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); };
  var parse = function (s) { try { return JSON.parse(s); } catch (e) { return null; } };

  function toast(text) {        // the toast of app.js (private there): the same #toast element and .show class
    var t = document.getElementById('toast');
    if (!t) return;
    t.textContent = text;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, TOAST_MS);
  }

  function show(j) {            // one job of jobs.visible: an `event: job` or one row of /jobs.json
    var id = parseInt(j && j.id, 10);
    if (!(id > 0)) return;
    var done = parseInt(j.done, 10) || 0, total = parseInt(j.total, 10) || 0;
    var at = function (hook) { return $$('[' + hook + '="' + id + '"]'); };
    at('data-job').forEach(function (p) { if (total > 0) { p.max = total; p.value = Math.min(done, total); } });
    at('data-job-count').forEach(function (el) { el.textContent = done + ' of ' + total; });
    at('data-job-step').forEach(function (el) { el.textContent = String(j.step || ''); });
    at('data-job-msg').forEach(function (el) { el.textContent = String(j.message || ''); });
    at('data-job-state').forEach(function (el) {
      el.textContent = WORDS[j.state] || String(j.state || '');
      el.className = 'chip' + (TONES[j.state] || '');
    });
    var page = document.querySelector('[data-jobs-page]');
    if (page && id > (parseInt(page.getAttribute('data-last'), 10) || 0)) {
      page.setAttribute('data-last', String(id));
      location.reload();        // a new job on /jobs: the server draws its row
    }
  }

  function poll() {
    fetch('/jobs.json', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.jobs) d.jobs.slice().reverse().forEach(show); })   // oldest first
      .catch(function () { /* offline, or signed out (the login page is not JSON): the next round asks again */ });
  }

  function fallBack() {         // the stream failed MAX_ERRORS times in a row: stop it, poll if there is a bar
    if (es) { es.close(); es = null; }
    if (poller === null && document.querySelector('[data-job], [data-jobs-page]')) {
      poll();
      poller = setInterval(poll, POLL_MS);
    }
  }

  function open() {
    es = new EventSource('/live');
    es.addEventListener('open', function () { errors = 0; alerts = 0; });   // a new stream counts alerts from 0
    es.addEventListener('job', function (e) { show(parse(e.data)); });
    es.addEventListener('alerts', function (e) {
      var d = parse(e.data), n = d ? parseInt(d['new'], 10) || 0 : 0;
      if (n <= alerts) return;
      toast(n - alerts === 1 ? '1 new alert. Open the bell to see it.' : (n - alerts) + ' new alerts. Open the bell to see them.');
      alerts = n;
    });
    es.addEventListener('error', function () {
      errors += 1;
      if (errors >= MAX_ERRORS) { fallBack(); return; }
      if (es && es.readyState === EventSource.CLOSED) {   // 401 or 503: the browser does not try again by itself
        es.close();
        es = null;
        setTimeout(open, POLL_MS);
      }
    });
  }

  if (!window.EventSource) { fallBack(); return; }
  open();
})();
```

  Why it behaves like this: the stream ends by itself every 10 minutes; the browser reconnects after `retry: 5000`
  and the `open` event resets the error count, so only a stream that fails 3 times in a row is given up. A `401` or
  a `503` closes an `EventSource` for good, so the script opens a new one after 5 s and counts it as an error.

- [ ] **Step 4: Load it on every signed-in page (one added line in `sentinel/templates/base.html`).** In `<head>`,
  directly after the line `  {% endfor %}` that closes the loop
  `  {% for f in (js or []) %}<script src="/static/v2/{{ f }}.js?v={{ asset_v }}" defer></script>` (near line 15;
  Task 9 put the `<noscript>` line below it, before `</head>`; the new line goes above that one) add:

```html
  {% if user and user.session_token and shell.space %}<script src="/static/v2/live.js?v={{ asset_v }}" defer></script>{% endif %}
```

  (The same test as the app shell at line 18, so the script and `#toast` are on the same pages. A page without
  JavaScript gets nothing from it: the strip and `/jobs` are drawn by the server.)

- [ ] **Step 5: The CSS (added lines at the end of `sentinel/static/v2/app.css`).** After the last line of the file
  (at commit `bb48e76` the `}` that closes the last `@media` block, near line 807; when plan 04 ran, the last line
  of its block), add one empty line and then:

```css
/* ---- the "Running now" strip and the job bars (next6 plan 06) ---- */
.run-now { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; margin: 0 0 18px; padding: 10px 14px; border: 1px solid var(--line2); border-radius: var(--radius); background: var(--panel); font-size: 13px; animation: run-in .2s ease-out; }
.run-now .sub { color: var(--muted); }
@keyframes run-in { from { opacity: 0; transform: translateY(-4px); } }
progress.job-bar { appearance: none; -webkit-appearance: none; width: 140px; height: 6px; border: 0; border-radius: 3px; background: var(--line2); color: var(--link); vertical-align: middle; overflow: hidden; }
progress.job-bar::-webkit-progress-bar { background: var(--line2); border-radius: 3px; }
progress.job-bar::-webkit-progress-value { background: var(--link); border-radius: 3px; }
progress.job-bar::-moz-progress-bar { background: var(--link); border-radius: 3px; }
@media (max-width: 860px) { .run-now { margin-bottom: 14px; } progress.job-bar { width: 100%; } }
```

  The only motion is the strip fading in (opacity and transform). The bar jumps to its new value: animating its
  width would move layout. The rule `@media (prefers-reduced-motion: reduce) { * { ... animation: none
  !important; } }` (near line 497) already turns the fade off; do not add a second one.

- [ ] **Step 6: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_live_js.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `5 passed`.

Run: `.venv/bin/python -m pytest tests/test_style.py tests/test_jobs_page.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails.

Run: `git diff --stat bb48e76 -- sentinel/static/v2/app.js`
Expected: no output (`app.js` is not changed).

- [ ] **Step 7: Commit.**

```bash
git add sentinel/static/v2/live.js sentinel/templates/base.html sentinel/static/v2/app.css tests/test_live_js.py
git commit -m "feat(jobs): live.js moves the bars, shows the alert toast, falls back to polling"
```

---

### Task 12: README lines

`README.md` is a shared file: ADDED lines only (design R11).

**Files:**
- Modify: `README.md` (section `## Probe 2.0 and the project pages`, subsection `### What Sentinel shows now`) — two
  added bullets
- Test: `tests/test_jobs_page.py` (append)

**Interfaces:**
- Consumes: `section(path: Path, head: str) -> str` and `MAIN_HEAD` of `tests/test_docs_2_0.py`.
- Produces: nothing for other tasks.

- [ ] **Step 1: Write the failing test.** Append at the end of `tests/test_jobs_page.py`:

```python


# ---------------------------------------------------------------- README (Task 12)

def test_readme_names_the_jobs_page_and_the_stream():
    from pathlib import Path
    from tests.test_docs_2_0 import MAIN_HEAD, section
    sec = " ".join(section(Path(__file__).resolve().parent.parent / "README.md", MAIN_HEAD).split())
    for words in ("on the page `/jobs`", "Jobs are kept for 14 days.", 'a "Running now" strip',
                  "`GET /live` (server-sent events)", "asks `/jobs.json` every 5 seconds",
                  "Without JavaScript `/jobs` reloads itself every 5 seconds"):
        assert words in sec, words
```

- [ ] **Step 2: Run it and see it fail.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py::test_readme_names_the_jobs_page_and_the_stream -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: `AssertionError: on the page `/jobs``.

- [ ] **Step 3: The text.** In `README.md`, directly after the line ``  (`/s/<slug>/settings/probe`).`` (near line 262
  at commit `bb48e76`; it ends the last bullet of `### What Sentinel shows now`, the one that starts with
  `- The probe's version, its parts,`; the line is in the file once) add exactly these lines:

```markdown
- Long work shows its real progress on the page `/jobs` (home menu, Jobs): the exposure check, a rescan asked from
  Sentinel and an approved action, each with a bar, its step and its result. Staff of a server see its jobs; any
  other user sees only the jobs he started. Jobs are kept for 14 days.
- While a job you can see is unfinished, every page shows a "Running now" strip on top. One stream,
  `GET /live` (server-sent events), moves the bars and shows a toast for new alerts; when it fails 3 times in a
  row, the page asks `/jobs.json` every 5 seconds instead. Without JavaScript `/jobs` reloads itself every 5
  seconds while a job is unfinished.
```

- [ ] **Step 4: Run the tests.**

Run: `.venv/bin/python -m pytest tests/test_jobs_page.py tests/test_docs_2_0.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
Expected: every test passes, none fails (`tests/test_jobs_page.py`: 9 tests).

- [ ] **Step 5: Commit.**

```bash
git add README.md tests/test_jobs_page.py
git commit -m "readme: the Jobs page, the Running now strip and the live stream (next6 plan 06)"
```

---

### Task 13: Guard tests

Cross-cutting tests that read the pages, the schema and the files this plan changed. Run each line, read the
report, fix the cause.

**Files:**
- Modify: only what a failing guard test names, inside the files this plan already changed
- Test: the files listed in Step 1

**Interfaces:**
- Consumes: everything Tasks 1–12 produced.
- Produces: nothing new.

- [ ] **Step 1: Run the guard files, one command per line** (none of them is the whole suite):

```
.venv/bin/python -m pytest tests/test_live_stream.py tests/test_jobs.py tests/test_jobs_writers.py tests/test_livestream.py tests/test_jobs_page.py tests/test_live_js.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_style.py tests/test_v2_menu.py tests/test_seed_rich.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_exposure.py tests/test_rescan.py tests/test_actions_server.py tests/test_remote_actions.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_roles_core.py tests/test_intel_schema.py tests/test_live_db.py tests/test_reads.py tests/test_db_concurrency.py tests/test_servers_db.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_logs_tab.py tests/test_project_routes.py tests/test_docs_2_0.py tests/test_ui1b.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
.venv/bin/python -m pytest tests/test_links_crawl.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log
```

  Expected: line 1 `53 passed` (7 + 11 + 12 + 9 + 9 + 5); every other line: all pass. `tests/test_links_crawl.py`
  takes a few minutes.

  Then the files that must not change. `BEFORE` is the commit just before Task 1 of this plan (on branch `next6`
  plans 01–05 may have run first, so `bb48e76` is not the right base):

  Run: `BEFORE=$(git log --format=%H -n 1 --fixed-strings --grep='feat(jobs): spike, GET /live streams through every middleware')^; git diff --stat $BEFORE -- sentinel/static/v2/app.js sentinel/live.py probe requirements.txt`
  Expected: no output.

  Run: `BEFORE=$(git log --format=%H -n 1 --fixed-strings --grep='feat(jobs): spike, GET /live streams through every middleware')^; git diff $BEFORE -- sentinel/db.py sentinel/web.py sentinel/watch.py sentinel/menu.py tests/seed_rich.py tests/test_links_crawl.py README.md sentinel/templates/base.html sentinel/static/v2/app.css | grep -c '^-[^-]'`
  Expected: `0` (shared files: added lines only).

- [ ] **Step 2: Fix what they report.** The causes this plan can produce, and the fix of each:

| Report | Cause | Fix |
|---|---|---|
| `tests/test_style.py` `test_templates_have_no_inline_code` | a `style="…"`, an inline `<script>` or an `on…=` attribute typed into `jobs.html` or `base.html` | remove it; the look comes from `.run-now` and `progress.job-bar` (Task 11), the behaviour from `live.js` |
| `tests/test_style.py` `test_every_icon_used_is_in_the_sprite` | an icon name other than `activity` | use `activity` (`i-activity` is in `sentinel/static/v2/icons.svg`); do not add an icon |
| a schema test compares the exact set of tables or indexes | the new table `jobs` and its indexes `jobs_state`, `jobs_ref` | add the names to that test's fixed list (an added line); never drop `migrate_jobs` |
| `tests/test_links_crawl.py`: a route is not reached | `/live` or `/jobs.json` lost its `ROUTE_ALLOW` line, or `/jobs` is not in the home menu | restore the lines of Task 1 Step 4 and Task 9 Steps 6–7 |
| `tests/test_links_crawl.py`: `/jobs` answers 500 | a seeded job row the template cannot draw | check `_seed_jobs` in `tests/seed_rich.py` against Task 9 Step 7 |
| a page test counts `<progress>`, `<section>` or `<a href="/jobs">` on a page while a job is unfinished | the strip of Task 10 | make the test skip the element with `data-running`; do not move the strip |
| a test of the exposure run, a rescan or an action fails on a call count or a mocked connection | the `jobs.safe(...)` lines of Tasks 4–6 open no connection of their own; a mock that counts `execute` calls sees more | count only the statements the test is about; the job lines stay |
| the `git diff … grep -c '^-[^-]'` line is not `0` | a line of a shared file was changed instead of added | restore it (`git diff bb48e76 -- <file>`) and add the new line next to it |

  A failure that is not in this table and is in a file this plan did not change: run the same test on the commit
  before Task 1 (`git worktree add /tmp/before <commit before Task 1>` and run it there). When it fails there too
  it is not caused by this plan: write it in the task report and leave it.

- [ ] **Step 3: Run the lines of Step 1 again.** Expected: the same results as Step 1 says.

- [ ] **Step 4: Commit** (only when Step 2 changed a file).

```bash
git add -A sentinel tests README.md
git commit -m "feat(jobs): guard tests green"
```

---

### Task 14: MANUAL (Alix): watch the bar move on staging

The tests prove the stream is not buffered by the app's own middlewares (Task 1) and that `live.js` says what it
must (Task 11). They cannot prove that nginx in front of staging passes the stream through, or that a real browser
moves the bar. The repo has no browser tests; for a scripted look use the `browser` skill (playwright-cli). An
executor does NOT do this task and does not wait for it; Task 13 runs without it.

**Files:** none.

- [ ] **Step 1.** Deploy branch `next6` to staging the usual way
  (`/var/www/utils/sentinel/deploy/deploy.sh`). Sign in as the owner. Expected: no strip on any page, no error in
  the browser console.
- [ ] **Step 2.** Open DevTools, Network. Load any page. Expected: one request `/live`, type `eventsource`, status
  `200`, header `Content-Type: text/event-stream`, still pending. In its EventStream tab nothing yet (no job).
- [ ] **Step 3.** Open `/s/redwood-staging/host/exposure` and click "Run now" (pick a server with several sites, so
  the run lasts more than a few seconds). Go to the Overview of the server. Expected: the "Running now" strip under
  the header, "Exposure check", the step, a bar and "N of M". The bar moves about every 2 seconds, one site at a
  time, not all at once at the end (all at once = nginx buffers the stream: check that `X-Accel-Buffering: no`
  reaches the browser).
- [ ] **Step 4.** Open `/jobs` in a second tab while the run goes. Expected: the row of the run moves like the
  strip. When it ends: the state chip turns "Done" and the message shows ("N of M sites checked.") without a reload.
- [ ] **Step 5.** Open 4 tabs of Sentinel. Expected: the 4th `/live` request answers `503`; that tab retries after
  5 s, then after 3 refusals asks `/jobs.json` every 5 s (Network shows it) and its bar still moves. Close two tabs
  and reload the 4th: it is back on `/live`.
- [ ] **Step 6.** A new alert while a page is open (for example the next probe report raises an event). Expected:
  the toast at the bottom, "1 new alert. Open the bell to see it.", gone after about 6 s.
- [ ] **Step 7.** DevTools, Rendering, "Emulate CSS prefers-reduced-motion: reduce", then start a run again.
  Expected: the strip appears without the fade. Turn JavaScript off and open `/jobs` during a run. Expected: the
  page reloads every 5 s and stops reloading when the run ends.
- [ ] **Step 8.** Anything that looks wrong: write it down with the page address and what the Network tab shows.
  A buffered stream is fixed in the nginx config of staging (`proxy_buffering off;` for `location /live`), not in
  the app. A look problem is fixed in the block `/* ---- the "Running now" strip and the job bars (next6 plan 06)
  ---- */` of `sentinel/static/v2/app.css`; the HTML and the hooks stay, the tests of Tasks 10 and 11 must still
  pass.

---

## Self-review

Run on the finished plan.

**Design item → task.**

| Design item | Task |
|---|---|
| §7 table `jobs` (exact columns), `CREATE TABLE IF NOT EXISTS`, no foreign key | 2 |
| §7 `start`, `advance`, `finish`; every writer call wrapped (`jobs.safe`) | 2; 4 (`test_a_jobs_error_never_stops_the_exposure_run`) |
| §7 `visible(conn, user, since_id=0, limit=50)`, who sees a job | 3 (`test_visible_by_role`, `test_by_user_only_for_staff`) |
| §7 `sweep`: running with no update for 30 min → failed "Stopped without an answer."; rows older than 14 days deleted | 3 |
| §7 writer (a) the exposure run, `total` = sites, `done` per site | 4 |
| §7 writer (b) a rescan: asked → picked up by the probe → results imported | 5 |
| §7 writer (c) an approved action: approved → sent to the server → done / failed | 6 |
| §7 the AI text stream is not in this version; the AI note keeps its polling | Global Constraints (`app.js` not edited; Task 11 Step 6, Task 13 Step 1 check it) |
| §7 page `/jobs` (global) | 9 (`test_jobs_page_by_role`, `test_jobs_is_a_global_page_in_the_home_menu`) |
| §7 "Running now" strip in the base layout | 10 (`test_running_strip_only_with_an_unfinished_job`, `test_running_strip_waiting_and_more`) |
| §7 `<progress value max>`, no inline style | 9, 10 (the exact `<progress …>` string), 13 (`tests/test_style.py`) |
| §7 without JS `/jobs` refreshes every 5 s only while something runs | 9 (`test_jobs_page_progress_and_reload`) |
| §7 `GET /live`: `text/event-stream`, `Cache-Control`, `X-Accel-Buffering: no`, passes the middlewares | 1 (`test_live_first_bytes_arrive_before_the_end`), 8 |
| §7 every 2 s one threadpool query; `event: job`, `event: alerts`, `: ping` every 15 s, `retry: 5000` | 7 |
| §7 ends by itself after 10 minutes and when the client goes away | 7, 8 (`test_live_stream_ends_by_itself`, `test_closed_stream_frees_its_slot`) |
| §7 at most 3 streams per user, 60 in total, else `503` | 7, 8 (`test_caps_answer_503`) |
| §7 login session checked when the stream opens | 1, 7, 8 |
| §7 `live.js`: `EventSource`, updates `<progress data-job>` and its text | 11 (`test_live_js_opens_the_stream_and_falls_back_to_polling`, `test_live_js_moves_the_bars_and_reuses_the_toast`) |
| §7 `live.js` shows the existing toast for new alerts | 11 (`test_live_js_moves_the_bars_and_reuses_the_toast`) |
| §7 after 3 errors in a row: stop, poll `/jobs.json` every 5 s | 11; 14 Step 5 |
| §7 motion only on opacity/transform, off under `prefers-reduced-motion` | 11 (`test_bar_and_strip_css_move_only_opacity_and_transform`); 14 Step 7 |
| §7 one uvicorn process; SQLite only in the threadpool | 7 |
| §8 plan 06 produces `jobs.*`, `/live`, `/jobs` | 2, 3, 8, 9 |
| R3 no inline script or style, JS only under `sentinel/static/v2/` | 9, 10, 11, 13 |
| R4 every page works without JS | 9 (`<noscript>` refresh), 10 (strip drawn by the server) |
| R10 English, short plain sentences | every template text and README line |
| R11 shared files get added lines only | 1, 2, 3, 9, 10, 12; checked in 13 Step 1 |

**Placeholder words.** Searched the file for "TBD", "TODO", "handle edge cases", "similar to task", "add tests as
needed", "as above" and the abbreviation of "et cetera": none in a task.

**Names, the same in every task.** Module functions `jobs.start`, `jobs.advance`, `jobs.finish`, `jobs.find`,
`jobs.advance_ref`, `jobs.finish_ref`, `jobs.safe`, `jobs.visible`, `jobs.strip`, `jobs.sweep`; `livestream.stream`,
`livestream.acquire`, `livestream.release`; routes `/live`, `/jobs`, `/jobs.json` (always `{"jobs": [...]}`, the dicts
of `jobs.visible`); template values `rows`, `staff`, `reload_every`, `running_now`; hooks `data-jobs-page`,
`data-last`, `data-job-row`, `data-job`, `data-job-count`, `data-job-step`, `data-job-state`, `data-job-msg`,
`data-running`; CSS `job-bar`, `run-now`, `run-in`; JS constants `MAX_ERRORS`, `POLL_MS`, `TOAST_MS`; test files
`tests/test_live_stream.py`, `tests/test_jobs.py`, `tests/test_jobs_writers.py`, `tests/test_livestream.py`,
`tests/test_jobs_page.py` (fixture `ja`, helpers `seed`, `shown`), `tests/test_live_js.py`.

**Review Focus.** Every test it names exists in a task: `test_a_jobs_error_never_stops_the_exposure_run` (4),
`test_visible_by_role` (3), `test_jobs_page_by_role` (9), `test_live_first_bytes_arrive_before_the_end` (1),
`test_live_stream_ends_by_itself`, `test_closed_stream_frees_its_slot`, `test_caps_answer_503` (8),
`test_hostile_text_is_escaped`, `test_jobs_json_bad_since` (9).

**Where this plan differs from the design, and why.**
- `Cache-Control` is `no-store`, not `no-cache`: `security_headers` in `sentinel/web.py` sets it on every answer and
  this plan does not change that function. Both stop caching (Task 1).
- The strip shows for an unfinished job, queued or running, not only a running one: a rescan waits for the probe
  for minutes, and the user who asked should see it. The chip says "Waiting" for a queued job (Task 10).
- The toast of `app.js` is a private function (`sentinel/static/v2/app.js` lines 16–24, inside its IIFE) and this
  plan does not edit `app.js`. `live.js` reuses the same `#toast` element and `.show` class, with its own 6 s timer
  instead of 2.2 s (Task 11).
- The polling asks `/jobs.json` without `since`: `since` keeps only new ids, so the bars of older jobs would stop.
  It runs only on a page with a bar or on `/jobs`, and it brings no alert toast (`/jobs.json` has no alert count).
- A job that starts after a page loaded shows in the strip on the next page, not at once; on `/jobs` a new job id
  reloads the page. Building the strip in the browser would duplicate the template.
- The bar value is not animated: animating a width moves layout, and the design allows only opacity and transform.
  The only motion is the strip's fade in. The existing global rule of `app.css` (`prefers-reduced-motion`) turns it
  off.
- `live.js` uses `fetch`, like `app.js`; the header's Tech Stack says so.

<!-- progress: complete -->
