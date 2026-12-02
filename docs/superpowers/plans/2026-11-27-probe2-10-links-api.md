# Probe 2.0 — Links, API tokens and fix orders (plan 10) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an AI coding agent on Alix's laptop fill in who owns each project, its repository, its Jira project,
its environment and its twin on another server (owner approves every value), and let it turn a project's fix plan into
a pull request whose URL comes back to Sentinel — all through a small token API that can do nothing else.

**Architecture:** Owner-made API tokens (`sa_…`, sha256 stored) live in `sentinel/apitokens.py` and are accepted only
by the routes of `sentinel/routes/api.py` under `/api/v1/`; that module never reads the session cookie and the session
routes never read the `Authorization` header. Link data (`project_links`, `link_suggestions`) is handled by
`sentinel/projectlinks.py`; fix orders (`fix_orders`) by `sentinel/fixorders.py`. The owner's review pages and the
"Order a fix PR" button live in a separate session module `sentinel/routes/linkadmin.py`. Two runbooks tell the laptop
agent exactly which calls to make; Sentinel itself never gets a repository credential (D12).

**Tech Stack:** Python 3.12, FastAPI, Jinja2, SQLite, pytest, stdlib `secrets`/`hashlib`/`hmac`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` §2 (D12), §3, §8.1, §8.3, §9.2, §10, §15, §16 row 10,
§17. Rulings: `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` (S10, S11, S14 — this file wins over the spec).
Fact sheets: `.superpowers/sdd/2026-11-27-probe2/recon-server.md` §1, §2, §5, §10(h); `recon-ui.md` §2, §5.5, §7.6;
`check-server.md` B5. Repo HEAD at planning time: `3efb823`.

### Consumes from earlier plans

| Name | Defining plan | Design section |
|---|---|---|
| `sentinel.links` Jinja global `L`: `L.project(slug, key, tab="")`, `L.server(slug)`; `viewer` in every template (`viewer.staff`) | 02 | §9.1 |
| `sentinel.projecthub.Hub(conn, settings, user, srv, snap, area, project=None, links=None, cache={})` (mutable dataclass) | 02 | §9.2 |
| `sentinel.routes.project.hub_for(request, key, user, conn, srv) -> Hub`, tab templates `project/overview.html` and `project/fix.html` (block `tab`), tab context `hub, a, key, tab, tabs, slug` | 02 | §9.2 |
| `_otp.html`: `{% from "_otp.html" import otp with context %}`, macro `otp(id="", big=false)` | 02 | §9.2 |
| `tests/seed_rich.py` `rich_app(tmp_path, **kw)`, `seed_rich(c, s)`, `ROLES`; `tests/test_links_crawl.py` `crawl(tc, start=("/",), cap=CAP)`, `ROUTE_ALLOW: dict[str, str]`, `KNOWN` | 02 | §9.1 |
| Table `projects(server_id, key, name, path, kind, facts, …, gone_at)` (`facts` JSON with `git` = `{"remote", "authors", …}` and `sites`); table `project_git(server_id, key, at, branch, head, remote, dirty, behind)` | 03 | §8.1 |
| Column `servers.env TEXT NOT NULL DEFAULT ''` (made by plan 03 `db.migrate_project_model`) | 03 | §8.1 |
| `projectmeta.RE_PKEY` (`^[a-z0-9._-]{1,80}$`) | 03 | §8.2 |

Plan 07 reads `project_links.env` only after `_has_table(conn, "project_links")`; plan 08 reads `servers.env`. Plan 03
already adds `servers.env`; this plan adds it again through `_add_column` (a no-op when present), so plan 10 also works
on a database where plan 03's migration has not run. `project_links` is created only here.

### Produces for later plans

| Name | Exact form | Used by |
|---|---|---|
| Tables | `project_links`, `link_suggestions`, `api_tokens`, `fix_orders` (DDL of §8.1, verbatim) in `db.LINK_TABLES`; `db.migrate_links_api(conn)` | 07 (`project_links.env`), 11 |
| `sentinel.apitokens` | `PREFIX`, `SCOPES`, `create`, `lookup`, `revoke`, `listing`, `rate_ok` (Task 2) | 11 |
| `sentinel.projectlinks` | `get(conn, server_id, key) -> dict \| None`, `normalise_remote(url) -> str`, `FIELDS`, `ENVS`, `AUTO = 0` | 07, 11 |
| `sentinel.fixorders` | `latest(conn, server_id, key)`, `STATES`, `LIVE`, `sync(conn) -> int` | 11 |
| `Hub.fix_order` | dict `{"order": Row \| None, "may": bool, "repo": bool}` set by `hub_for` (new field `fix_order: object = None` of `projecthub.Hub`) | 11 |
| `access.can(..., "fix_order", project=key)` | permission `fix_order` in `access.PERMS` | 11 |
| API | `GET /api/v1/token`, `GET /api/v1/links/todo`, `POST /api/v1/links/suggest`, `GET /api/v1/fix-orders`, `POST /api/v1/fix-orders/{oid}` | runbooks, 11 |
| Pages | `/admin/links`, `/admin/tokens`, `/admin/fix-orders`, `POST /project/{key}/fix-order` | 11 |
| Runbooks | `docs/runbooks/monthly-links-agent.md`, `docs/runbooks/fix-orders-agent.md` | 11 (README) |

## Global Constraints

- Run the whole suite with `.venv/bin/python -m pytest -q -p no:cacheprovider` from `/home/alix/web/sentinel`. It is
  green at the end of every task, before the commit. One commit per task, message `feat(links-api): <what>`. Do not
  push, do not deploy. `PROBE_VERSION` stays `1.9.0`; this plan changes no probe file, so a 1.9 probe keeps uploading.
- CSP `script-src 'self'; style-src 'self'`: no inline `<script>`, no `style="…"`, no `on*=` (`tests/test_style.py`).
  Pages work without JavaScript. Icons only from `sentinel/static/v2/icons.svg` (`link`, `key`, `git`, `fix`, `check`,
  `x`, `external`, `copy`, `trash` exist). No new Python dependency (`requirements.txt` unchanged), no JS library.
- Every form POST carries `csrf` and calls `h.check_csrf`. Every state change writes one `audit` row
  (`db.audit(conn, username, ip, action, detail="", server_id=None)`).
- API tokens: format `sa_` + 43 URL-safe characters (`secrets.token_urlsafe(32)`), only the sha256 hex is stored;
  scopes `links`, `fix`; expiry 1–400 days, default 90; header `Authorization: Bearer sa_…`; accepted only under
  `/api/v1/`, never by a session, CSRF or TOTP route; 60 requests per minute per token; every API write writes an
  audit row by `api:<token name>`. The token value appears exactly once, on the page right after creation: never in a
  log line, an audit row, the database, a later page or an error message.
- Tokens are made, listed and revoked only by the owner (`auth.is_superadmin(user)`) on `/admin/tokens` with a fresh
  2FA code (the 5-minute step-up window does not count). A token works only while its user is still the owner.
- Tables: `CREATE TABLE IF NOT EXISTS`, every table has `server_id` (except `api_tokens`, which holds no server data),
  no foreign keys, new columns only via `db._add_column`. Archived servers keep their rows; watcher steps skip them.
- Permissions (§10): `/admin/links`, `/admin/tokens`, `/admin/fix-orders` owner only. "Order a fix PR": owner yes,
  manager yes, developer for assigned projects, viewer no.
- Client rule (S14): a non-staff viewer (`viewer.staff` false) never sees `project_links.owner`, a pair link or
  `updated_by`. Repository and Jira links are shown to everyone who may open the project.
- Bundle-style distrust for API input: every value is type-, length- and pattern-checked before it is stored; a bad
  item is reported back and never stored.
- English UI text, short plain sentences. Shared files get added lines only: `sentinel/db.py`, `sentinel/web.py`,
  `sentinel/watch.py`, `sentinel/menu.py`, `sentinel/auth.py`, `sentinel/access.py`, `sentinel/projecthub.py`,
  `sentinel/routes/project.py`,
  `sentinel/templates/project/overview.html`, `sentinel/templates/project/fix.html`, `tests/seed_rich.py`,
  `tests/test_links_crawl.py`. Anchor edits to names; line numbers are hints "near line N at 3efb823".
- When a helper named here does not match the file (renamed, different return), keep the assertions and adapt the
  call. Never weaken an assertion.

## Review Focus

- A token sent to a session route (`POST /actions/propose`, `GET /s/<slug>/…`, `/admin/tokens`) is ignored: the
  request is treated as anonymous (303 to `/login`, 401, 403 or 404), never 200 and never a state change (Task 3
  `test_token_never_opens_session_routes`).
- A suggestion with hostile values (`javascript:` URL, `<script>` in owner, 10 000-char notes, pair pointing to an
  unknown or archived project, wrong types, 501 items) stores nothing bad and says why per item (Task 6
  `test_suggest_hostile`).
- A `pr_url` on another host than the repository (`https://evil.example/…`, `http://github.com/…`,
  `https://user@github.com/…`) is refused (Task 15 `test_report_pr_url_rules`).
- A non-staff viewer of a project with links sees the repository and Jira links but no owner, pair or `updated_by`,
  and a viewer of `alpha` sees nothing of `beta` (Task 12 `test_overview_links_by_role`, Task 20
  `test_links_scope_leaks`).
- The 61st request in a minute gets 429 and does not touch the database; a revoked or expired token gets 401 at once
  (Task 3 `test_rate_limit`, `test_refused_tokens`).

---

## Task list

1. Tables `project_links`, `link_suggestions`, `api_tokens`, `fix_orders`
2. `sentinel/apitokens.py` — make, find, revoke, rate-limit tokens
3. `sentinel/routes/api.py` — token check and `GET /api/v1/token`
4. `sentinel/projectlinks.py` — read, check, normalise
5. `GET /api/v1/links/todo`
6. `POST /api/v1/links/suggest`
7. Automatic pair candidates and the watcher step
8. `/admin/links` — review, approve, reject; server environments
9. `/admin/tokens` — create with fresh 2FA, show once, revoke
10. Admin menu, seed and crawler
11. `Hub.links` and `Hub.fix_order` in `hub_for`; `sentinel/fixorders.py` states and who may order
12. Project Overview: links box (staff-only parts)
13. `sentinel/fixorders.py` — items from the fix plan, `create`
14. "Order a fix PR" on the Fix tab
15. `GET /api/v1/fix-orders` and `POST /api/v1/fix-orders/{oid}`
16. `fixorders.sync` watcher step
17. `/admin/fix-orders`
18. Runbook `docs/runbooks/monthly-links-agent.md`
19. Runbook `docs/runbooks/fix-orders-agent.md`
20. Close-out: scope leaks, crawler, whole suite

---

### Task 1: Tables `project_links`, `link_suggestions`, `api_tokens`, `fix_orders`

**Files:**
- Modify: `sentinel/db.py` (add lines: `LINK_TABLES` and `TABLES += LINK_TABLES` after the `TABLES = ...` statement,
  near line 387 at 3efb823, after any `TABLES +=` line of earlier plans; `migrate_links_api` next to the other
  `migrate_*` functions; one call line at the end of the `migrate_*` calls in `_setup`)
- Create: `tests/links_fixture.py`
- Test: `tests/test_links_db.py`

**Interfaces:**
- Produces:
  - `db.LINK_TABLES` — the four statements of design §8.1, verbatim, plus three indexes:

```sql
CREATE TABLE IF NOT EXISTS project_links (server_id INTEGER NOT NULL, project_key TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', repo_url TEXT NOT NULL DEFAULT '', jira_key TEXT NOT NULL DEFAULT '', pair_server_id INTEGER, pair_key TEXT NOT NULL DEFAULT '', env TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '', updated_at TEXT, PRIMARY KEY (server_id, project_key));
CREATE TABLE IF NOT EXISTS link_suggestions (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, project_key TEXT NOT NULL, field TEXT NOT NULL, value TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '', token_id INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at TEXT);
CREATE TABLE IF NOT EXISTS api_tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, user_id INTEGER NOT NULL, scopes TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, expires_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS fix_orders (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, project_key TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', items TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, branch TEXT NOT NULL DEFAULT '', pr_url TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS link_suggestions_open ON link_suggestions(state, server_id, project_key);
CREATE INDEX IF NOT EXISTS fix_orders_project ON fix_orders(server_id, project_key, state);
CREATE INDEX IF NOT EXISTS fix_orders_state ON fix_orders(state);
```

  - `db.migrate_links_api(conn) -> None` — `_add_column(conn, "servers", "env", "TEXT NOT NULL DEFAULT ''")`
    (a no-op when plan 03 already added it); idempotent.
  - `tests/links_fixture.py`:
    - `put_project(c, sid: int, key: str, name: str = "", path: str = "", remote: str = "", authors=(), sites=()) -> None`
      — `INSERT OR REPLACE INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen)` with
      `name or key`, `path or f"/var/www/docker/{key}"`, kind `"magento2"`, `facts = json.dumps({"git": {"remote":
      remote, "authors": list(authors)}, "sites": list(sites)})`, both dates `db.now()`; commits.
    - `links_db(tmp_path) -> (settings, conn)` — `make_roles_db(tmp_path)`, then `put_project` for `(1, "alpha",
      remote="git@github.com:redwood/alpha-shop.git", authors=["Ana Secret-Author"], sites=["alpha.example.com"])`,
      `(1, "beta", remote="https://github.com/redwood/beta.git", authors=["Bob Beta-Author"])`, `(2, "gamma",
      remote="ssh://git@github.com/redwood/alpha-shop.git")`.
    - `links_app(tmp_path) -> (app, settings, conn)` — `links_db` then `create_app(s)` (clear `insights._cache` and
      `hostaudit._cache` first, as `roles_app` does).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_links_db.py
from sentinel import db
from tests.links_fixture import links_db

COLS = {"project_links": ["server_id", "project_key", "owner", "repo_url", "jira_key", "pair_server_id", "pair_key",
                          "env", "notes", "updated_by", "updated_at"],
        "link_suggestions": ["id", "server_id", "project_key", "field", "value", "evidence", "token_id", "state",
                             "created_at", "decided_by", "decided_at"],
        "api_tokens": ["id", "name", "token_hash", "user_id", "scopes", "created_at", "last_used_at", "expires_at",
                       "revoked_at"],
        "fix_orders": ["id", "server_id", "project_key", "state", "items", "created_by", "created_at", "branch",
                       "pr_url", "note", "updated_at"]}


def test_link_tables_and_env(tmp_path):
    s, c = links_db(tmp_path)
    for table, cols in COLS.items():
        assert [r[1] for r in c.execute(f"PRAGMA table_info({table})")] == cols
    assert "env" in [r[1] for r in c.execute("PRAGMA table_info(servers)")]
    db.migrate_links_api(c)
    db.migrate_links_api(c)                                    # idempotent
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == ""
    assert c.execute("SELECT COUNT(*) FROM projects").fetchone()[0] >= 3


def test_no_foreign_keys(tmp_path):
    s, c = links_db(tmp_path)
    for table in COLS:
        assert c.execute(f"PRAGMA foreign_key_list({table})").fetchall() == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_db.py`
Expected: FAIL (`ModuleNotFoundError: No module named 'tests.links_fixture'` or `no such table: project_links`)

- [ ] **Step 3: Add `LINK_TABLES`, `migrate_links_api` and the call in `_setup`; write `tests/links_fixture.py`**

- [ ] **Step 4: Run test to verify it passes, then the whole suite**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_db.py && .venv/bin/python -m pytest -q -p no:cacheprovider`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/db.py tests/links_fixture.py tests/test_links_db.py
git commit -m "feat(links-api): project_links, link_suggestions, api_tokens and fix_orders tables"
```

---

### Task 2: `sentinel/apitokens.py` — make, find, revoke, rate-limit tokens

**Files:**
- Create: `sentinel/apitokens.py`
- Test: `tests/test_apitokens.py`

**Interfaces:**
- Consumes: `db.now()`, table `api_tokens` (Task 1), `auth.is_superadmin(user)`.
- Produces:

```python
PREFIX = "sa_"
SCOPES = ("links", "fix")
DEFAULT_DAYS, MAX_DAYS = 90, 400
RATE, WINDOW = 60, 60.0                      # requests per token per WINDOW seconds
RE_TOKEN = re.compile(r"^sa_[A-Za-z0-9_-]{43}$")
RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")

def hash_of(token: str) -> str                                   # sha256 hex of the whole "sa_…" string
def create(conn, user_id: int, name: str, scopes, days: int) -> tuple[int, str]   # (id, token); commits
def lookup(conn, token: str) -> tuple[sqlite3.Row | None, str]   # (token row, reason) reason in REASONS
def revoke(conn, token_id: int) -> bool                          # True when it was live; commits
def listing(conn) -> list[dict]                                  # newest first, never "token_hash"
def touch(conn, token_id: int) -> None                           # last_used_at = now; commits
def rate_ok(key: str, now: float | None = None) -> bool          # key = hash_of(token): no database read
def has_scope(row, scope: str) -> bool
REASONS = ("ok", "format", "unknown", "expired", "revoked", "not owner")
```

  - `create`: `name` stripped, must match `RE_NAME` and be unique among live tokens (`ValueError("Name is in use.")`);
    `scopes` a non-empty subset of `SCOPES` (`ValueError("Pick at least one scope.")`), stored sorted, comma-joined;
    `days` int in 1..`MAX_DAYS` (`ValueError("Expiry is 1 to 400 days.")`); `expires_at` = now + days, ISO UTC
    seconds (same format as `db.now()`); token = `PREFIX + secrets.token_urlsafe(32)`. It does not audit (the route
    does) and never logs.
  - `lookup`: when `RE_TOKEN` fails → `(None, "format")` without a query; else `SELECT * FROM api_tokens WHERE
    token_hash = ?` with `hash_of(token)`, then `hmac.compare_digest(row["token_hash"], hash_of(token))` (constant
    time); no row → `"unknown"`; `revoked_at` set → `"revoked"`; `expires_at <= db.now()` → `"expired"`; the user row
    (`SELECT * FROM users WHERE id = ?`) missing or `not auth.is_superadmin(user)` → `"not owner"`; else `(row, "ok")`.
    Only `"ok"` returns the row.
  - `listing` keys: `id, name, scopes (list[str]), created_at, last_used_at, expires_at, revoked_at, live (bool),
    username`.
  - `rate_ok`: module dict `_hits: dict[str, collections.deque[float]]` under `threading.Lock` `_lock`; drops stamps
    older than `now - WINDOW`; returns False when `RATE` stamps remain (the refused call adds none), else appends and
    returns True. `now` defaults to `time.monotonic()`.
  - `touch` updates only when `last_used_at` is NULL or older than 60 s (one write a minute, not one per call).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_apitokens.py
import pytest

from sentinel import apitokens, db
from tests.links_fixture import links_db
from tests.roles_fixture import user


def owner_id(c):
    return user(c, "own")["id"]


def test_create_and_lookup(tmp_path):
    s, c = links_db(tmp_path)
    tid, tok = apitokens.create(c, owner_id(c), "laptop agent", ["links", "fix"], 90)
    assert apitokens.RE_TOKEN.match(tok) and len(tok) == 46
    row = c.execute("SELECT * FROM api_tokens WHERE id = ?", (tid,)).fetchone()
    assert row["token_hash"] == apitokens.hash_of(tok) and tok not in tuple(row)
    assert row["scopes"] == "fix,links"
    got, why = apitokens.lookup(c, tok)
    assert why == "ok" and got["id"] == tid
    assert apitokens.has_scope(got, "links") and not apitokens.has_scope(got, "admin")


@pytest.mark.parametrize("name,scopes,days,msg", [
    ("", ["links"], 90, "Name"), ("<b>", ["links"], 90, "Name"), ("x" * 41, ["links"], 90, "Name"),
    ("ok", [], 90, "scope"), ("ok", ["admin"], 90, "scope"), ("ok", ["links"], 0, "400"),
    ("ok", ["links"], 401, "400")])
def test_create_refuses(tmp_path, name, scopes, days, msg):
    s, c = links_db(tmp_path)
    with pytest.raises(ValueError, match=msg):
        apitokens.create(c, owner_id(c), name, scopes, days)
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 0


def test_refusal_reasons(tmp_path):
    s, c = links_db(tmp_path)
    assert apitokens.lookup(c, "sp_" + "a" * 43) == (None, "format")         # a probe token is never a user token
    assert apitokens.lookup(c, "sa_" + "a" * 43) == (None, "unknown")
    a, tok_a = apitokens.create(c, owner_id(c), "a", ["links"], 1)
    c.execute("UPDATE api_tokens SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (a,))
    assert apitokens.lookup(c, tok_a) == (None, "expired")
    b, tok_b = apitokens.create(c, owner_id(c), "b", ["links"], 1)
    assert apitokens.revoke(c, b) and not apitokens.revoke(c, b)
    assert apitokens.lookup(c, tok_b) == (None, "revoked")
    d, tok_d = apitokens.create(c, user(c, "mm")["id"], "d", ["links"], 1)    # made for a non-owner by hand
    assert apitokens.lookup(c, tok_d) == (None, "not owner")


def test_listing_hides_hash(tmp_path):
    s, c = links_db(tmp_path)
    apitokens.create(c, owner_id(c), "one", ["fix"], 5)
    rows = apitokens.listing(c)
    assert rows[0]["name"] == "one" and rows[0]["live"] and rows[0]["username"] == "own"
    assert "token_hash" not in rows[0]


def test_rate_ok():
    apitokens._hits.clear()
    assert all(apitokens.rate_ok("k7", now=100.0 + i * 0.1) for i in range(60))
    assert not apitokens.rate_ok("k7", now=106.5)
    assert apitokens.rate_ok("k8", now=106.5)                                 # per token
    assert apitokens.rate_ok("k7", now=160.5)                                 # the window moved on
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_apitokens.py`
Expected: FAIL with `ImportError: cannot import name 'apitokens'`

- [ ] **Step 3: Implement `sentinel/apitokens.py` with the signatures and rules above**

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_apitokens.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/apitokens.py tests/test_apitokens.py
git commit -m "feat(links-api): API tokens - create, lookup, revoke, rate limit"
```

---

### Task 3: `sentinel/routes/api.py` — token check and `GET /api/v1/token`

The one place where a user token is read. It never touches `request.session`, and no session route reads the
`Authorization` header, so the two can never stand in for each other.

**Files:**
- Create: `sentinel/routes/api.py`
- Modify: `sentinel/web.py` (add lines: `from .routes import api as api_routes` next to
  `from .routes import report as report_routes`; `api_routes.register(app, h)   # /api/v1: user API tokens (plan 10)`
  right after `log_routes.register(app, h)`, near line 1996 at 3efb823)
- Test: `tests/test_api_auth.py`

**Interfaces:**
- Consumes: Task 2 (`apitokens.hash_of`, `rate_ok`, `lookup`, `has_scope`, `touch`), `h.db`, `h.client_ip`,
  `db.kv_get`, `db.kv_set`, `db.audit`.
- Produces (module `sentinel/routes/api.py`):

```python
ERR_TOKEN = "Unknown, expired or revoked API token."
ERR_SCOPE = "This token may not use '{scope}'."
ERR_RATE = "Too many requests: 60 per minute per token."
ERR_PATH = "Not found."

class ApiError(Exception):
    def __init__(self, status: int, error: str, headers: dict | None = None): ...

def bearer(request: Request) -> str                      # the token after "Bearer " (scheme case-insensitive), or ""
def guard(request: Request, conn, scope: str) -> sqlite3.Row   # the token row, or raises ApiError
def actor(tok) -> str                                    # f"api:{tok['name']}"
def read_json(request: Request, max_bytes: int = 1 << 20) -> object   # async; ApiError(400, "Body is not JSON.") / (413, "Body too large.")
def register(app: FastAPI, h) -> None
```

  - `guard` order: (1) `request.scope.get("root_path")` non-empty (a `/s/<slug>/` prefix) → `ApiError(404, ERR_PATH)`;
    (2) `t = bearer(request)`; `t == ""` → 401; (3) `apitokens.rate_ok(apitokens.hash_of(t))` False →
    `ApiError(429, ERR_RATE, {"Retry-After": "60"})` (no database read); (4) `apitokens.lookup` not `"ok"` → 401
    `ERR_TOKEN`, plus at most one audit row per IP per hour: `kv` key `api_401:<ip>` holds the hour
    (`db.now()[:13]`); when it differs, `db.audit(conn, "-", ip, "api token refused", reason)` — `reason` is one of
    `apitokens.REASONS`, never the token; (5) `not apitokens.has_scope(row, scope)` → 403 `ERR_SCOPE`;
    (6) `apitokens.touch(conn, row["id"])`, return row. Every 401 carries `WWW-Authenticate: Bearer`.
  - `register` adds `@app.exception_handler(ApiError)` → `JSONResponse({"error": e.error}, status_code=e.status,
    headers=e.headers)` and the route `GET /api/v1/token` (any scope: `guard` is called with `scope=""`, and
    `has_scope(row, "")` is True) → `{"name", "scopes": [...], "expires_at", "user"}` (`user` = the username).
  - Route handlers are sync sqlite: wrap the body in `run_in_threadpool` the way the probe upload route does.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_api_auth.py
import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import as_user, user


def mk(c, scopes=("links", "fix"), name="agent"):
    return apitokens.create(c, user(c, "own")["id"], name, list(scopes), 90)


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_token_endpoint(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    r = TestClient(app).get("/api/v1/token", headers=H(tok))
    assert r.status_code == 200 and r.json() == {"name": "agent", "scopes": ["fix", "links"],
                                                 "expires_at": r.json()["expires_at"], "user": "own"}
    assert TestClient(app).get("/api/v1/token", headers={"Authorization": f"bearer {tok}"}).status_code == 200


def test_refused_tokens(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    probe_token = "sp_" + "b" * 43                                 # a probe token is never a user token
    tc = TestClient(app)
    for hdr in ({}, {"Authorization": "Basic abc"}, H(probe_token), H("sa_" + "c" * 43), H(tok + "x")):
        r = tc.get("/api/v1/token", headers=hdr)
        assert r.status_code == 401 and r.json() == {"error": "Unknown, expired or revoked API token."}
        assert r.headers["www-authenticate"] == "Bearer"
    apitokens.revoke(c, tid)
    assert tc.get("/api/v1/token", headers=H(tok)).status_code == 401
    audits = c.execute("SELECT detail FROM audit WHERE action = 'api token refused'").fetchall()
    assert len(audits) == 1                                        # one row per IP per hour
    assert all(tok not in (r[0] or "") for r in c.execute("SELECT detail FROM audit"))


def test_scope_is_checked(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c, scopes=("fix",))
    r = TestClient(app).get("/api/v1/links/todo", headers=H(tok))   # route of Task 5; 404 until then is a FAIL
    assert r.status_code == 403 and r.json() == {"error": "This token may not use 'links'."}


def test_rate_limit(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    tc = TestClient(app)
    assert all(tc.get("/api/v1/token", headers=H(tok)).status_code == 200 for _ in range(60))
    r = tc.get("/api/v1/token", headers=H(tok))
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert r.json() == {"error": "Too many requests: 60 per minute per token."}


def test_token_never_opens_session_routes(tmp_path):
    app, s, c = links_app(tmp_path)
    apitokens._hits.clear()
    tid, tok = mk(c)
    tc = TestClient(app, follow_redirects=False)
    n_actions = c.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
    r = tc.post("/actions/propose", headers=H(tok), data={"kind": "restart", "target": "alpha-php"})
    assert r.status_code in (303, 400, 401, 403) and r.status_code != 200
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == n_actions
    for path in ("/s/redwood-staging/", "/s/redwood-staging/project/alpha", "/admin/tokens", "/admin/links", "/"):
        r = tc.get(path, headers=H(tok))
        assert r.status_code in (303, 401, 403, 404), path
    assert tc.get("/s/redwood-staging/api/v1/token", headers=H(tok)).status_code == 404


def test_session_never_opens_api(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert tc.get("/api/v1/token").status_code == 401
```

  `test_scope_is_checked` passes only after Task 5; mark it `@pytest.mark.xfail(strict=True, reason="route in
  Task 5")` in this task and remove the mark in Task 5. When the `actions` table has another name, use the table
  the `/actions/propose` handler inserts into.

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_auth.py`
Expected: FAIL (`/api/v1/token` returns 404 / `ImportError` on `sentinel.routes.api`)

- [ ] **Step 3: Implement `sentinel/routes/api.py` and the two `sentinel/web.py` lines**

- [ ] **Step 4: Run test to verify it passes, then the whole suite**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_auth.py && .venv/bin/python -m pytest -q -p no:cacheprovider`
Expected: all passed, `test_scope_is_checked` reported as xfailed

- [ ] **Step 5: Commit**

```bash
git add sentinel/routes/api.py sentinel/web.py tests/test_api_auth.py
git commit -m "feat(links-api): /api/v1 token check (bearer only, scope, 60/min) and GET /api/v1/token"
```

---

### Task 4: `sentinel/projectlinks.py` — read, check, normalise

**Files:**
- Create: `sentinel/projectlinks.py`
- Test: `tests/test_projectlinks.py`

**Interfaces:**
- Consumes: tables `projects` (plan 03), `project_git` (plan 03), `project_links` (Task 1), `servers.archived_at`.
- Produces:

```python
FIELDS = ("owner", "repo_url", "jira_key", "pair", "env", "notes")
ENVS = ("production", "staging", "dev")
AUTO = 0                                   # link_suggestions.token_id of a suggestion made by Sentinel itself
OWNER_MAX, NOTES_MAX, EVIDENCE_MAX, MAX_SUGGESTIONS = 80, 500, 300, 500
RE_REPO = re.compile(r"^https://[a-z0-9.-]+/[A-Za-z0-9._/-]{1,200}$")
RE_JIRA = re.compile(r"^[A-Z][A-Z0-9]{1,9}$")
RE_PAIR = re.compile(r"^([a-z0-9][a-z0-9-]{1,39})/([a-z0-9._-]{1,80})$")
JIRA_DEFAULT = "https://example.atlassian.net"

def jira_base() -> str                         # os.environ.get("SENTINEL_JIRA_URL", JIRA_DEFAULT).rstrip("/")
def clean_text(v) -> str                       # str only (else ""); control chars removed; runs of spaces -> one; stripped
def normalise_remote(url) -> str               # "host/path" lower case, no user, port, ".git" or trailing "/"; "" when not a remote
def pair_target(conn, value: str) -> tuple[int, str] | None   # "<slug>/<key>" of a live project on a non-archived server
def check(conn, field: str, value) -> tuple[str, str]         # (clean value, error); error "" when fine
def projects_all(conn) -> list[sqlite3.Row]    # live projects of non-archived servers, + column "slug"; by slug, key
def facts_of(row) -> dict                      # json.loads(row["facts"]) or {} on any error / non-dict
def remote_of(conn, row) -> str                # normalise_remote(facts git remote) or of the newest project_git.remote
def current(conn, server_id: int, key: str) -> dict[str, str]  # every FIELDS key; pair as "<slug>/<key>"
def get(conn, server_id: int, key: str) -> dict | None         # row + "pair", "pair_slug", "jira_url"; None when no row
```

  - `check` rules (design §15, exact): `owner` ≤ `OWNER_MAX` chars after `clean_text`, not empty, no `<` or `>`;
    `repo_url` matches `RE_REPO`; `jira_key` matches `RE_JIRA`; `pair` matches `RE_PAIR` and `pair_target` finds it;
    `env` in `ENVS`; `notes` ≤ `NOTES_MAX` after `clean_text`; any other field → `"Unknown field."`; a non-str value →
    `"Value must be text."`. Error texts: `"Owner is 1 to 80 characters, no < or >."`, `"Repository must be an
    https URL like https://github.com/team/repo."`, `"Jira key is 2 to 10 capitals or digits, like SLV2."`,
    `"Pair must be <server>/<project> of a known project."`, `"Environment is production, staging or dev."`,
    `"Notes are at most 500 characters."`. Values are checked, never cut.
  - `normalise_remote` accepts `user@host:path` (scp form), and `ssh://`, `https://`, `http://`, `git://` URLs
    (`urllib.parse.urlsplit`; `hostname` drops user, password and port). Any other form, an empty host or an empty
    path → `""`. The result never holds a password.
  - `get(...)["jira_url"]` = `f"{jira_base()}/browse/{jira_key}"` when `jira_key`, else `""`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_projectlinks.py
import pytest

from sentinel import projectlinks as pl
from tests.links_fixture import links_db

N = "github.com/redwood/alpha-shop"


@pytest.mark.parametrize("raw,want", [
    ("git@github.com:Redwood/Alpha-Shop.git", N), ("ssh://git@github.com:22/redwood/alpha-shop.git", N),
    ("https://alix:s3cret@github.com/redwood/alpha-shop/", N), ("http://github.com/redwood/alpha-shop", N),
    ("", ""), ("not a url", ""), ("file:///srv/x.git", ""), ("https://github.com/", ""), (None, ""), (5, "")])
def test_normalise_remote(raw, want):
    assert pl.normalise_remote(raw) == want
    assert "s3cret" not in pl.normalise_remote(raw)


@pytest.mark.parametrize("field,value,ok", [
    ("owner", "Ana Pop", True), ("owner", "x" * 81, False), ("owner", "<script>", False), ("owner", "", False),
    ("repo_url", "https://github.com/redwood/alpha", True), ("repo_url", "javascript:alert(1)", False),
    ("repo_url", "http://github.com/redwood/alpha", False), ("repo_url", "https://github.com/x", False),
    ("repo_url", "https://github.com/" + "a" * 201, False), ("repo_url", "https://h/a b", False),
    ("jira_key", "SLV2", True), ("jira_key", "slv2", False), ("jira_key", "S", False), ("jira_key", "ABCDEFGHIJK", False),
    ("pair", "meridian/gamma", True), ("pair", "meridian/nope", False), ("pair", "../gamma", False),
    ("env", "staging", True), ("env", "prod", False), ("notes", "n" * 500, True), ("notes", "n" * 501, False),
    ("color", "red", False), ("owner", 7, False), ("notes", ["x"], False)])
def test_check(tmp_path, field, value, ok):
    s, c = links_db(tmp_path)
    clean, err = pl.check(c, field, value)
    assert (err == "") is ok
    if ok:
        assert clean == value


def test_pair_target_skips_archived_and_gone(tmp_path):
    s, c = links_db(tmp_path)
    assert pl.pair_target(c, "meridian/gamma") == (2, "gamma")
    c.execute("UPDATE projects SET gone_at = '2026-01-01T00:00:00+00:00' WHERE key = 'gamma'")
    assert pl.pair_target(c, "meridian/gamma") is None
    c.execute("UPDATE projects SET gone_at = NULL WHERE key = 'gamma'")
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    assert pl.pair_target(c, "meridian/gamma") is None
    assert [r["key"] for r in pl.projects_all(c)] == ["alpha", "beta"]


def test_get_and_current(tmp_path, monkeypatch):
    s, c = links_db(tmp_path)
    assert pl.get(c, 1, "alpha") is None
    assert pl.current(c, 1, "alpha") == {f: "" for f in pl.FIELDS}
    c.execute("INSERT INTO project_links(server_id, project_key, jira_key, pair_server_id, pair_key, env)"
              " VALUES(1, 'alpha', 'SLV2', 2, 'gamma', 'staging')")
    monkeypatch.setenv("SENTINEL_JIRA_URL", "https://jira.example/")
    g = pl.get(c, 1, "alpha")
    assert g["pair"] == "meridian/gamma" and g["pair_slug"] == "meridian" and g["jira_url"] == "https://jira.example/browse/SLV2"
    assert pl.current(c, 1, "alpha")["pair"] == "meridian/gamma"
    assert pl.remote_of(c, pl.projects_all(c)[0]) == N


def test_facts_of_is_safe(tmp_path):
    assert pl.facts_of({"facts": "{bad"}) == {} and pl.facts_of({"facts": "[1]"}) == {}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectlinks.py`
Expected: FAIL with `ImportError: cannot import name 'projectlinks'`

- [ ] **Step 3: Implement `sentinel/projectlinks.py` with the signatures and rules above**

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectlinks.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectlinks.py tests/test_projectlinks.py
git commit -m "feat(links-api): projectlinks - field checks, remote normalising, current links"
```

---

### Task 5: `GET /api/v1/links/todo`

**Files:**
- Modify: `sentinel/projectlinks.py` (add `todo`, `pending_values`), `sentinel/routes/api.py` (add the route),
  `tests/test_api_auth.py` (remove the `xfail` mark of `test_scope_is_checked`)
- Test: `tests/test_api_links.py`

**Interfaces:**
- Consumes: Task 3 `guard(request, conn, "links")`, Task 4.
- Produces:

```python
def pending_values(conn, server_id: int, key: str) -> dict[str, set[str]]   # field -> values in state 'pending'
def todo(conn, include_all: bool = False) -> dict
```

  - `todo` returns exactly (design §15):
    `{"generated_at": db.now(), "projects": [{"server", "project", "name", "path", "kind", "git_remote", "sites",
    "known": {owner, repo_url, jira_key, pair, env, notes}, "missing": [...], "hints": {"authors": [...],
    "pair_candidates": [{"server", "project", "why"}]}}]}`.
  - One entry per row of `projects_all(conn)`. `git_remote` = `remote_of(conn, row)` (normalised: host/path, never a
    user or password). `sites` = the str items of `facts["sites"]`, first 50. `known` = `current(...)`.
    `missing` = the fields of `("owner", "repo_url", "jira_key", "pair", "env")`, in that order, whose known value
    is `""` and that have no pending suggestion. `authors` = the str items (or the `"name"` str of dict items) of
    `facts["git"]["authors"]`, first 20. `pair_candidates` = every other row of `projects_all` on another server with
    the same non-empty `git_remote`, `why = f"same git remote {git_remote}"`.
  - A project with an empty `missing` is left out unless `include_all`.
  - Route `GET /api/v1/links/todo` (query `all=1` → `include_all=True`) returns `todo(conn, include_all)`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_api_links.py
from fastapi.testclient import TestClient

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import user


def tok(c, scopes=("links",)):
    apitokens._hits.clear()
    return {"Authorization": "Bearer " + apitokens.create(c, user(c, "own")["id"], "agent", list(scopes), 90)[1]}


def test_todo_shape(tmp_path):
    app, s, c = links_app(tmp_path)
    r = TestClient(app).get("/api/v1/links/todo", headers=tok(c))
    assert r.status_code == 200
    d = r.json()
    assert set(d) == {"generated_at", "projects"}
    by = {(p["server"], p["project"]): p for p in d["projects"]}
    a = by[("redwood-staging", "alpha")]
    assert set(a) == {"server", "project", "name", "path", "kind", "git_remote", "sites", "known", "missing", "hints"}
    assert a["git_remote"] == "github.com/redwood/alpha-shop" and a["sites"] == ["alpha.example.com"]
    assert a["missing"] == ["owner", "repo_url", "jira_key", "pair", "env"]
    assert a["hints"] == {"authors": ["Ana Secret-Author"], "pair_candidates": [
        {"server": "meridian", "project": "gamma", "why": "same git remote github.com/redwood/alpha-shop"}]}
    assert by[("redwood-staging", "beta")]["hints"]["pair_candidates"] == []


def test_todo_leaves_out_complete_and_archived(tmp_path):
    app, s, c = links_app(tmp_path)
    c.execute("INSERT INTO project_links(server_id, project_key, owner, repo_url, jira_key, pair_server_id, pair_key, env)"
              " VALUES(1, 'beta', 'Bob', 'https://github.com/redwood/beta', 'BET', 2, 'gamma', 'production')")
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    h = tok(c)
    keys = [p["project"] for p in TestClient(app).get("/api/v1/links/todo", headers=h).json()["projects"]]
    assert keys == ["alpha"]
    keys = [p["project"] for p in TestClient(app).get("/api/v1/links/todo?all=1", headers=h).json()["projects"]]
    assert keys == ["alpha", "beta"]


def test_todo_needs_links_scope(tmp_path):
    app, s, c = links_app(tmp_path)
    assert TestClient(app).get("/api/v1/links/todo", headers=tok(c, ("fix",))).status_code == 403
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_links.py`
Expected: FAIL (`/api/v1/links/todo` returns 404)

- [ ] **Step 3: Implement `pending_values`, `todo` and the route; remove the `xfail` mark in `tests/test_api_auth.py`**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_links.py tests/test_api_auth.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectlinks.py sentinel/routes/api.py tests/test_api_links.py tests/test_api_auth.py
git commit -m "feat(links-api): GET /api/v1/links/todo"
```

---

### Task 6: `POST /api/v1/links/suggest`

**Files:**
- Modify: `sentinel/projectlinks.py` (add `suggest`), `sentinel/routes/api.py` (add the route)
- Test: `tests/test_api_links.py` (append)

**Interfaces:**
- Consumes: Task 3 `guard`, `read_json`, `actor`; Task 4 `check`, `current`, `pair_target`; Task 5 `pending_values`.
- Produces: `suggest(conn, token_id: int, by: str, ip: str, body) -> dict` →
  `{"accepted": int, "ignored": int, "errors": [{"index": int, "error": str}]}`.
  - `body` must be a dict whose `"suggestions"` is a list, else `ValueError("Send {\"suggestions\": [...]}.")`;
    more than `MAX_SUGGESTIONS` items → `ValueError("At most 500 suggestions per call.")` and nothing is stored. The
    route turns a `ValueError` into `ApiError(400, str(e))`.
  - Per item (index = position in the list): not a dict → `"Not an object."`; `server`, `project` not str or the
    pair unknown among `projects_all` → `"Unknown server or project."`; `field`/`value` through `check`;
    `evidence` optional, `clean_text`, more than `EVIDENCE_MAX` → `"Evidence is at most 300 characters."`; a `pair`
    equal to the project itself → `"A project cannot pair with itself."`. A clean value equal to `current(...)[field]`
    or already in `pending_values(...)[field]` (including an earlier item of the same call) → counted in `ignored`.
    Otherwise one `link_suggestions` row: `state 'pending'`, `token_id`, `created_at = db.now()`.
  - After the loop, one commit and one audit row `db.audit(conn, by, ip, "link suggested",
    f"{accepted} new, {ignored} ignored, {len(errors)} refused")`, even when all were refused.
  - Route `POST /api/v1/links/suggest`: `guard(..., "links")`, `read_json(request)`, then `suggest(conn, tok["id"],
    actor(tok), h.client_ip(request), body)`; status 200 with the dict.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_api_links.py (append)
def post(app, h, items):
    return TestClient(app).post("/api/v1/links/suggest", headers=h, json={"suggestions": items})


def rows(c):
    return [tuple(r) for r in c.execute("SELECT project_key, field, value, state FROM link_suggestions ORDER BY id")]


def test_suggest_ok_and_ignored(tmp_path):
    app, s, c = links_app(tmp_path)
    h = tok(c)
    c.execute("INSERT INTO project_links(server_id, project_key, env) VALUES(1, 'alpha', 'staging')")
    c.commit()
    item = {"server": "redwood-staging", "project": "alpha", "field": "jira_key", "value": "SLV2", "evidence": "Jira search"}
    r = post(app, h, [item, dict(item), {**item, "field": "env", "value": "staging"}])
    assert r.status_code == 200 and r.json() == {"accepted": 1, "ignored": 2, "errors": []}
    assert post(app, h, [item]).json()["ignored"] == 1                       # already pending
    assert rows(c) == [("alpha", "jira_key", "SLV2", "pending")]
    a = c.execute("SELECT username, action FROM audit WHERE action = 'link suggested' ORDER BY id").fetchall()
    assert [tuple(x) for x in a] == [("api:agent", "link suggested")] * 2


def test_suggest_hostile(tmp_path):
    app, s, c = links_app(tmp_path)
    h = tok(c)
    base = {"server": "redwood-staging", "project": "alpha"}
    items = ["nope", {**base, "field": "repo_url", "value": "javascript:alert(1)"},
             {**base, "field": "owner", "value": "<script>x</script>"},
             {**base, "field": "notes", "value": "n" * 10000},
             {**base, "field": "pair", "value": "meridian/unknown"},
             {**base, "field": "pair", "value": "redwood-staging/alpha"},
             {**base, "field": "env", "value": ["production"]},
             {"server": "meridian", "project": "../../etc", "field": "env", "value": "dev"},
             {"server": 1, "project": "alpha", "field": "env", "value": "dev"},
             {**base, "field": "owner", "value": "Ana", "evidence": "e" * 301},
             {**base, "field": "token_hash", "value": "x"}]
    r = post(app, h, items)
    assert r.status_code == 200
    d = r.json()
    assert d["accepted"] == 0 and [e["index"] for e in d["errors"]] == list(range(len(items)))
    assert d["errors"][0]["error"] == "Not an object."
    assert d["errors"][5]["error"] == "A project cannot pair with itself."
    assert rows(c) == []
    assert post(app, h, [base] * 501).status_code == 400 and rows(c) == []
    assert TestClient(app).post("/api/v1/links/suggest", headers=h, content=b"{not json").status_code == 400
    assert TestClient(app).post("/api/v1/links/suggest", headers=h, json=[1]).status_code == 400
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_links.py`
Expected: FAIL (`/api/v1/links/suggest` returns 405 or 404)

- [ ] **Step 3: Implement `suggest` and the route**

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_links.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectlinks.py sentinel/routes/api.py tests/test_api_links.py
git commit -m "feat(links-api): POST /api/v1/links/suggest with per-item checks"
```

---

### Task 7: Automatic pair candidates and the watcher step

The design asks for code-made pair suggestions "with source `auto`"; `link_suggestions` has no source column, so a
suggestion made by Sentinel carries `token_id = projectlinks.AUTO` (0, never a real token id) and the review page
shows `auto` for it.

**Files:**
- Modify: `sentinel/projectlinks.py` (add `auto_pairs`), `sentinel/watch.py` (add one `try` block in `run_once`
  right after the "automation rules" block, near line 104 at 3efb823)
- Test: `tests/test_links_auto.py`

**Interfaces:**
- Consumes: Task 4 `projects_all`, `remote_of`, `current`; Task 5 `pending_values`.
- Produces: `auto_pairs(conn) -> int` — the number of new `pending` rows.
  - Groups `projects_all(conn)` by non-empty `remote_of`. For every two projects of one group on different servers,
    in both directions, add `field 'pair'`, `value f"{other_slug}/{other_key}"`, `evidence f"same git remote
    {remote}"`, `token_id AUTO`, unless the project already has a pair, the value is pending, or a suggestion with
    `token_id = AUTO`, the same project, field and value was ever rejected (a rejected candidate never comes back).
  - When the count is > 0: one commit and `db.audit(conn, "sentinel", "-", "link suggested", f"{n} pair candidates
    from git remotes")`.
  - Watcher block:

```python
        try:     # pair candidates: one git remote on two servers (sentinel/projectlinks.py, plan 10)
            from . import projectlinks
            if n := projectlinks.auto_pairs(conn):
                out["pair_candidates"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("pair candidates failed: %s", e)
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_links_auto.py
from sentinel import projectlinks as pl, watch
from tests.links_fixture import links_db


def sug(c):
    return [tuple(r) for r in c.execute("SELECT server_id, project_key, value, token_id, state FROM link_suggestions"
                                        " WHERE field = 'pair' ORDER BY server_id, project_key")]


def test_auto_pairs_both_ways_once(tmp_path):
    s, c = links_db(tmp_path)
    assert pl.auto_pairs(c) == 2
    assert sug(c) == [(1, "alpha", "meridian/gamma", 0, "pending"), (2, "gamma", "redwood-staging/alpha", 0, "pending")]
    assert pl.auto_pairs(c) == 0                                       # already pending
    ev = c.execute("SELECT evidence FROM link_suggestions LIMIT 1").fetchone()[0]
    assert ev == "same git remote github.com/redwood/alpha-shop"


def test_rejected_candidate_never_returns(tmp_path):
    s, c = links_db(tmp_path)
    pl.auto_pairs(c)
    c.execute("UPDATE link_suggestions SET state = 'rejected'")
    c.commit()
    assert pl.auto_pairs(c) == 0


def test_archived_server_is_skipped(tmp_path):
    s, c = links_db(tmp_path)
    c.execute("UPDATE servers SET archived_at = '2026-01-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    assert pl.auto_pairs(c) == 0


def test_watcher_runs_it(tmp_path):
    s, c = links_db(tmp_path)
    out = watch.run_once(s, mail=False)
    assert out.get("pair_candidates") == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_auto.py`
Expected: FAIL with `AttributeError: module 'sentinel.projectlinks' has no attribute 'auto_pairs'`

- [ ] **Step 3: Implement `auto_pairs` and add the watcher block**

- [ ] **Step 4: Run test to verify it passes, then the watcher tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_auto.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k watch`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectlinks.py sentinel/watch.py tests/test_links_auto.py
git commit -m "feat(links-api): automatic pair candidates from one git remote on two servers"
```

---

### Task 8: `/admin/links` — review, approve, reject; server environments

**Files:**
- Create: `sentinel/routes/linkadmin.py`, `sentinel/templates/admin_links.html`
- Modify: `sentinel/projectlinks.py` (add `pending`, `decide`, `set_server_env`), `sentinel/web.py` (add lines:
  `from .routes import linkadmin as linkadmin_routes` next to the other route imports;
  `linkadmin_routes.register(app, h)   # /admin/links, /admin/tokens, /admin/fix-orders (plan 10)` after
  `project_routes.register(app, h)`)
- Test: `tests/test_admin_links.py`

**Interfaces:**
- Consumes: `h.superuser_user` (owner or 403), `h.db`, `h.render`, `h.flash`, `h.check_csrf`, `h.client_ip`,
  `L.project`; Task 4 `check`, `pair_target`, `current`.
- Produces:

```python
def pending(conn) -> list[dict]
    # one dict per project with pending rows, by slug then key:
    # {"server_id", "slug", "server_name", "key", "name", "items": [{"id", "field", "value", "evidence",
    #  "source", "now", "created_at"}]}; source = "auto" for token_id AUTO, else the token's name (or "deleted token")
def decide(conn, ids: list[int], approve: bool, by: str, ip: str) -> tuple[int, list[str]]   # (decided, problems)
def set_server_env(conn, server_id: int, env: str, by: str, ip: str) -> None   # env in ENVS or ""; ValueError else
def register(app, h) -> None                                   # sentinel/routes/linkadmin.py
```

  - `decide` takes only `pending` rows among `ids`, in id order. Reject: `state 'rejected'`. Approve: re-run
    `check(conn, field, value)` (a pair may have gone since); on error the row stays pending and the error goes to
    `problems` as `f"{slug}/{key} {field}: {error}"`. Else upsert `project_links` (`INSERT … ON CONFLICT(server_id,
    project_key) DO UPDATE`): `pair` writes `pair_server_id`, `pair_key` from `pair_target`; other fields write the
    column of that name; `updated_by = by`, `updated_at = db.now()`; the row gets `state 'approved'`. Both set
    `decided_by`, `decided_at`. One audit row per decided row: action `"link approved"` / `"link rejected"`, detail
    `f"{slug}/{key} {field}"`, `server_id` = the project's server. One commit at the end.
  - `set_server_env`: `UPDATE servers SET env = ?`, audit `"server env set"`, detail `f"{slug}: {env or 'none'}"`.
  - Routes (all `user = Depends(h.superuser_user)`):
    - `GET /admin/links` → `admin_links.html` with `groups = pending(conn)`, `servers` = rows `id, slug, name, env`
      of non-archived servers, `envs = ENVS`.
    - `POST /admin/links/decide` form: `csrf`, `ids: list[int] = Form([])`, `do: str = Form("")` (`approve` or
      `reject`), `one: str = Form("")` (`"approve:<id>"` or `"reject:<id>"`; when present it wins over `ids`/`do`).
      Nothing selected → flash `"Select at least one suggestion."` (kind `"bad"`, as `flash(request, msg, kind="ok")` web.py:565 is used everywhere). Else flash `f"{n} decided."` plus
      the problems. 303 to `/admin/links`.
    - `POST /admin/links/server-env` form: `csrf`, `server_id: int`, `env: str`; flash `"Environment saved."`;
      303 to `/admin/links`.
  - `admin_links.html` (extends `base.html`, title "Links"): an intro line "Suggestions from the links agent and
    from Sentinel. Nothing changes until you approve it."; empty state
    `{{ empty('link', 'Nothing to review', 'New suggestions appear here after the monthly links agent runs.') }}`;
    one `<form method="post" action="/admin/links/decide">` holding every group: a `<section>` per project with its
    name linked through `L.project(g.slug, g.key)` and the server name, then a table "Field | Now | Suggested |
    Evidence | Source | (tick `name="ids" value="{{ i.id }}"`) | two buttons `name="one" value="approve:{{ i.id }}"`
    (icon `check`) and `value="reject:{{ i.id }}"` (icon `x`)"; at the bottom buttons `name="do" value="approve"`
    "Approve selected" and `value="reject"` "Reject selected". A `repo_url` value is shown as text (`<code>`), not
    as a link, until approved. Below, "Server environments": one small form per server with a `<select name="env">`
    (empty, production, staging, dev) and a Save button.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_admin_links.py
import pytest

from sentinel import projectlinks as pl
from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of


def add(c, key="alpha", field="jira_key", value="SLV2", sid=1, token_id=5):
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id, created_at)"
              " VALUES(?, ?, ?, ?, 'Jira <b>search</b>', ?, '2026-11-28T00:00:00+00:00')", (sid, key, field, value, token_id))
    c.commit()
    return c.execute("SELECT max(id) FROM link_suggestions").fetchone()[0]


@pytest.mark.parametrize("who,status", [("own", 200), ("mm", 403), ("dd", 403), ("vv", 403)])
def test_links_page_roles(tmp_path, who, status):
    app, s, c = links_app(tmp_path)
    add(c)
    r = as_user(app, who).get("/admin/links")
    assert r.status_code == status
    if status == 200:
        assert "SLV2" in r.text and "Jira &lt;b&gt;search&lt;/b&gt;" in r.text and "<b>search</b>" not in r.text


def test_approve_many_and_reject_one(tmp_path):
    app, s, c = links_app(tmp_path)
    a = add(c)
    b = add(c, field="pair", value="meridian/gamma", token_id=pl.AUTO)
    x = add(c, key="beta", field="env", value="dev")
    tc = as_user(app, "own")
    token = csrf_of(tc.get("/admin/links").text)
    assert "auto" in tc.get("/admin/links").text
    r = tc.post("/admin/links/decide", data={"csrf": token, "ids": [a, b], "do": "approve"}, follow_redirects=False)
    assert r.status_code == 303
    link = pl.get(c, 1, "alpha")
    assert (link["jira_key"], link["pair"], link["updated_by"]) == ("SLV2", "meridian/gamma", "own")
    tc.post("/admin/links/decide", data={"csrf": token, "one": f"reject:{x}"})
    states = dict(c.execute("SELECT id, state FROM link_suggestions").fetchall())
    assert states == {a: "approved", b: "approved", x: "rejected"}
    assert pl.get(c, 1, "beta") is None
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'link %' ORDER BY id")]
    assert acts == ["link approved", "link approved", "link rejected"]


def test_approve_rechecks_pair(tmp_path):
    app, s, c = links_app(tmp_path)
    b = add(c, field="pair", value="meridian/gamma")
    c.execute("UPDATE projects SET gone_at = '2026-11-28T00:00:00+00:00' WHERE key = 'gamma'")
    c.commit()
    n, problems = pl.decide(c, [b], True, "own", "-")
    assert n == 0 and problems == ["redwood-staging/alpha pair: Pair must be <server>/<project> of a known project."]
    assert c.execute("SELECT state FROM link_suggestions WHERE id = ?", (b,)).fetchone()[0] == "pending"


def test_csrf_and_server_env(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert tc.post("/admin/links/server-env", data={"csrf": "x", "server_id": 1, "env": "production"}).status_code == 400
    token = csrf_of(tc.get("/admin/links").text)
    tc.post("/admin/links/server-env", data={"csrf": token, "server_id": 1, "env": "production"})
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == "production"
    with pytest.raises(ValueError):
        pl.set_server_env(c, 1, "prod", "own", "-")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_links.py`
Expected: FAIL (`/admin/links` returns 404)

- [ ] **Step 3: Implement `pending`, `decide`, `set_server_env`, `sentinel/routes/linkadmin.py`, the template and
  the two `sentinel/web.py` lines**

- [ ] **Step 4: Run test to verify it passes, then `tests/test_style.py`**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_links.py tests/test_style.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectlinks.py sentinel/routes/linkadmin.py sentinel/templates/admin_links.html sentinel/web.py tests/test_admin_links.py
git commit -m "feat(links-api): /admin/links review page and server environments"
```

---

### Task 9: `/admin/tokens` — create with fresh 2FA, show once, revoke

**Files:**
- Create: `sentinel/templates/admin_tokens.html`
- Modify: `sentinel/routes/linkadmin.py` (add the routes), `sentinel/auth.py` (add one line after
  `STEP_UP_REFUSED = (...)`: `STEP_UP_REFUSED += ("api token refused",)          # plan 10: /admin/tokens`)
- Test: `tests/test_admin_tokens.py`

**Interfaces:**
- Consumes: Task 2 (`create`, `listing`, `revoke`, `SCOPES`, `DEFAULT_DAYS`, `MAX_DAYS`),
  `auth.step_up(conn, user, ip, code, refused, detail, server_id=None, session=None)`, `auth.STEP_UP_TEXT`,
  `_otp.html` macro `otp(id="", big=false)`.
- Produces routes (owner only, `Depends(h.superuser_user)`):
  - `GET /admin/tokens` → `admin_tokens.html` with `tokens = apitokens.listing(conn)`, `scopes = SCOPES`,
    `default_days = DEFAULT_DAYS`, `max_days = MAX_DAYS`, `new_token = None`, `error = ""`.
  - `POST /admin/tokens` form: `csrf`, `name`, `scopes: list[str] = Form([])`, `days: int = Form(90)`, `code`.
    `auth.step_up(conn, user, ip, code, "api token refused", "api token", session=None)` — `session=None` so the
    5-minute window never replaces the code. Not `"ok"` → the page again, status 400, `error =
    auth.STEP_UP_TEXT[result]`. `ValueError` from `create` → status 400 with its text. Success → audit
    `"api token created"`, detail `f"{name} ({','.join(scopes)}, {days} days)"`, and the page rendered directly
    (status 200, no redirect, no flash: the token never goes into the session cookie) with `new_token = token`.
  - `POST /admin/tokens/{tid}/revoke` form `csrf` → `apitokens.revoke`; audit `"api token revoked"` with the name;
    flash `"Token revoked."`; 303 to `/admin/tokens`.
  - `admin_tokens.html`: when `new_token`: a `.note` box "Copy this token now. Sentinel shows it only once." with
    `<code data-test="new-token">{{ new_token }}</code>` and a copy button (`data-copy`, icon `copy`) only if
    `app.js` already has a copy helper, else none. A table of tokens: Name | Scopes | Created | Last used |
    Expires | State (`live` / `revoked` / `expired`) | Revoke button (live ones). The create form: Name, the two
    scope ticks (both ticked by default), "Expires after (days)" `type="number" min="1" max="400"` value 90, and
    `{{ otp() }}`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_admin_tokens.py
import logging
import re
import time

import pyotp
import pytest

from sentinel import apitokens
from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

RE = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def form(tc, code, **kw):
    token = csrf_of(tc.get("/admin/tokens").text)
    return tc.post("/admin/tokens", data={"csrf": token, "name": "laptop", "scopes": ["links", "fix"], "days": 90,
                                          "code": code, **kw})


@pytest.mark.parametrize("who,status", [("own", 200), ("mm", 403), ("dd", 403), ("vv", 403)])
def test_tokens_page_roles(tmp_path, who, status):
    app, s, c = links_app(tmp_path)
    assert as_user(app, who).get("/admin/tokens").status_code == status


def test_create_shows_once_and_never_again(tmp_path, caplog):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    caplog.set_level(logging.DEBUG)
    r = form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30))
    assert r.status_code == 200
    tok = RE.search(r.text).group(0)
    assert apitokens.lookup(c, tok)[1] == "ok"
    assert tok not in tc.get("/admin/tokens").text and "laptop" in tc.get("/admin/tokens").text
    assert all(tok not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM audit"))
    assert all(tok not in " ".join(str(v) for v in row) for row in c.execute("SELECT * FROM api_tokens"))
    assert tok not in caplog.text
    assert tok not in (tc.cookies.get("sentinel") or "")


def test_create_needs_a_fresh_code_every_time(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert form(tc, "000000").status_code == 400
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'api token refused'").fetchone()[0] == 1
    assert form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30)).status_code == 200
    r = form(tc, "", name="second")                                   # a fresh step-up window does not count
    assert r.status_code == 400 and not RE.search(r.text)
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 1


def test_bad_values_and_revoke(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    r = form(tc, pyotp.TOTP(tc.secret).at(time.time() + 30), days=401)
    assert r.status_code == 400 and "400 days" in r.text
    tid, tok = apitokens.create(c, c.execute("SELECT id FROM users WHERE username = 'own'").fetchone()[0], "x", ["fix"], 5)
    token = csrf_of(tc.get("/admin/tokens").text)
    assert tc.post(f"/admin/tokens/{tid}/revoke", data={"csrf": token}, follow_redirects=False).status_code == 303
    assert apitokens.lookup(c, tok)[1] == "revoked"
    assert c.execute("SELECT detail FROM audit WHERE action = 'api token revoked'").fetchone()[0] == "x"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_tokens.py`
Expected: FAIL (`/admin/tokens` returns 404)

- [ ] **Step 3: Implement the routes, the template and the `sentinel/auth.py` line**

- [ ] **Step 4: Run test to verify it passes, then the 2FA tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_tokens.py tests/test_style.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k "step_up or totp or otp"`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/routes/linkadmin.py sentinel/templates/admin_tokens.html sentinel/auth.py tests/test_admin_tokens.py
git commit -m "feat(links-api): /admin/tokens - owner makes a token with a fresh 2FA code, shown once"
```

---

### Task 10: Admin menu, seed and crawler

**Files:**
- Modify: `sentinel/menu.py` (add lines only, see below), `tests/seed_rich.py` (add the function `_seed_links` and one
  call as the last seeding step of `seed_rich`), `tests/test_links_crawl.py` (three `ROUTE_ALLOW` lines),
  `tests/test_seed_rich.py` (one test)
- Test: `tests/test_links_menu.py`

**Interfaces:**
- Consumes: `menu.Item(key, label, url, icon, badge=None, tone="", dot="")`, `menu.Group(label, items)`,
  `menu.READY`, `menu._ADMIN_ACTIVE`, `menu.admin_menu(conn, user, badges=None)` (owner branch ends with
  `return _ready([Group("People", …), Group("Servers", …), Group("System", […])])`, near lines 153-159 at 3efb823);
  `apitokens.create` (Task 2); `seed_rich(c, s) -> dict`, `rich_app`, `ROLES` (plan 02).
- Produces:
  - Admin group `"Agents"` (owner only) with items `Item("links", "Links", "/admin/links", "link", <pending
    suggestions or None>)`, `Item("tokens", "API tokens", "/admin/tokens", "key")`, `Item("fix_orders", "Fix
    orders", "/admin/fix-orders", "fix", <open + claimed orders or None>, "quiet")`. `fix_orders` is not in `READY`
    until Task 17 (its page does not exist before), so `_ready` hides it.
  - `tests/seed_rich.py` `_seed_links(c) -> int` (the fix order id); `seed_rich(...)["fix_order"]`.

Exact lines for `sentinel/menu.py`:

```python
# after the READY = {...} statement (near line 33):
READY |= {"links", "tokens"}          # plan 10 (fix_orders joins in Task 17)

# after the _ADMIN_ACTIVE = {...} statement (near line 44):
_ADMIN_ACTIVE.update({"/admin/links": "links", "/admin/tokens": "tokens", "/admin/fix-orders": "fix_orders"})  # plan 10


# new function after _ready():
def _count(conn, sql: str) -> int:
    """One COUNT(*) for an admin badge (plan 10)."""
    return conn.execute(sql).fetchone()[0]

# inside admin_menu, right before the owner's `return _ready([` line:
    agents = [Item("links", "Links", "/admin/links", "link",
                   _count(conn, "SELECT COUNT(*) FROM link_suggestions WHERE state = 'pending'") or None),
              Item("tokens", "API tokens", "/admin/tokens", "key"),
              Item("fix_orders", "Fix orders", "/admin/fix-orders", "fix",
                   _count(conn, "SELECT COUNT(*) FROM fix_orders WHERE state IN ('open', 'claimed')") or None,
                   "quiet")]                                                         # plan 10

# inside the owner's list, as the line after Group("System", [...]),:
        Group("Agents", agents),                                                    # plan 10
```

Exact function for `tests/seed_rich.py` (add `import json` at the top if the file lacks it):

```python
def _seed_links(c) -> int:
    """plan 10: approved links of alpha, one pending suggestion for beta, one API token, one fix order with a PR."""
    from sentinel import apitokens, db as sdb
    now = sdb.now()
    c.execute("INSERT OR REPLACE INTO project_links(server_id, project_key, owner, repo_url, jira_key, env, notes,"
              " updated_by, updated_at) VALUES(1, 'alpha', 'Ana Owner', 'https://github.com/redwood/alpha-shop',"
              " 'SLV2', 'staging', 'Seed note', 'own', ?)", (now,))
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id, created_at)"
              " VALUES(1, 'beta', 'repo_url', 'https://github.com/redwood/beta', 'git remote of beta', 0, ?)", (now,))
    own = c.execute("SELECT id FROM users WHERE username = 'own'").fetchone()[0]
    apitokens.create(c, own, "seed laptop", ["links", "fix"], 90)
    tid, installed, fixed = c.execute(
        "SELECT t.id, f.installed, f.fixed FROM findings f JOIN targets t ON t.id = f.target_id"
        " WHERE t.server_id = 1 AND t.name = 'alpha-php' AND f.vuln_id = 'CVE-2099-0001'").fetchone()
    items = [{"pkg": "pkg-a", "eco": "", "installed": installed, "fixed": fixed or installed, "lockfile": "",
              "vulns": ["CVE-2099-0001"], "tid": tid}]
    cur = c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, branch,"
                    " pr_url, updated_at) VALUES(1, 'alpha', 'pr_open', ?, 'own', ?, '', ?, ?)",
                    (json.dumps(items), now, "https://github.com/redwood/alpha-shop/pull-requests/7", now))
    oid = cur.lastrowid
    c.execute("UPDATE fix_orders SET branch = ? WHERE id = ?", (f"sentinel/fix-{oid}", oid))
    c.commit()
    return oid
```

  Call it as the last seeding step of `seed_rich` and add the key `"fix_order"` with its return value to the dict
  `seed_rich` returns (plan 03 added `"model"` the same way). When the `alpha-php` finding is missing (a renamed
  seed), pick the first open finding of a target of project `alpha`; keep the assertions below.

Exact lines for `tests/test_links_crawl.py`, inside `ROUTE_ALLOW`:

```python
    "/api/v1/token": "user API, bearer token only (plan 10)",
    "/api/v1/links/todo": "user API, bearer token only (plan 10)",
    "/api/v1/fix-orders": "user API, bearer token only (plan 10)",
```

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_links_menu.py
from sentinel import menu
from tests.links_fixture import links_db
from tests.roles_fixture import user


def keys(groups):
    return [i.key for g in groups for i in g.items]


def test_owner_sees_agent_pages(tmp_path):
    s, c = links_db(tmp_path)
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, token_id, created_at)"
              " VALUES(1, 'alpha', 'env', 'dev', 0, '2026-11-28T00:00:00+00:00')")
    c.commit()
    agents = next(g for g in menu.admin_menu(c, user(c, "own")) if g.label == "Agents")
    assert [(i.key, i.url, i.icon) for i in agents.items] == [("links", "/admin/links", "link"),
                                                              ("tokens", "/admin/tokens", "key")]
    assert agents.items[0].badge == 1 and agents.items[1].badge is None


def test_others_never_see_agent_pages(tmp_path):
    s, c = links_db(tmp_path)
    for who in ("mm", "dd", "vv", "out"):
        assert not {"links", "tokens", "fix_orders"} & set(keys(menu.admin_menu(c, user(c, who)))), who


def test_active_keys():
    assert menu.active_key("admin", "/admin/links") == "links"
    assert menu.active_key("admin", "/admin/tokens") == "tokens"
    assert menu.active_key("admin", "/admin/fix-orders") == "fix_orders"
```

```python
# tests/test_seed_rich.py  (ADD)
def test_rich_seed_has_links_and_a_fix_order(tmp_path):
    app, s, c = rich_app(tmp_path)
    oid = app.state.seed["fix_order"]
    assert c.execute("SELECT repo_url FROM project_links WHERE server_id = 1 AND project_key = 'alpha'"
                     ).fetchone()[0] == "https://github.com/redwood/alpha-shop"
    assert c.execute("SELECT state, branch FROM fix_orders WHERE id = ?", (oid,)).fetchone()[:] == \
        ("pr_open", f"sentinel/fix-{oid}")
    tc = as_user(app, "own")
    assert "https://github.com/redwood/beta" in tc.get("/admin/links").text
    assert "seed laptop" in tc.get("/admin/tokens").text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_menu.py tests/test_seed_rich.py`
Expected: FAIL (`StopIteration` — no "Agents" group; `KeyError: 'fix_order'`)

- [ ] **Step 3: Add the `sentinel/menu.py` lines, `_seed_links` and its call, the three `ROUTE_ALLOW` lines**

- [ ] **Step 4: Run tests to verify they pass, then the crawler and the menu tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_menu.py tests/test_seed_rich.py tests/test_links_crawl.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k menu`
Expected: all passed; `test_every_get_route_reached` passes (the owner reaches `/admin/links` and `/admin/tokens`
through the Agents group; the `/api/v1/*` routes are allowed); `KNOWN` stays empty.

- [ ] **Step 5: Commit**

```bash
git add sentinel/menu.py tests/seed_rich.py tests/test_links_crawl.py tests/test_seed_rich.py tests/test_links_menu.py
git commit -m "feat(links-api): Agents group in the admin menu, rich seed links, crawler allow-list"
```

---

### Task 11: `Hub.links` and `Hub.fix_order` in `hub_for`; `sentinel/fixorders.py` states and who may order

Plan 03 says "plan 10 fills `a["links"]`". The area dict comes from the per-server snapshot that `insights` caches
for every user, so writing into it would leak one user's view into another's. `hub_for` therefore gives the hub a
copy of the area with `links` set; the cached snapshot keeps `links = None`.

**Files:**
- Create: `sentinel/fixorders.py`
- Modify:
  - `sentinel/access.py`: after the `PERMS = (...)` statement (near line 88 at 3efb823) add
    `PERMS += ("fix_order",)          # plan 10: "Order a fix PR"`; inside `can`, after the line
    `if role != "developer":` / `return False` (near line 201; after plan 05's `logs` rule when present) add
    `if perm == "fix_order":` / `return bool(project) and project in _own_keys(conn, user, srv["id"])[1]`.
    Check first: `grep -n "project: str | None = None" sentinel/access.py` — plans 05 and 06 add the keyword
    `project` to `can`; when the grep prints nothing, add `project: str | None = None` after `target_id` in the
    signature.
  - `sentinel/projecthub.py`: after the field `cache: dict = field(default_factory=dict)` of `Hub` add
    `fix_order: object = None      # plan 10: {"order", "may", "repo"}, set by hub_for`.
  - `sentinel/projectlinks.py`: add `view` (below).
  - `sentinel/routes/project.py`: add `from sentinel import fixorders, projectlinks` next to the other imports, and
    in `hub_for`, right after the line `hub.project = projectview.project_of(hub)` (plan 03), these three lines:

```python
    hub.links = projectlinks.view(conn, user, srv, key)                         # plan 10
    hub.area = {**hub.area, "links": hub.links}                                 # plan 10: a copy, never the cache
    hub.fix_order = fixorders.view(conn, user, srv, key, hub.links)             # plan 10
```

  - `tests/links_fixture.py`: add `put_link` (below).
- Test: `tests/test_fixorders.py`

**Interfaces:**
- Consumes: Task 4 `projectlinks.get(conn, server_id, key) -> dict | None` (row columns + `pair`, `pair_slug`,
  `jira_url`); `servers.get(conn, sid)`; `access.member_role(conn, user, sid)`, `access.perm_scope(conn, user, srv)`
  (`Scope.projects` None = every project), `access._own_keys(conn, user, sid) -> (snap, keys)`; `insights.snapshot`.
- Produces:

```python
# sentinel/projectlinks.py
def view(conn, user, srv, key: str) -> dict | None
    # get(...) plus "pair_open": True only when the pair's server is visible to the user (member_role not None)
    # and the pair key is in perm_scope(...).projects (None = all); None when the project has no links row

# sentinel/fixorders.py
STATES = ("open", "claimed", "pr_open", "merged", "closed")
LIVE = ("open", "claimed", "pr_open")
def latest(conn, server_id: int, key: str) -> sqlite3.Row | None     # newest order of the project (highest id)
def may_order(conn, user, srv, key: str) -> bool
    # False on an archived server (srv["archived_at"]); else access.can(conn, user, srv, "fix_order", project=key)
def view(conn, user, srv, key: str, links: dict | None) -> dict
    # {"order": latest(...), "may": may_order(...), "repo": bool(links and links.get("repo_url"))}

# tests/links_fixture.py
def put_link(c, sid: int = 1, key: str = "alpha", **cols) -> None
    # INSERT OR REPLACE INTO project_links: repo_url "https://github.com/redwood/alpha-shop" and updated_by "own"
    # unless given, the other given columns, updated_at db.now(); commits
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_fixorders.py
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders.py`
Expected: FAIL (`ModuleNotFoundError: No module named 'sentinel.fixorders'`)

- [ ] **Step 3: Implement `sentinel/fixorders.py`, `projectlinks.view`, `put_link`, and the lines in
  `sentinel/access.py`, `sentinel/projecthub.py`, `sentinel/routes/project.py`**

- [ ] **Step 4: Run test to verify it passes, then the access and project tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k "access or project or roles or scope"`
Expected: all passed (`test_unknown_perm`-style tests still raise `ValueError` for names outside `PERMS`)

- [ ] **Step 5: Commit**

```bash
git add sentinel/fixorders.py sentinel/projectlinks.py sentinel/access.py sentinel/projecthub.py sentinel/routes/project.py tests/links_fixture.py tests/test_fixorders.py
git commit -m "feat(links-api): Hub.links and Hub.fix_order; fix_order permission"
```

---

### Task 12: Project Overview: links box (staff-only parts)

**Files:**
- Create: `sentinel/templates/project/_links.html`
- Modify: `sentinel/templates/project/overview.html` (one added line `{% include "project/_links.html" %}` inside
  `{% block tab %}`, after the includes earlier plans put there: `_meta_only.html` (03), `_live_strip.html` (04),
  `_sheet.html` (08))
- Test: `tests/test_overview_links.py`

**Interfaces:**
- Consumes: `hub.links` (Task 11: `get(...)` dict + `pair_open`; keys `owner`, `repo_url`, `jira_key`, `jira_url`,
  `pair`, `pair_slug`, `pair_key`, `env`, `notes`, `updated_by`, `updated_at`), `hub.fix_order` (`order` row with
  `id`, `state`, `pr_url`); `viewer.staff`; `L.project(slug, key, tab="")`; `_m2.html` macros `ic(name, cls='')`,
  `empty(icon, title, text, action_url=none, action_label=none)`.
- Produces: the partial below (exact).

```jinja
{# sentinel/templates/project/_links.html - plan 10. Owner, twin, notes and who edited: staff only (S14). #}
{% from "_m2.html" import ic, empty with context %}
{% set l = hub.links %}{% set fo = hub.fix_order %}
<section class="card" id="links" data-test="links">
  <h2>{{ ic('link') }} Links</h2>
  {% if l and (l.repo_url or l.jira_key or l.env or (viewer.staff and (l.owner or l.pair or l.notes))) %}
  <dl class="kv">
    {% if l.repo_url %}<dt>Repository</dt><dd><a href="{{ l.repo_url }}" rel="noopener noreferrer">{{ ic('git') }} {{ l.repo_url[8:] }}</a></dd>{% endif %}
    {% if l.jira_key %}<dt>Jira</dt><dd><a href="{{ l.jira_url }}" rel="noopener noreferrer">{{ l.jira_key }}</a></dd>{% endif %}
    {% if l.env %}<dt>Environment</dt><dd>{{ l.env }}</dd>{% endif %}
    {% if viewer.staff %}
      {% if l.owner %}<dt>Owner</dt><dd data-test="links-owner">{{ l.owner }}</dd>{% endif %}
      {% if l.pair %}<dt>Twin</dt><dd data-test="links-pair">{% if l.pair_open %}<a href="{{ L.project(l.pair_slug, l.pair_key) }}">{{ l.pair }}</a>{% else %}{{ l.pair }}{% endif %}</dd>{% endif %}
      {% if l.notes %}<dt>Notes</dt><dd>{{ l.notes }}</dd>{% endif %}
      {% if l.updated_by %}<dt>Updated</dt><dd data-test="links-updated">{{ l.updated_by }}, {{ (l.updated_at or '')[:10] }}</dd>{% endif %}
    {% endif %}
  </dl>
  {% else %}
  {{ empty('link', 'No links yet', 'The repository and Jira links appear here once the owner approves them.') }}
  {% endif %}
  {% if fo and fo.order and fo.order.pr_url %}
  <p class="muted" data-test="fix-pr">{{ ic('fix') }} Fix PR of order #{{ fo.order.id }} ({{ fo.order.state | replace('_', ' ') }}):
    <a href="{{ fo.order.pr_url }}" rel="noopener noreferrer">{{ fo.order.pr_url[8:] }} {{ ic('external') }}</a></p>
  {% endif %}
</section>
```

  `repo_url` passed `RE_REPO` (https only), `jira_url` is built from `jira_base()`, `pr_url` passes Task 15's check:
  no `href` here can carry `javascript:`. Autoescape stays on (no `|safe`).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_overview_links.py
import pytest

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
    assert 'href="https://example.atlassian.net/browse/SLV2"' in t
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
```

  When `monkeypatch.setenv("SENTINEL_JIRA_URL", …)` is set by another test in the same process, the Jira assertion
  uses `projectlinks.jira_base()` instead of the literal.

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_overview_links.py`
Expected: FAIL (`assert 'href="https://github.com/redwood/alpha-shop"' in t`)

- [ ] **Step 3: Write `project/_links.html` and add the include line to `project/overview.html`**

- [ ] **Step 4: Run test to verify it passes, then the style, project and crawler tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_overview_links.py tests/test_style.py tests/test_links_crawl.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k project`
Expected: all passed (the crawler sees the external links and skips them; `KNOWN` stays empty)

- [ ] **Step 5: Commit**

```bash
git add sentinel/templates/project/_links.html sentinel/templates/project/overview.html tests/test_overview_links.py
git commit -m "feat(links-api): links box on the project Overview, owner and twin for staff only"
```

---

### Task 13: `sentinel/fixorders.py` — items from the fix plan, `create`

Only lockfile remedies go into an order: a pull request can change a lockfile in the repository, not a running image
or a host package. Each order holds at most 50 packages, the first 50 of the fix plan (most urgent first).

**Files:**
- Modify: `sentinel/fixorders.py` (add the names below), `tests/links_fixture.py` (add `add_lockfile`)
- Test: `tests/test_fixorders_items.py`

**Interfaces:**
- Consumes: `fixplan.build(conn, server_id, tids=None, exposure=None) -> dict` (`"remedies"`: dicts with `tid`,
  `kind`, `target`, `rid`, `pkgs` = `[{"pkg", "installed", "to", …}]`, ordered by impact);
  `fixplan.get(conn, server_id, rid_, tids=None) -> dict | None` (`"cves"`: `[{"vuln_id", "pkg", "installed", …}]`);
  the area dict (`tids`, `path`); `db.audit`, `db.now`; Task 11 `latest`, `LIVE`.
- Produces:

```python
ECO = {"composer.lock": "composer", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
       "gemfile.lock": "rubygems", "poetry.lock": "pypi", "pipfile.lock": "pypi", "requirements.txt": "pypi",
       "cargo.lock": "cargo", "go.sum": "go", "go.mod": "go"}
ITEM_KEYS = ("pkg", "eco", "installed", "fixed", "lockfile", "vulns")   # what the API shows; "tid" stays inside
MAX_ITEMS = 50

class OrderError(ValueError):
    def __init__(self, status: int, text: str): ...            # str(e) == text; e.status == status

def branch_of(oid: int) -> str                                  # f"sentinel/fix-{oid}"
def lockfile_path(name: str, root: str) -> str
    # name relative to the project root when it lies under it ("/var/www/docker/alpha/composer.lock",
    # "/var/www/docker/alpha" -> "composer.lock"), else name unchanged
def items_for(conn, server_id: int, area: dict) -> list[dict]
    # [{"pkg", "eco", "installed", "fixed", "lockfile", "vulns": [sorted CVE ids], "tid"}], lockfile remedies of
    # fixplan.build(conn, server_id, area["tids"]) in plan order, packages with a "to" version only, at most MAX_ITEMS
def create(conn, srv, key: str, area: dict, links: dict | None, by: str, ip: str) -> int
```

  - `create` checks in this order: `latest(...)` in `LIVE` → `OrderError(409, f"Fix order #{id} is still
    {state with '_' as ' '}.")`; no `links["repo_url"]` → `OrderError(400, "Link a repository to this project
    first.")`; `items_for` empty → `OrderError(400, "Nothing to put in a pull request: the fix plan of this project
    has no lockfile update.")`. Then `INSERT` (`state 'open'`, `items` = `json.dumps(items)`, `created_by = by`,
    `created_at = updated_at = db.now()`), `UPDATE … SET branch = branch_of(id)`, `db.audit(conn, by, ip, "fix order
    created", f"{slug}/{key}: {n} package{'s' if n != 1 else ''}", server_id=srv["id"])`, one commit, return the id.
  - `tests/links_fixture.py`:

```python
def add_lockfile(c, sid=1, project="alpha", name="/var/www/docker/alpha/composer.lock", pkg="monolog/monolog",
                 installed="2.9.1", fixed="2.9.3", vuln="CVE-2099-0101", sev="HIGH") -> int:
    """One active lockfile target (created once) with one open finding; returns the target id."""
    c.execute("INSERT OR IGNORE INTO targets(server_id, kind, name, project, active) VALUES(?, 'lockfile', ?, ?, 1)",
              (sid, name, project))
    tid = c.execute("SELECT id FROM targets WHERE server_id = ? AND kind = 'lockfile' AND name = ?",
                    (sid, name)).fetchone()[0]
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (tid, vuln, pkg, installed, fixed, sev, db.now(), db.now()))
    c.commit()
    insights._cache.clear()
    return tid
```

  When the snapshot does not place this target in area `alpha` (it matches a lockfile without scan metadata to the
  area through `targets.project`, `sentinel/insights.py` near lines 380-386 at 3efb823), set `last_run_id` to the
  newest `runs.id` of the server in `add_lockfile`; keep the assertions.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_fixorders_items.py
import json

import pytest

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_db, put_link


def area(c, key):
    return insights.snapshot(c, 1).areas_by_key[key]


def test_items_from_the_fix_plan(tmp_path):
    s, c = links_db(tmp_path)
    tid = add_lockfile(c)
    add_lockfile(c, vuln="CVE-2099-0102", fixed="2.9.2")             # same package: one item, the clearing version
    assert fixorders.items_for(c, 1, area(c, "alpha")) == [
        {"pkg": "monolog/monolog", "eco": "composer", "installed": "2.9.1", "fixed": "2.9.3",
         "lockfile": "composer.lock", "vulns": ["CVE-2099-0101", "CVE-2099-0102"], "tid": tid}]
    assert fixorders.items_for(c, 1, area(c, "beta")) == []          # never another project's lockfile


def test_helpers():
    assert fixorders.branch_of(7) == "sentinel/fix-7"
    assert fixorders.lockfile_path("/var/www/docker/alpha/web/composer.lock", "/var/www/docker/alpha/") == \
        "web/composer.lock"
    assert fixorders.lockfile_path("/srv/other/composer.lock", "/var/www/docker/alpha") == "/srv/other/composer.lock"
    assert fixorders.lockfile_path("/var/www/docker/alphabet/composer.lock", "/var/www/docker/alpha") == \
        "/var/www/docker/alphabet/composer.lock"


def test_create_and_one_live_order(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c)
    put_link(c)
    srv = servers.get(c, 1)
    oid = fixorders.create(c, srv, "alpha", area(c, "alpha"), pl.get(c, 1, "alpha"), "dd", "10.0.0.1")
    row = c.execute("SELECT * FROM fix_orders WHERE id = ?", (oid,)).fetchone()
    assert (row["state"], row["created_by"], row["branch"]) == ("open", "dd", f"sentinel/fix-{oid}")
    assert json.loads(row["items"])[0]["vulns"] == ["CVE-2099-0101"]
    assert tuple(c.execute("SELECT detail, server_id FROM audit WHERE action = 'fix order created'").fetchone()) == \
        ("redwood-staging/alpha: 1 package", 1)
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "alpha", area(c, "alpha"), pl.get(c, 1, "alpha"), "dd", "10.0.0.1")
    assert e.value.status == 409 and str(e.value) == f"Fix order #{oid} is still open."


def test_create_refusals(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c)
    srv = servers.get(c, 1)
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "alpha", area(c, "alpha"), None, "own", "-")
    assert (e.value.status, str(e.value)) == (400, "Link a repository to this project first.")
    put_link(c, key="beta", repo_url="https://github.com/redwood/beta")
    with pytest.raises(fixorders.OrderError) as e:
        fixorders.create(c, srv, "beta", area(c, "beta"), pl.get(c, 1, "beta"), "own", "-")
    assert str(e.value) == "Nothing to put in a pull request: the fix plan of this project has no lockfile update."
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0


def test_at_most_fifty_items(tmp_path):
    s, c = links_db(tmp_path)
    for i in range(55):
        add_lockfile(c, pkg=f"vendor/p{i:02d}", vuln=f"CVE-2099-1{i:03d}")
    assert len(fixorders.items_for(c, 1, area(c, "alpha"))) == fixorders.MAX_ITEMS == 50
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders_items.py`
Expected: FAIL (`ImportError: cannot import name 'add_lockfile'`)

- [ ] **Step 3: Implement the names above in `sentinel/fixorders.py` and `add_lockfile` in `tests/links_fixture.py`**

  `lockfile_path`: `r = root.rstrip("/")`; return `name[len(r) + 1:]` when `r` and `name.startswith(r + "/")`, else
  `name`. `items_for`: `tids = sorted(area.get("tids") or [])`; no tids → `[]`; `vulns` per item from
  `fixplan.get(conn, server_id, rem["rid"], tids)["cves"]` where `(pkg, installed)` match.

- [ ] **Step 4: Run test to verify it passes, then the fix plan tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders_items.py tests/test_fixorders.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k fixplan`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/fixorders.py tests/links_fixture.py tests/test_fixorders_items.py
git commit -m "feat(links-api): fix order items from the project's lockfile remedies"
```

---

### Task 14: "Order a fix PR" on the Fix tab

**Files:**
- Create: `sentinel/templates/project/_fix_order.html`
- Modify: `sentinel/templates/project/fix.html` (one added line `{% include "project/_fix_order.html" %}` as the
  first line inside `{% block tab %}`), `sentinel/routes/project.py` (one route, added below the tab
  registrations under `# ---- project tabs ----`)
- Test: `tests/test_fix_order_page.py`

**Interfaces:**
- Consumes: `hub_for(request, key, user, conn, srv) -> Hub` (Task 11 sets `hub.links`, `hub.fix_order`);
  `h.check_csrf(request, csrf)`, `h.form_server(request, conn, user, server_id)` (web.py:1366),
  `h.require(conn, user, srv, perm, **kw)` (web.py:1400, 403 "Not allowed on this server."), `h.flash(request,
  text, kind="")`, `h.client_ip(request)`, `h.current_user`, `h.db`; `nav.server_path(slug, path)`; Task 13
  `fixorders.create`, `OrderError`, `LIVE`; `_m2.html` `ic`; `csrf_token` in the template context (as every form).
- Produces: route `POST /project/{key}/fix-order` (served as `/s/<slug>/project/<key>/fix-order`), form fields
  `csrf`, `server_id`; 303 to `/s/<slug>/project/<key>/fix#fix-order`; partial `project/_fix_order.html`.

The route (exact):

```python
    @app.post("/project/{key}/fix-order")
    def project_fix_order(request: Request, key: str, csrf: str = Form(""), server_id: int | None = Form(None),
                          user=Depends(h.current_user), conn: sqlite3.Connection = Depends(h.db)):
        """plan 10: one fix order (PR request for the laptop agent) from the project's fix plan."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        hub = hub_for(request, key, user, conn, srv)                 # 404 for a project the user does not see
        h.require(conn, user, srv, "fix_order", project=key)
        if not hub.fix_order["may"]:                                 # archived server
            raise HTTPException(409, servers.ARCHIVED_TEXT)
        try:
            oid = fixorders.create(conn, srv, key, hub.area, hub.links, user["username"], h.client_ip(request))
            h.flash(request, f"Fix order #{oid} created. The PR agent picks it up on its next run.")
        except fixorders.OrderError as e:
            h.flash(request, str(e), "bad")
        return RedirectResponse(nav.server_path(srv["slug"], f"/project/{key}/fix#fix-order"), status_code=303)
```

The partial (exact):

```jinja
{# sentinel/templates/project/_fix_order.html - plan 10 #}
{% from "_m2.html" import ic with context %}
{% set fo = hub.fix_order %}{% set o = fo.order %}
<section class="card" id="fix-order" data-test="fix-order">
  <h2>{{ ic('fix') }} Fix pull request</h2>
  {% if o %}
  <p data-test="fix-order-state">Order #{{ o.id }}: {{ o.state | replace('_', ' ') }}, by {{ o.created_by if viewer.staff else 'your team' }}, {{ (o.created_at or '')[:10] }}.
    {% if o.branch %}Branch <code>{{ o.branch }}</code>.{% endif %}</p>
  {% if o.pr_url %}<p data-test="fix-pr"><a href="{{ o.pr_url }}" rel="noopener noreferrer">{{ ic('external') }} {{ o.pr_url[8:] }}</a></p>{% endif %}
  {% if o.note %}<p class="muted">{{ o.note }}</p>{% endif %}
  {% else %}
  <p class="muted">No fix order yet. An order asks the PR agent to update this project's lockfiles in one pull request.</p>
  {% endif %}
  {% if fo.may and not (o and o.state in ('open', 'claimed', 'pr_open')) %}
    {% if fo.repo %}
  <form method="post" action="{{ L.project(slug, key) }}/fix-order" data-test="order-fix">
    <input type="hidden" name="csrf" value="{{ csrf_token }}"><input type="hidden" name="server_id" value="{{ hub.srv.id }}">
    <button class="btn" type="submit">{{ ic('fix') }} Order a fix PR</button>
  </form>
    {% else %}
  <p class="note" data-test="fix-order-norepo">Link a repository to this project first (Admin, Links).</p>
    {% endif %}
  {% endif %}
</section>
```

  `created_by` is a person's name: non-staff (client) users read "your team" instead (S14). The form posts to
  `/s/<slug>/project/<key>/fix-order`: `L.project(slug, key)` is `/s/<slug>/project/<key>` (plan 02, no trailing
  slash); when plan 02 gave it a trailing slash, drop the `/` before `fix-order`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_fix_order_page.py
import pytest

from tests.links_fixture import add_lockfile, links_app, put_link
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

FIX = "/s/redwood-staging/project/alpha/fix"
POST = "/s/redwood-staging/project/alpha/fix-order"


def ready(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    put_link(c)
    return app, s, c


@pytest.mark.parametrize("who,button", [("own", True), ("mm", True), ("dd", True), ("vv", False)])
def test_button_by_role(tmp_path, who, button):
    app, s, c = ready(tmp_path)
    t = as_user(app, who).get(FIX).text
    assert 'data-test="fix-order"' in t and ('data-test="order-fix"' in t) is button


def test_order_once(tmp_path):
    app, s, c = ready(tmp_path)
    tc = as_user(app, "dd")
    r = tc.post(POST, data={"csrf": csrf_of(tc.get(FIX).text), "server_id": "1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/project/alpha/fix#fix-order")
    t = tc.get(FIX).text
    oid = c.execute("SELECT id FROM fix_orders").fetchone()[0]
    assert f"Fix order #{oid} created." in t and f"sentinel/fix-{oid}" in t and 'data-test="order-fix"' not in t
    tc.post(POST, data={"csrf": csrf_of(t), "server_id": "1"})
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 1


@pytest.mark.parametrize("who,status", [("vv", 403), ("dn", 403), ("out", 404)])
def test_refused(tmp_path, who, status):
    app, s, c = ready(tmp_path)
    tc = as_user(app, who)
    token = csrf_of(tc.get("/").text)
    r = tc.post(POST, data={"csrf": token, "server_id": "1"}, follow_redirects=False)
    assert r.status_code == status
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0


def test_bad_csrf_and_no_repo(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    tc = as_user(app, "own")
    assert tc.post(POST, data={"csrf": "x", "server_id": "1"}).status_code == 400
    t = tc.get(FIX).text
    assert 'data-test="fix-order-norepo"' in t and 'data-test="order-fix"' not in t
    tc.post(POST, data={"csrf": csrf_of(t), "server_id": "1"})
    assert "Link a repository to this project first." in tc.get(FIX).text
    assert c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 0
```

  `dn` is a developer of `redwood-staging` with no project: S10 lets him open the project (view tabs) and refuses the
  action (403). `out` sees no `redwood-staging`: `form_server` answers 404.

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fix_order_page.py`
Expected: FAIL (`assert 'data-test="fix-order"' in t`)

- [ ] **Step 3: Write the partial, the include line in `project/fix.html` and the route in
  `sentinel/routes/project.py`** (add `fixorders`, `servers`, `nav`, `Form`, `HTTPException`, `RedirectResponse`
  to its imports when missing)

- [ ] **Step 4: Run test to verify it passes, then the project and crawler tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fix_order_page.py tests/test_links_crawl.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k "project or fix"`
Expected: all passed (the crawler never posts; the POST route is not a GET route)

- [ ] **Step 5: Commit**

```bash
git add sentinel/templates/project/_fix_order.html sentinel/templates/project/fix.html sentinel/routes/project.py tests/test_fix_order_page.py
git commit -m "feat(links-api): Order a fix PR on the project Fix tab"
```

---

### Task 15: `GET /api/v1/fix-orders` and `POST /api/v1/fix-orders/{oid}`

**Files:**
- Modify: `sentinel/fixorders.py` (add the names below), `sentinel/routes/api.py` (two routes inside `register`)
- Test: `tests/test_api_fix_orders.py`

**Interfaces:**
- Consumes: Task 3 `guard(request, conn, scope) -> Row`, `actor(tok)`, `read_json(request)`, `ApiError(status,
  error)`, `run_in_threadpool`; Task 2 scopes (`"fix"`); Task 4 `projectlinks.get`, `clean_text(v) -> str`;
  Task 13 `ITEM_KEYS`, `branch_of`, `lockfile_path`; `servers.is_archived(srv)`; `db.audit`, `db.now`.
- Produces:

```python
# sentinel/fixorders.py
REPORT_STATES = ("claimed", "pr_open", "closed")
NEXT = {"open": ("claimed", "closed"), "claimed": ("claimed", "pr_open", "closed"),
        "pr_open": ("pr_open", "closed"), "merged": (), "closed": ()}
PR_URL_MAX = 300
NOTE_MAX = 500
ERR_STATE = "Unknown state."
ERR_ORDER = "Unknown fix order."
ERR_PR = "pr_url must be https on the host of repo_url."

def public(conn, row) -> dict
    # {"id", "server": slug, "project", "name" (project name or key), "state", "repo_url" (current link or ""),
    #  "branch", "lockfiles": sorted distinct item lockfiles, "items": [ITEM_KEYS only], "created_at",
    #  "updated_at", "pr_url", "note"}; created_by is never sent
def listing(conn, state: str = "open") -> list[dict]
    # state in STATES or "live" (= LIVE), else OrderError(400, ERR_STATE); orders of non-archived servers, id order
def pr_url_ok(pr_url: str, repo_url: str) -> bool
def report(conn, oid: int, body: dict, by: str, ip: str) -> dict          # returns public(...) of the new row
```

  `pr_url_ok`: `urllib.parse.urlsplit`; true only when `len(pr_url) <= PR_URL_MAX`, no whitespace or control
  character, scheme `https`, no `username`/`password`/`port`, `hostname` equals `urlsplit(repo_url).hostname`
  (lower case), and `repo_url` itself is `https`.

  `report` rules, in this order: body not a dict → 400 "Body must be a JSON object."; order missing or on an archived
  server → 404 `ERR_ORDER`; `state` not in `REPORT_STATES` → 400 `ERR_STATE`; `state` not in `NEXT[current]` → 409
  f"Fix order #{oid} is {current with '_' as ' '}; it cannot become {state with '_' as ' '}."; `branch` given and
  `!= branch_of(oid)` → 400 f"branch must be {branch_of(oid)}."; `state == "pr_open"` needs `pr_url` and
  `pr_url_ok(pr_url, current repo_url)` → else 400 `ERR_PR`; `pr_url` given on another state is checked the same
  way; `note` given and not a string → 400 "note must be text.", else `note = projectlinks.clean_text(note)[:NOTE_MAX]`. Then `UPDATE fix_orders SET
  state, pr_url (kept when not given), note (kept when not given), updated_at`; `db.audit(conn, by, ip, "fix order
  updated", f"#{oid} {old} -> {new}" + (f" {pr_url}" if pr_url else ""), server_id=row["server_id"])`; commit.

The routes (exact, inside `register(app, h)` of `sentinel/routes/api.py`):

```python
    @app.get("/api/v1/fix-orders")
    async def api_fix_orders(request: Request, state: str = "open"):
        def run():
            with closing(db.connect(h.settings.db_path)) as conn:
                guard(request, conn, "fix")
                try:
                    return {"orders": fixorders.listing(conn, state)}
                except fixorders.OrderError as e:
                    raise ApiError(e.status, str(e))
        return JSONResponse(await run_in_threadpool(run))

    @app.post("/api/v1/fix-orders/{oid}")
    async def api_fix_order_report(request: Request, oid: int):
        body = await read_json(request)
        def run():
            with closing(db.connect(h.settings.db_path)) as conn:
                tok = guard(request, conn, "fix")
                try:
                    return {"order": fixorders.report(conn, oid, body, actor(tok), h.client_ip(request))}
                except fixorders.OrderError as e:
                    raise ApiError(e.status, str(e))
        return JSONResponse(await run_in_threadpool(run))
```

  The connection is opened the way `probe_upload` does it (web.py:2002-2004 at 3efb823: `closing(connect(
  settings.db_path))`; `h.settings` is in the `SimpleNamespace` of web.py:1945); `sentinel/routes/api.py` imports
  `from contextlib import closing` and `from sentinel import db, fixorders`. When Task 5's routes already open the
  connection through a helper of `api.py`, use that helper here. `read_json` reads at most 1 MiB before any
  database work; `guard` then runs before `report` writes anything.

JSON shape of `GET /api/v1/fix-orders?state=open` (what the runbook of Task 19 documents):

```json
{"orders": [{"id": 3, "server": "redwood-staging", "project": "alpha", "name": "Alpha shop", "state": "open",
             "repo_url": "https://github.com/redwood/alpha-shop", "branch": "sentinel/fix-3",
             "lockfiles": ["composer.lock"],
             "items": [{"pkg": "monolog/monolog", "eco": "composer", "installed": "2.9.1", "fixed": "2.9.3",
                        "lockfile": "composer.lock", "vulns": ["CVE-2099-0101"]}],
             "created_at": "2026-11-28T09:00:00+00:00", "updated_at": "2026-11-28T09:00:00+00:00",
             "pr_url": "", "note": ""}]}
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_api_fix_orders.py
import json

import pytest

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_app, put_link
from tests.test_api_auth import H, mk

PR = "https://github.com/redwood/alpha-shop/pull-requests/12"


def setup(tmp_path):
    app, s, c = links_app(tmp_path)
    add_lockfile(c)
    put_link(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    _, tok = mk(c, ("fix",), "laptop")
    from fastapi.testclient import TestClient
    return TestClient(app), c, oid, H(tok)


def test_list_open(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.get("/api/v1/fix-orders", headers=hdr)
    assert r.status_code == 200
    (o,) = r.json()["orders"]
    assert (o["id"], o["server"], o["project"], o["state"], o["branch"]) == \
        (oid, "redwood-staging", "alpha", "open", f"sentinel/fix-{oid}")
    assert o["repo_url"] == "https://github.com/redwood/alpha-shop" and o["lockfiles"] == ["composer.lock"]
    assert set(o["items"][0]) == set(fixorders.ITEM_KEYS) and "created_by" not in json.dumps(o)
    assert tc.get("/api/v1/fix-orders?state=closed", headers=hdr).json() == {"orders": []}
    assert tc.get("/api/v1/fix-orders?state=bogus", headers=hdr).json() == {"error": "Unknown state."}


def test_scope_and_archived(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    _, links_only = mk(c, ("links",), "links only")
    assert tc.get("/api/v1/fix-orders", headers=H(links_only)).status_code == 403
    assert tc.post(f"/api/v1/fix-orders/{oid}", headers=H(links_only), json={"state": "claimed"}).status_code == 403
    c.execute("UPDATE servers SET archived_at = '2026-11-28T00:00:00+00:00' WHERE id = 1")
    c.commit()
    assert tc.get("/api/v1/fix-orders", headers=hdr).json() == {"orders": []}
    assert tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "claimed"}).status_code == 404


def test_report_flow(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    u = f"/api/v1/fix-orders/{oid}"
    assert tc.post(u, headers=hdr, json={"state": "claimed", "branch": f"sentinel/fix-{oid}"}).status_code == 200
    r = tc.post(u, headers=hdr, json={"state": "pr_open", "pr_url": PR, "note": "PR opened, tests pass"})
    assert r.status_code == 200 and r.json()["order"]["pr_url"] == PR and r.json()["order"]["state"] == "pr_open"
    a = c.execute("SELECT username, detail FROM audit WHERE action = 'fix order updated' ORDER BY id DESC").fetchone()
    assert a[0] == "api:laptop" and a[1] == f"#{oid} claimed -> pr_open {PR}"
    r = tc.post(u, headers=hdr, json={"state": "claimed"})
    assert r.status_code == 409 and r.json()["error"] == f"Fix order #{oid} is pr open; it cannot become claimed."
    assert tc.post("/api/v1/fix-orders/99999", headers=hdr, json={"state": "claimed"}).json() == \
        {"error": "Unknown fix order."}


@pytest.mark.parametrize("pr_url", ["https://evil.example.com/redwood/alpha-shop/pull-requests/1",
                                    "http://github.com/redwood/alpha-shop/pull-requests/1",
                                    "https://user@github.com/redwood/alpha-shop/pull-requests/1",
                                    "https://github.com:8443/redwood/alpha-shop/pull-requests/1",
                                    "javascript:alert(1)", "https://github.com/a b", "",
                                    "https://github.com.evil.example.com/x", "https://github.com/" + "x" * 300])
def test_report_pr_url_rules(tmp_path, pr_url):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "pr_open", "pr_url": pr_url})
    assert r.status_code == 400 and r.json() == {"error": "pr_url must be https on the host of repo_url."}
    assert c.execute("SELECT state, pr_url FROM fix_orders WHERE id = ?", (oid,)).fetchone()[:] == ("open", "")


@pytest.mark.parametrize("body,status,error", [
    ([1, 2], 400, "Body must be a JSON object."),
    ({"state": "merged"}, 400, "Unknown state."),
    ({"state": "claimed", "branch": "main"}, 400, None),
    ({"state": "claimed", "note": {"x": 1}}, 400, "note must be text."),
])
def test_report_hostile(tmp_path, body, status, error):
    tc, c, oid, hdr = setup(tmp_path)
    r = tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json=body)
    assert r.status_code == status
    assert r.json()["error"] == (error or f"branch must be sentinel/fix-{oid}.")
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0] == "open"


def test_note_is_cleaned(tmp_path):
    tc, c, oid, hdr = setup(tmp_path)
    tc.post(f"/api/v1/fix-orders/{oid}", headers=hdr, json={"state": "claimed", "note": "ok\x00<b>" + "y" * 900})
    note = c.execute("SELECT note FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0]
    assert "\x00" not in note and len(note) <= 500
```

  The `<b>` stays as text in the database; pages print it through autoescape (Task 14 partial, Task 17 page).

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_fix_orders.py`
Expected: FAIL (`assert 404 == 200` — no route yet)

- [ ] **Step 3: Implement the names in `sentinel/fixorders.py` and the two routes**

- [ ] **Step 4: Run test to verify it passes, then the API tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_api_fix_orders.py tests/test_api_auth.py tests/test_api_links.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/fixorders.py sentinel/routes/api.py tests/test_api_fix_orders.py
git commit -m "feat(links-api): fix order API for the laptop PR agent"
```

---

### Task 16: `fixorders.sync` watcher step

An order is done when the scans no longer find what it was about: every item's finding (same target, package,
installed version, one of its CVEs) is gone from `v_findings` (resolved, or its target inactive). A `pr_open`
order then becomes `merged`; an `open` or `claimed` order becomes `closed` (someone fixed it another way).

**Files:**
- Modify: `sentinel/fixorders.py` (add `item_open`, `sync`), `sentinel/watch.py` (one try block in `run_once`,
  right after the "pair candidates" block of Task 7)
- Test: `tests/test_fixorders_sync.py`

**Interfaces:**
- Consumes: view `v_findings` (open findings of active targets: `target_id`, `vuln_id`, `pkg`, `installed`);
  `servers.is_archived`; `db.audit`, `db.now`; Task 13 `create`; `watch.run_once(settings, lapi=None, mail=True)`.
- Produces:

```python
NOTE_EARLY = "Findings closed before a PR was reported."

def item_open(conn, item: dict) -> bool
    # True when item has no "tid" (an order Sentinel cannot check never closes by itself) or a v_findings row has
    # target_id = item["tid"], pkg = item["pkg"], installed = item["installed"], vuln_id IN item["vulns"]
def sync(conn) -> int
    # LIVE orders of non-archived servers whose items are all closed: pr_open -> merged, open/claimed -> closed
    # (note = NOTE_EARLY when the order has no note); updated_at = db.now(); one audit row per order
    # db.audit(conn, "sentinel", "-", "fix order updated", f"#{id} {old} -> {new} (findings closed)",
    # server_id=row["server_id"]); one commit when anything changed; returns the number of orders changed
```

  An order with an empty `items` list never closes by itself (nothing to check); the owner closes it on
  `/admin/fix-orders` (Task 17).

Watcher block (exact):

```python
        try:     # fix orders whose findings are gone: merged / closed (sentinel/fixorders.py, plan 10)
            from . import fixorders
            if n := fixorders.sync(conn):
                out["fix_orders_done"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("fix order sync failed: %s", e)
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_fixorders_sync.py
from sentinel import db, fixorders, insights, projectlinks as pl, servers, watch
from tests.links_fixture import add_lockfile, links_db, put_link


def make(c, state="open"):
    add_lockfile(c)
    put_link(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    c.execute("UPDATE fix_orders SET state = ? WHERE id = ?", (state, oid))
    c.commit()
    return oid


def resolve(c, vuln="CVE-2099-0101"):
    c.execute("UPDATE findings SET resolved_at = ? WHERE vuln_id = ?", (db.now(), vuln))
    c.commit()


def state(c, oid):
    return tuple(c.execute("SELECT state, note FROM fix_orders WHERE id = ?", (oid,)).fetchone())


def test_pr_open_becomes_merged(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    assert fixorders.sync(c) == 0 and state(c, oid) == ("pr_open", "")
    resolve(c)
    assert fixorders.sync(c) == 1 and state(c, oid)[0] == "merged"
    assert c.execute("SELECT username, detail FROM audit WHERE action = 'fix order updated'").fetchone()[:] == \
        ("sentinel", f"#{oid} pr_open -> merged (findings closed)")
    assert fixorders.sync(c) == 0


def test_open_order_closes_early(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "claimed")
    resolve(c)
    assert fixorders.sync(c) == 1 and state(c, oid) == ("closed", fixorders.NOTE_EARLY)


def test_one_open_item_keeps_the_order(tmp_path):
    s, c = links_db(tmp_path)
    add_lockfile(c, pkg="symfony/http-kernel", installed="6.4.0", fixed="6.4.2", vuln="CVE-2099-0202")
    oid = make(c, "pr_open")
    resolve(c)                                                     # monolog only
    assert fixorders.sync(c) == 0 and state(c, oid)[0] == "pr_open"


def test_new_version_with_other_cve_is_not_this_order(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    resolve(c)
    add_lockfile(c, installed="2.9.3", fixed="2.9.4", vuln="CVE-2099-0999")
    assert fixorders.sync(c) == 1 and state(c, oid)[0] == "merged"


def test_archived_and_itemless_orders_wait(tmp_path):
    s, c = links_db(tmp_path)
    oid = make(c, "pr_open")
    resolve(c)
    c.execute("UPDATE servers SET archived_at = ? WHERE id = 1", (db.now(),))
    c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, updated_at)"
              " VALUES(2, 'gamma', 'open', '[]', 'own', ?, ?)", (db.now(), db.now()))
    c.commit()
    assert fixorders.sync(c) == 0 and state(c, oid)[0] == "pr_open"


def test_watcher_runs_sync(tmp_path):
    s, c = links_db(tmp_path)
    make(c, "pr_open")
    resolve(c)
    assert watch.run_once(s, mail=False).get("fix_orders_done") == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders_sync.py`
Expected: FAIL (`AttributeError: module 'sentinel.fixorders' has no attribute 'sync'`)

- [ ] **Step 3: Implement `item_open`, `sync` and the watcher block**

- [ ] **Step 4: Run test to verify it passes, then the watcher tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_fixorders_sync.py tests/test_links_auto.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k watch`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/fixorders.py sentinel/watch.py tests/test_fixorders_sync.py
git commit -m "feat(links-api): fix orders become merged or closed when their findings are gone"
```

---

### Task 17: `/admin/fix-orders`

**Files:**
- Create: `sentinel/templates/admin_fix_orders.html`
- Modify: `sentinel/routes/linkadmin.py` (two functions, two routes), `sentinel/menu.py` (one line after
  Task 10's `READY |= {"links", "tokens"}`: `READY.add("fix_orders")              # plan 10, Task 17`),
  `tests/test_links_menu.py` (the expected list of `test_owner_sees_agent_pages`, below)
- Test: `tests/test_admin_fix_orders.py`

**Interfaces:**
- Consumes: Task 8 `register(app, h)` of `sentinel/routes/linkadmin.py`, `h.superuser_user`, `h.render`,
  `h.flash`, `h.check_csrf`, `h.client_ip`, `h.db`; Task 11 `STATES`, `LIVE`; Task 15 `public`; `_m2.html` `ic`,
  `empty`; `L.project(slug, key, tab="")`.
- Produces:

```python
# sentinel/routes/linkadmin.py
def orders(conn, limit: int = 200) -> list[dict]
    # newest first: public(conn, row) + "server_name", "archived" (bool), "created_by", "n_items", "live"
    # (state in LIVE); orders of every server, archived ones included (read-only history)
def close(conn, oid: int, by: str, ip: str) -> bool
    # LIVE order -> closed, note f"Closed by {by}.", updated_at; db.audit(conn, by, ip, "fix order closed",
    # f"#{oid} {slug}/{key}", server_id=...); commit; True. Unknown or not LIVE: False, nothing written
```

  Routes (owner only, `user = Depends(h.superuser_user)`):
  - `GET /admin/fix-orders` → `admin_fix_orders.html` with `orders = orders(conn)`.
  - `POST /admin/fix-orders/{oid}/close` form `csrf`: `close(...)` True → flash `f"Fix order #{oid} closed."`;
    False → flash `"Only an open, claimed or pr open order can be closed."` kind `"bad"`; 303 to `/admin/fix-orders`.

  `admin_fix_orders.html` (extends `base.html`, title "Fix orders"): intro line "Pull requests asked of the PR agent
  on Alix's laptop. Sentinel never pushes to a repository."; empty state `{{ empty('fix', 'No fix orders yet',
  'Managers and developers order a fix PR on the Fix tab of a project.') }}`; else one table "# | Project | Server |
  State | Packages | Ordered by | PR | Note | (close)": project linked through `L.project(o.server, o.project,
  'fix')`, state as `<span class="tag" data-test="state-{{ o.state }}">` (`.tag` exists in `sentinel/static/v2/*.css`;
  no new CSS), PR as a link `{{ ic('external') }}` when
  `o.pr_url`, and for `o.live and not o.archived` a `<form method="post" action="/admin/fix-orders/{{ o.id }}/close">`
  with the csrf field and a button `{{ ic('x') }} Close`. Archived servers' rows carry the word "archived" after the
  server name.

  New expected list in `tests/test_links_menu.py::test_owner_sees_agent_pages`:

```python
    assert [(i.key, i.url, i.icon) for i in agents.items] == [("links", "/admin/links", "link"),
                                                              ("tokens", "/admin/tokens", "key"),
                                                              ("fix_orders", "/admin/fix-orders", "fix")]
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_admin_fix_orders.py
import pytest

from tests.links_fixture import links_app
from tests.roles_fixture import as_user
from tests.test_phase45 import csrf_of

NOW = "2026-11-28T00:00:00+00:00"
PR = "https://github.com/redwood/alpha-shop/pull-requests/7"


def order(c, state="pr_open", sid=1, key="alpha", pr=PR):
    cur = c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, branch,"
                    " pr_url, updated_at) VALUES(?, ?, ?, '[]', 'dd', ?, '', ?, ?)", (sid, key, state, NOW, pr, NOW))
    c.commit()
    return cur.lastrowid


def test_owner_page(tmp_path):
    app, s, c = links_app(tmp_path)
    tc = as_user(app, "own")
    assert "No fix orders yet" in tc.get("/admin/fix-orders").text
    a = order(c)
    order(c, state="merged", sid=2, key="gamma", pr="")
    t = tc.get("/admin/fix-orders").text
    assert f'href="{PR}"' in t and 'data-test="state-pr_open"' in t and 'data-test="state-merged"' in t
    assert f'action="/admin/fix-orders/{a}/close"' in t and t.count('/close"') == 1


def test_close(tmp_path):
    app, s, c = links_app(tmp_path)
    a = order(c)
    tc = as_user(app, "own")
    tok = csrf_of(tc.get("/admin/fix-orders").text)
    r = tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/admin/fix-orders")
    assert tuple(c.execute("SELECT state, note FROM fix_orders WHERE id = ?", (a,)).fetchone()) == \
        ("closed", "Closed by own.")
    assert c.execute("SELECT detail FROM audit WHERE action = 'fix order closed'").fetchone()[0] == \
        f"#{a} redwood-staging/alpha"
    tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok})
    assert "Only an open, claimed or pr open order can be closed." in tc.get("/admin/fix-orders").text
    assert tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": "x"}).status_code == 400


@pytest.mark.parametrize("who", ["mm", "dd", "vv", "out"])
def test_owner_only(tmp_path, who):
    app, s, c = links_app(tmp_path)
    a = order(c)
    tc = as_user(app, who)
    assert tc.get("/admin/fix-orders", follow_redirects=False).status_code == 403
    tok = csrf_of(tc.get("/").text)
    assert tc.post(f"/admin/fix-orders/{a}/close", data={"csrf": tok}, follow_redirects=False).status_code == 403
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (a,)).fetchone()[0] == "pr_open"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_fix_orders.py`
Expected: FAIL (`assert 'No fix orders yet' in ...` — 404 page)

- [ ] **Step 3: Implement `orders`, `close`, the two routes, the template, the `READY` line and the new expected
  menu list**

- [ ] **Step 4: Run test to verify it passes, then menu, crawler and admin tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_admin_fix_orders.py tests/test_links_menu.py tests/test_links_crawl.py && .venv/bin/python -m pytest -q -p no:cacheprovider -k admin`
Expected: all passed; the owner now reaches `/admin/fix-orders` through the Agents group, so
`test_every_get_route_reached` needs no allow-list line for it.

- [ ] **Step 5: Commit**

```bash
git add sentinel/routes/linkadmin.py sentinel/templates/admin_fix_orders.html sentinel/menu.py tests/test_links_menu.py tests/test_admin_fix_orders.py
git commit -m "feat(links-api): owner page of fix orders"
```

---

### Task 18: Runbook `docs/runbooks/monthly-links-agent.md`

The runbook is read by an AI agent on Alix's laptop that has the `github` and `jira` skills. It only reads
GitHub and Jira; it writes nothing but suggestions into Sentinel, and the owner approves them on `/admin/links`.

**Files:**
- Create: `docs/runbooks/monthly-links-agent.md` (exact text below)
- Test: `tests/test_runbooks_links.py` (created here, extended in Task 19)

**Interfaces:**
- Consumes: `GET /api/v1/token` (Task 3: `{"name", "scopes", "expires_at", "user"}`), `GET /api/v1/links/todo`
  (Task 5 shape), `POST /api/v1/links/suggest` (Task 6: body `{"suggestions": [{"server", "project", "field",
  "value", "evidence"}]}`, answer `{"accepted", "ignored", "errors": [{"index", "error"}]}`), `projectlinks.FIELDS`,
  `ENVS`, `EVIDENCE_MAX` (300), `MAX_SUGGESTIONS` (500); Sentinel address `https://sentinel.preview.example` (the one the
  docs use).
- Produces: the runbook file.

The file (exact):

````markdown
# Runbook: the monthly links agent

Who runs it: an AI agent on Alix's laptop that has the `github` and `jira` skills.
What it does: once a month it asks Sentinel which projects lack links (repository, Jira project, owner,
environment), looks them up in GitHub and Jira, and sends **suggestions** back. Nothing changes in Sentinel until
the owner approves a suggestion on `https://sentinel.preview.example/admin/links`.
It never writes to GitHub or Jira.

## 0. Once: the token

1. The owner opens `https://sentinel.preview.example/admin/tokens`, creates a token named `links agent` with the scope
   `links` (90 days), and confirms with a fresh TOTP code. The page shows the token once.
2. On the laptop, save it in a file only Alix can read, never in a repository:

```bash
install -d -m 700 ~/.config/sentinel
( umask 077; printf 'export SENTINEL_API_TOKEN=%s\nexport SENTINEL_URL=https://sentinel.preview.example\n' \
    "<paste the token here>" > ~/.config/sentinel/links.env )
```

Rules for the token: never print it, never put it in a commit, a PR, a Jira comment, a chat or a log. If it leaks,
the owner revokes it on `/admin/tokens` and makes a new one.

## 1. Schedule

Day 1 of every month, 09:00 Europe/Bucharest. As a DSH scheduled task (new session each time):

```text
DTSTART;TZID=Europe/Bucharest:20261201T090000
RRULE:FREQ=MONTHLY;BYMONTHDAY=1
```

Prompt of the task: `Follow docs/runbooks/monthly-links-agent.md in /home/alix/web/sentinel.`

## 2. Check the token

```bash
. ~/.config/sentinel/links.env
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/token"
```

Answer: `{"name": "links agent", "scopes": ["links"], "expires_at": "2027-02-26T09:00:00+00:00", "user": "alix"}`.
A 401 means the token is unknown, expired or revoked: stop and tell Alix. When `expires_at` is less than 14 days
away, tell Alix so the owner makes a new token before the next run.

## 3. Get the work list

```bash
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/links/todo" > /tmp/links-todo.json
```

Shape:

```json
{"generated_at": "2026-12-01T07:00:01+00:00",
 "projects": [{"server": "redwood-staging", "project": "alpha", "name": "Alpha shop", "path": "/var/www/docker/alpha",
               "kind": "magento2", "git_remote": "github.com/redwood/alpha-shop", "sites": ["alpha.preview.example"],
               "known": {"owner": "", "repo_url": "", "jira_key": "", "pair": "", "env": "", "notes": ""},
               "missing": ["owner", "repo_url", "jira_key", "env"],
               "hints": {"authors": ["Ana Author"], "pair_candidates": []}}]}
```

Only projects with something missing are listed (add `?all=1` to see every project). A field that already has a
pending suggestion is not in `missing`.

## 4. Look each missing field up

Work project by project. Suggest a value only when you found evidence for it; when unsure, suggest nothing. The
evidence is one short sentence (at most 300 characters) that tells the owner where the value comes from.

- `repo_url`: with the `github` skill, open the repository named by `git_remote` (`github.com/<workspace>/<repo>`).
  When it exists, suggest `https://github.com/<workspace>/<repo>` (https, no `.git`, no user name), evidence
  `git remote of the project; repository exists in GitHub`. When `git_remote` is empty, search GitHub for the
  project name and the site names; suggest only when exactly one repository matches, and name the match in the evidence.
- `jira_key`: with the `jira` skill, search the Jira projects (example.atlassian.net) for the project name, the site
  name and the repository name. Suggest the key (upper case, like `SLV2`) only when one project clearly matches;
  evidence `Jira project "<name>" (<key>) matches <what>`.
- `owner`: the person responsible for the project, as a plain name (at most 80 characters). Take the lead of the
  Jira project when there is one (evidence `lead of Jira project <key>`); else the most frequent name in
  `hints.authors` that is a Redwood colleague (evidence `most commits in the repository`). Owner names are shown only
  to Redwood staff in Sentinel.
- `env`: one of `production`, `staging`, `dev`, from the site names: a host with `preview`, `staging` or `stage` is
  `staging`; a host with `dev.` or `-dev` is `dev`; the customer's public domain is `production`. When the sites
  disagree or are empty, suggest nothing.
- `pair` (the same shop on another server): Sentinel suggests these by itself from equal git remotes. Suggest one only
  when GitHub shows that two projects of the list deploy the same repository and Sentinel did not list it;
  value `<server>/<project>`, evidence `same repository <workspace>/<repo>`.

## 5. Send the suggestions

Write all suggestions into one file (at most 500 per call; split into more calls when there are more):

```json
{"suggestions": [
  {"server": "redwood-staging", "project": "alpha", "field": "repo_url",
   "value": "https://github.com/redwood/alpha-shop",
   "evidence": "git remote of the project; repository exists in GitHub"},
  {"server": "redwood-staging", "project": "alpha", "field": "jira_key", "value": "SLV2",
   "evidence": "Jira project \"Alpha shop\" (SLV2) matches the project name"}]}
```

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data @/tmp/links-suggestions.json "$SENTINEL_URL/api/v1/links/suggest"
```

Answer: `{"accepted": 2, "ignored": 0, "errors": []}`. `ignored` counts values Sentinel already has or already holds
as pending. Each entry of `errors` names the position (`index`, from 0) and the reason, for example
`{"index": 1, "error": "Unknown server or project."}`; fix those entries and send only them again. A 400 with
`{"error": "Send {\"suggestions\": [...]}."}` means the file is not in the shape above. A 429 means too many calls:
wait 60 seconds.

## 6. Finish

Delete `/tmp/links-todo.json` and `/tmp/links-suggestions.json`. Tell Alix in two lines: how many suggestions were
accepted, how many projects still lack links, and the page to review: `https://sentinel.preview.example/admin/links`.
````

- [ ] **Step 1: Write the failing test**

```python
# tests/test_runbooks_links.py
import re
from pathlib import Path

from tests.links_fixture import links_app

ROOT = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def api_paths(text):
    return {p.rstrip("/") for p in re.findall(r"\$SENTINEL_URL(/api/v1/[a-z/-]+)", text)}


def check(tmp_path, name, must):
    text = (ROOT / "docs" / "runbooks" / name).read_text()
    app, s, c = links_app(tmp_path)
    routes = {r.path for r in app.routes}
    used = api_paths(text)
    assert used, name
    for p in used:
        assert p in routes or p + "/{oid}" in routes, p
    assert not TOKEN.search(text), "a token value in a runbook"
    for word in must:
        assert word in text, word
    return text


def test_monthly_links_runbook(tmp_path):
    check(tmp_path, "monthly-links-agent.md",
          ("SENTINEL_API_TOKEN", "BYMONTHDAY=1", "Europe/Bucharest", "/api/v1/links/todo", "/api/v1/links/suggest",
           "`github`", "`jira`", "/admin/links"))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_runbooks_links.py`
Expected: FAIL (`FileNotFoundError: … docs/runbooks/monthly-links-agent.md`)

- [ ] **Step 3: Write `docs/runbooks/monthly-links-agent.md` with the exact text above**

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_runbooks_links.py`
Expected: 1 passed

- [ ] **Step 5: Commit**

```bash
git add docs/runbooks/monthly-links-agent.md tests/test_runbooks_links.py
git commit -m "feat(links-api): runbook of the monthly links agent"
```

---

### Task 19: Runbook `docs/runbooks/fix-orders-agent.md`

Sentinel holds no repository write credential (design D12): the PR is made on Alix's laptop, with Alix's GitHub
access, by an AI agent that follows this runbook. The security review is a step of the runbook, not a tool of
Sentinel; this plan installs nothing.

**Files:**
- Create: `docs/runbooks/fix-orders-agent.md` (exact text below)
- Modify: `tests/test_runbooks_links.py` (append one test)

**Interfaces:**
- Consumes: Task 15 `GET /api/v1/fix-orders?state=open` (shape in Task 15), `POST /api/v1/fix-orders/{oid}` (body
  `{"state": "claimed" | "pr_open" | "closed", "branch", "pr_url", "note"}`, answer `{"order": {…}}`, errors 400 /
  404 `"Unknown fix order."` / 409 `"Fix order #<id> is <state>; it cannot become <state>."`), `ERR_PR` text, Task 13
  `branch_of` (`sentinel/fix-<id>`), Task 16 (`merged` is set by Sentinel only).
- Produces: the runbook file.

The file (exact):

````markdown
# Runbook: the fix orders agent (security update pull requests)

Who runs it: an AI agent on Alix's laptop that has the `github` skill and git access to the Redwood repositories.
What it does: it takes the **fix orders** that managers and developers create with "Order a fix PR" on a project's
Fix tab in Sentinel, updates the listed packages in the project's lockfiles, reviews its own diff for security,
opens **one pull request per order**, and reports the PR link back to Sentinel.
Sentinel never pushes to a repository and never opens a PR itself.

## 0. Once: the token

The owner creates on `https://sentinel.preview.example/admin/tokens` a token named `fix agent` with the scope `fix`
(90 days, fresh TOTP code). Save it on the laptop, never in a repository:

```bash
install -d -m 700 ~/.config/sentinel
( umask 077; printf 'export SENTINEL_API_TOKEN=%s\nexport SENTINEL_URL=https://sentinel.preview.example\n' \
    "<paste the token here>" > ~/.config/sentinel/fix.env )
```

Never print the token and never put it in a commit, a PR, a chat or a log. A leaked token: the owner revokes it on
`/admin/tokens`.

## 1. When to run

When Alix asks, or when the Admin menu of Sentinel shows a number next to "Fix orders". As a DSH scheduled task
(optional, weekdays at 10:00):

```text
DTSTART;TZID=Europe/Bucharest:20261201T100000
RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR
```

Prompt of the task: `Follow docs/runbooks/fix-orders-agent.md in /home/alix/web/sentinel.`

## 2. Rules

1. One pull request per order, from the branch `sentinel/fix-<id>` (the `branch` field) to the default branch.
2. Never push to the default branch, never force-push, never merge the PR yourself, never delete branches.
3. Change only lockfiles. Change a manifest (`composer.json`, `package.json`, …) only when the lockfile cannot reach
   the fixed version without it, never across a major version, and say so in the PR text.
4. Never run the project's install scripts or plugins (`--no-scripts`, `--no-plugins`, `--ignore-scripts`).
5. Never set the state `merged`: Sentinel sets it when the scans stop finding the vulnerabilities.
6. Never put the token, a password, a customer's data or a server path that is not in the order into a PR.

## 3. Get the open orders

```bash
. ~/.config/sentinel/fix.env
curl -fsS -H "Authorization: Bearer $SENTINEL_API_TOKEN" "$SENTINEL_URL/api/v1/fix-orders?state=open" > /tmp/fix-orders.json
```

Shape:

```json
{"orders": [{"id": 3, "server": "redwood-staging", "project": "alpha", "name": "Alpha shop", "state": "open",
             "repo_url": "https://github.com/redwood/alpha-shop", "branch": "sentinel/fix-3",
             "lockfiles": ["composer.lock"],
             "items": [{"pkg": "monolog/monolog", "eco": "composer", "installed": "2.9.1", "fixed": "2.9.3",
                        "lockfile": "composer.lock", "vulns": ["CVE-2099-0101"]}],
             "created_at": "2026-11-28T09:00:00+00:00", "updated_at": "2026-11-28T09:00:00+00:00",
             "pr_url": "", "note": ""}]}
```

`lockfile` is the path relative to the project's directory on the server; it is normally the same path in the
repository. Other states: `?state=claimed`, `?state=pr_open`, `?state=live` (all three).

## 4. For each order, one at a time

Set `ID` to the order's `id`, then:

**a. Claim it**

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"claimed\", \"branch\": \"sentinel/fix-$ID\", \"note\": \"PR agent is working on it.\"}" \
     "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

A 409 means another run has it: skip the order.

**b. Branch**

```bash
WORK=$(mktemp -d); git clone --quiet "<repo_url>" "$WORK/repo" && cd "$WORK/repo"
git switch -c "sentinel/fix-$ID"
```

Find each `lockfile` with `git ls-files`; when the path is not in the repository, look for the one file of that name
whose directory matches the project; when there are several or none, leave the item out and say so in the PR text.

**c. Update, per ecosystem (in the lockfile's directory)**

- `composer`: `composer update <pkg> [<pkg> …] --with-dependencies --no-install --no-scripts --no-plugins`
- `npm` (`package-lock.json`): `npm install --package-lock-only --ignore-scripts <pkg>@<fixed>`
- `npm` (`yarn.lock`): `yarn up <pkg>@<fixed>` (Yarn 2+) or `yarn upgrade <pkg>@<fixed> --ignore-scripts` (Yarn 1)
- `npm` (`pnpm-lock.yaml`): `pnpm update --lockfile-only <pkg>@<fixed>`
- any other: the ecosystem's own tool, lockfile only; when unsure, leave the item out.

Then check every item: the version in the lockfile is the `fixed` version or newer. An item that did not reach it
stays in the PR text under "Not updated" with the reason the tool printed.

**d. Security review (before any push)**

Review your own diff (`git diff --stat` and `git diff`). When a security review skill is installed on the laptop
(for example `cloudflare/security-audit-skill`, MIT licence), run it on this diff; else read the diff yourself.
Look for: packages added or removed that are not in the order; a package source or dist URL that is not the
ecosystem's usual registry; new install scripts, plugins or binaries; a version that went down; files changed that
are not lockfiles (or the one allowed manifest change). Write the result in the PR text under the heading
"Security review". When the review finds something you cannot explain, do not push: report
`{"state": "claimed", "note": "Security review stopped the PR: <what>"}` and tell Alix.

**e. Commit and push the branch**

```bash
git add -A && git commit -m "Security updates from Sentinel fix order #$ID"
git push -u origin "sentinel/fix-$ID"
```

**f. Open the pull request** with the `github` skill: source `sentinel/fix-$ID`, destination the default branch,
title `Sentinel fix order #<id>: security updates for <name>`, description from the template in section 5.

**g. Report the PR**

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"pr_open\", \"branch\": \"sentinel/fix-$ID\", \"pr_url\": \"<PR link>\", \"note\": \"<n> of <m> packages updated.\"}" \
     "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

The PR link must be `https` on the host of `repo_url` (for GitHub
`https://github.com/<workspace>/<repo>/pull-requests/<n>`); else Sentinel answers 400
`{"error": "pr_url must be https on the host of repo_url."}`.

**h. Nothing to change?** When no item could be updated, push nothing and report:

```bash
curl -fsS -X POST -H "Authorization: Bearer $SENTINEL_API_TOKEN" -H "Content-Type: application/json" \
     --data "{\"state\": \"closed\", \"note\": \"No update possible: <reason>\"}" "$SENTINEL_URL/api/v1/fix-orders/$ID"
```

**i. Clean up**: `cd / && rm -rf -- "$WORK"` (check that `$WORK` is the `mktemp` directory first).

## 5. PR text template

```markdown
Sentinel fix order #<id> for <name> (<server>/<project>).

## Updated
| Package | From | To | Lockfile | Fixes |
|---|---|---|---|---|
| monolog/monolog | 2.9.1 | 2.9.3 | composer.lock | CVE-2099-0101 |

## Not updated
- <package>: <reason> (or "Nothing.")

## Security review
<tool used, or "Read the diff by hand">. <what was checked>. <result: "No concern." or the finding>.

## How to test
Deploy the branch on staging, run the usual checks of the shop. Sentinel marks the order merged after the next scan
no longer finds these vulnerabilities.

Made by the Sentinel fix orders agent. Do not merge without a human review.
```

## 6. After the run

Delete `/tmp/fix-orders.json`. Tell Alix: which orders got a PR (with the links), which were skipped and why.
Sentinel shows the PR link on the project's Overview and Fix tab, and on `/admin/fix-orders`.
````

- [ ] **Step 1: Write the failing test**

```python
# tests/test_runbooks_links.py (append)
def test_fix_orders_runbook(tmp_path):
    text = check(tmp_path, "fix-orders-agent.md",
                 ("SENTINEL_API_TOKEN", "sentinel/fix-$ID", "## Security review", "cloudflare/security-audit-skill",
                  "Never push to the default branch", "One pull request per order"))
    assert '"state": "merged"' not in text and '\\"state\\": \\"merged\\"' not in text   # only Sentinel sets merged
    for state in ("claimed", "pr_open", "closed"):
        assert f'\\"state\\": \\"{state}\\"' in text, state
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_runbooks_links.py`
Expected: FAIL (`FileNotFoundError: … docs/runbooks/fix-orders-agent.md`)

- [ ] **Step 3: Write `docs/runbooks/fix-orders-agent.md` with the exact text above**

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_runbooks_links.py`
Expected: 2 passed

- [ ] **Step 5: Commit**

```bash
git add docs/runbooks/fix-orders-agent.md tests/test_runbooks_links.py
git commit -m "feat(links-api): runbook of the fix orders agent"
```

---

### Task 20: Close-out: scope leaks, crawler, whole suite

**Files:**
- Test: `tests/test_links_scope_leaks.py`

**Interfaces:**
- Consumes: everything above; `tests/roles_fixture.as_user`, `make_client`, `user`; `tests/test_api_auth.mk`, `H`;
  `tests.links_fixture` (`links_app`, `put_link`, `add_lockfile`); `tests/test_links_crawl.crawl`, `ROUTE_ALLOW`,
  `KNOWN`; `tests/seed_rich.rich_app`.
- Produces: no new names.

- [ ] **Step 1: Write the test**

```python
# tests/test_links_scope_leaks.py
import logging

import pytest
from fastapi.testclient import TestClient

from sentinel import fixorders, insights, projectlinks as pl, servers
from tests.links_fixture import add_lockfile, links_app, put_link
from tests.roles_fixture import as_user, make_client
from tests.test_api_auth import H, mk
from tests.test_phase45 import csrf_of

SECRET = ("Ana Owner", "Internal seed note", "Ana Secret-Author", "meridian/gamma")
PAGES = ("/s/redwood-staging/project/alpha", "/s/redwood-staging/project/alpha/fix", "/s/redwood-staging/",
         "/admin/links", "/admin/tokens", "/admin/fix-orders")


def seeded(tmp_path):
    app, s, c = links_app(tmp_path)
    put_link(c, owner="Ana Owner", notes="Internal seed note", pair_server_id=2, pair_key="gamma", jira_key="SLV2")
    add_lockfile(c)
    oid = fixorders.create(c, servers.get(c, 1), "alpha", insights.snapshot(c, 1).areas_by_key["alpha"],
                           pl.get(c, 1, "alpha"), "dd", "-")
    return app, s, c, oid


@pytest.mark.parametrize("who", ["vv", "out"])
def test_links_scope_leaks(tmp_path, who):
    app, s, c, oid = seeded(tmp_path)
    make_client(c, who)                                    # a client account: staff 0
    tc = as_user(app, who)
    for url in PAGES:
        t = tc.get(url, follow_redirects=True).text
        for word in SECRET:
            assert word not in t, (who, url, word)
    fix = tc.get("/s/redwood-staging/project/alpha/fix", follow_redirects=True).text
    assert "by dd" not in fix and ">dd<" not in fix
    assert tc.get("/s/redwood-staging/project/alpha", follow_redirects=False).status_code == (200 if who == "vv" else 404)


def test_developer_orders_only_his_projects(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    put_link(c, key="beta", repo_url="https://github.com/redwood/beta")
    tc = as_user(app, "dd")
    t = tc.get("/s/redwood-staging/project/beta/fix").text            # S10: view tabs open, the action does not
    assert 'data-test="order-fix"' not in t
    r = tc.post("/s/redwood-staging/project/beta/fix-order", data={"csrf": csrf_of(t), "server_id": "1"},
                follow_redirects=False)
    assert r.status_code == 403 and c.execute("SELECT COUNT(*) FROM fix_orders").fetchone()[0] == 1


def test_token_never_opens_the_new_session_routes(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    _, tok = mk(c, ("links", "fix"), "laptop")
    tc = TestClient(app, follow_redirects=False)
    for method, url in (("get", "/admin/links"), ("get", "/admin/tokens"), ("get", "/admin/fix-orders"),
                        ("post", f"/admin/fix-orders/{oid}/close"), ("post", "/admin/links/decide"),
                        ("post", "/admin/tokens"), ("post", "/s/redwood-staging/project/alpha/fix-order"),
                        ("get", "/s/redwood-staging/project/alpha/fix"), ("post", "/actions/propose")):
        r = getattr(tc, method)(url, headers=H(tok))
        assert r.status_code in (303, 401, 403) and r.status_code != 200, (method, url, r.status_code)
    assert c.execute("SELECT state FROM fix_orders WHERE id = ?", (oid,)).fetchone()[0] == "open"


def test_session_never_opens_the_fix_api(tmp_path):
    app, s, c, oid = seeded(tmp_path)
    tc = as_user(app, "own")
    assert tc.get("/api/v1/fix-orders").status_code == 401
    assert tc.post(f"/api/v1/fix-orders/{oid}", json={"state": "closed"}).status_code == 401
    assert tc.get("/s/redwood-staging/api/v1/fix-orders").status_code == 404


def test_token_value_never_logged(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    app, s, c, oid = seeded(tmp_path)
    _, tok = mk(c, ("fix",), "laptop")
    tc = TestClient(app)
    tc.get("/api/v1/fix-orders", headers=H(tok))
    tc.post(f"/api/v1/fix-orders/{oid}", headers=H(tok), json={"state": "claimed", "note": tok})
    tc.get("/api/v1/fix-orders", headers=H(tok[:-1] + "x"))
    rows = " ".join(" ".join(str(v) for v in r) for r in c.execute("SELECT * FROM audit"))
    assert tok not in rows and tok not in caplog.text and tok[:-1] not in rows
```

  The note equal to the token (a careless agent) is stored as text but never reaches the audit row: the audit detail
  of Task 15 holds the states and the PR link only. In `test_links_scope_leaks`, the `"dd"` check is the
  `created_by` of the Fix tab: a client reads "your team" (Task 14), never a colleague's user name.

- [ ] **Step 2: Run it**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_scope_leaks.py`
Expected: all passed. A failure is a leak or a route that opens with the token: fix the task that owns the page
(Tasks 8, 9, 12, 14, 17) or `guard` (Task 3), not the test.

- [ ] **Step 3: Crawler and route checks**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_crawl.py tests/test_style.py tests/test_scope_leaks.py`
Expected: all passed; `KNOWN` is empty; every `/admin/*` page of this plan is reached by the owner; the three
`/api/v1/*` GET routes are in `ROUTE_ALLOW`.

- [ ] **Step 4: Whole suite, probe untouched**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider && git diff --stat 3efb823 -- probe/ && grep -n "PROBE_VERSION" probe/*.py | head -3`
Expected: all passed; no line of `probe/` changed; `PROBE_VERSION = "1.9.0"` unchanged.

- [ ] **Step 5: Deployable check**

Run: `.venv/bin/python -c "import tempfile, pathlib; from sentinel import db; p = pathlib.Path(tempfile.mkdtemp()) / 's.db'; c = db.connect(p); db.migrate_links_api(c); print(sorted(r[0] for r in c.execute(\"SELECT name FROM sqlite_master WHERE name IN ('api_tokens', 'link_suggestions', 'project_links', 'fix_orders')\")))"`
Expected: `['api_tokens', 'fix_orders', 'link_suggestions', 'project_links']` (`db.connect` (db.py:410) runs
`_setup`, which calls `migrate_links_api` since Task 1; the second call is a no-op on the same file).

- [ ] **Step 6: Commit**

```bash
git add tests/test_links_scope_leaks.py
git commit -m "feat(links-api): scope leak and token tests for links and fix orders"
```

---

## Self-review checklist

| Design section / rule | Covered by |
|---|---|
| §8.1 DDL `api_tokens`, `link_suggestions`, `project_links`, `fix_orders`; `servers.env` idempotent (rule 10) | Task 1 |
| §15 tokens: `sa_` prefix, hash only, scopes `links`/`fix`, expiry, revoke, rate limit, constant-time compare | Tasks 2, 3, 9 |
| §15 token never opens session/CSRF/TOTP routes; session never opens the API; `/s/<slug>/api/…` 404 | Tasks 3, 20 |
| §15 token value in no log, audit row or page after creation | Tasks 3, 9, 20 |
| §15 `GET /api/v1/links/todo` shape | Task 5 |
| §15 `POST /api/v1/links/suggest` + hostile ingest test (§17) | Task 6 |
| §15 automatic pairs from one git remote; rejected never returns; archived skipped (§8.3) | Task 7 |
| §15 owner review `/admin/links`, server env; §10 Admin pages owner only | Tasks 8, 10 |
| §15 `/admin/tokens` with fresh TOTP | Task 9 |
| §9.1 crawler: every GET route reached or allowed | Tasks 10, 17, 20 |
| §9.2 `Hub.links`; Overview links box; §10 / S14 owner, pair, `updated_by` staff only | Tasks 11, 12, 20 |
| §10 "Create a fix order": owner, manager, developer assigned; viewer no; archived read-only | Tasks 11, 14, 20 |
| §15 fix order items `pkg, eco, installed, fixed, lockfile, vulns` from `fixplan` | Task 13 |
| §15 "Order a fix PR" on the Fix tab, PR link on Overview and Fix tab | Tasks 12, 14 |
| §15 `GET /api/v1/fix-orders?state=open`, `POST /api/v1/fix-orders/<id>`, `pr_url` https on repo host | Task 15 |
| §15 `fixorders.sync` sets `merged`; §8.3 own watcher try block | Task 16 |
| §15 `/admin/fix-orders` | Task 17 |
| §15 runbook monthly links agent (schedule day 1 09:00 Europe/Bucharest, `SENTINEL_API_TOKEN`) | Task 18 |
| §15 runbook fix orders agent (one PR per order, `sentinel/fix-<id>`, never default branch, Security review step, installs nothing) | Task 19 |
| D12 / §18: Sentinel holds no repo write credential, opens no PR | Tasks 15, 19 (no git code anywhere) |
| Plan 07 consumes `project_links.env`: created here with `env` column, values `ENVS` | Tasks 1, 4, 8 |
| §3 rules: CSP (no inline script/style), csrf + audit on every write, tests first, probe 1.9.0 untouched | every task; Task 20 steps 3-4 |
| §17 per-role page tests, scope-leak test | Tasks 12, 14, 17, 20 |
| Suite green and deployable after every task | Step 4 of every task; Task 20 |

