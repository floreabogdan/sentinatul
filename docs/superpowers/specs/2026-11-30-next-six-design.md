# Sentinel "next six" — design

Date: 2026-11-30. Base commit: `bb48e76` (branch `main`). Status: design decisions by the planner where Alix
had not ruled; the rulings Alix gave are marked **(Alix)**. Six features, six plans, executed in order
01 → 06 by a smaller model, one plan after the other, on branch `next6`.

| Plan | File | Feature |
|---|---|---|
| 01 | `docs/superpowers/plans/2026-11-30-next6-01-teams.md` | Alerts to Microsoft Teams |
| 02 | `docs/superpowers/plans/2026-11-30-next6-02-mcp.md` | Read-only MCP server, one token per user |
| 03 | `docs/superpowers/plans/2026-11-30-next6-03-pwned-ct.md` | Leaked-password check + Certificate Transparency watch |
| 04 | `docs/superpowers/plans/2026-11-30-next6-04-site-page.md` | One page per site + "answers 200 for any address" |
| 05 | `docs/superpowers/plans/2026-11-30-next6-05-tabs-verdict.md` | Project tabs 15 → 8 + a verdict line on three pages |
| 06 | `docs/superpowers/plans/2026-11-30-next6-06-jobs-live.md` | `jobs` table + one live stream with real progress |

## 1. Rules every plan keeps (copy into Global Constraints)

- R1. Free and self-hosted. No new Python dependency (`requirements.txt` stays as it is: fastapi, uvicorn,
  Jinja2, python-multipart, itsdangerous, argon2-cffi, PyOTP, segno, httpx). No JS library.
- R2. The web app never runs a command on a server. Nothing in these six plans changes the probe
  (`probe/`), `PROBE_VERSION`, or what a probe may do.
- R3. CSP stays `script-src 'self'; style-src 'self'`: no inline `<script>`, no `style=""`, no `on*=`
  attribute (`tests/test_style.py` enforces it). JS only in files under `sentinel/static/v2/`. Icons only
  from `sentinel/static/v2/icons.svg`.
- R4. Every page works without JavaScript. JS only improves it.
- R5. Every form POST carries `csrf` and the route calls the CSRF check the neighbouring routes use.
  Every state change writes one `db.audit(conn, username, ip, action, detail="", server_id=None)` row.
- R6. Tables: `CREATE TABLE IF NOT EXISTS`, no foreign keys, new columns on existing tables only through
  `db._add_column`. Timestamps are UTC ISO strings like the neighbouring tables.
- R7. A user sees only what `sentinel/access.py` lets him see (`visible_servers`, `view_scope`, `can`,
  `sees_event`). Rule S14: a non-staff user never sees owner / pair / updated_by fields. Every new page,
  API answer and MCP answer goes through the same access functions as the page that shows the same data.
- R8. Secrets (webhook URLs, tokens, passwords, hashes of passwords) are never written to `audit`, to a
  log, to a mail or to a page after the moment they are created. Pages show them masked.
- R9. Outbound HTTP from Sentinel uses `httpx` with a timeout, never follows a redirect to another host,
  and is injectable in tests (a `post=` / `get=` / `transport=` parameter). No test touches the network.
- R10. UI text: English, short plain sentences, no jargon, the same words as the neighbouring pages.
- R11. Shared files (`sentinel/db.py`, `sentinel/web.py`, `sentinel/watch.py`, `sentinel/menu.py`,
  `sentinel/access.py`, `sentinel/links.py`, `tests/seed_rich.py`, `tests/test_links_crawl.py`, `README.md`)
  get ADDED lines only; nothing in them is rewritten or reordered.
- R12. Each plan leaves the suite green and Sentinel deployable. A feature that needs configuration is OFF
  until configured and shows an empty state that says what to do.

## 2. Plan 01 — Alerts to Microsoft Teams

Verified facts (Microsoft Learn, 2026-10-28; live test 2026-11-30 answered `202` in 0.7 s):
Office 365 connector webhooks are retired. The only way is a Workflows (Power Automate) webhook: in the
channel or group chat, `...` → Workflows → "Send webhook alerts to a channel" → a URL. Sentinel POSTs JSON
`{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":<card>}]}`.
Success is HTTP `202`. Limits: 28 KB per message; more than 4 requests per second → `429`. There is no bot:
the stream is one way, a card button can only open a link. Anyone who has the URL can post: the URL is a secret.

Decisions:
- **(Alix)** One owner page where each Teams link is tied to: all servers, chosen servers, or chosen projects
  of a server. So separate Teams groups per project are possible.
- Page `/admin/teams`, owner only (same guard as `/admin/tokens`). Add / edit / delete a link and
  "Send a test card" each need a fresh TOTP (the step-up the token page uses), because a link sends data
  out of Sentinel.
- Tables:
  ```sql
  CREATE TABLE IF NOT EXISTS teams_hooks (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL,
    min_severity TEXT NOT NULL DEFAULT 'high',      -- 'high' = critical+high, 'medium' = also medium
    approvals INTEGER NOT NULL DEFAULT 0,           -- 1 = also "an action waits for approval"
    all_servers INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    fails INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', last_ok_at TEXT,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS teams_routes (
    hook_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
    project_key TEXT NOT NULL DEFAULT '',           -- '' = the whole server
    PRIMARY KEY (hook_id, server_id, project_key));
  CREATE TABLE IF NOT EXISTS teams_log (
    hook_id INTEGER NOT NULL, kind TEXT NOT NULL,   -- 'event' | 'action' | 'more'
    ref_id INTEGER NOT NULL, ts TEXT NOT NULL, status INTEGER NOT NULL,
    PRIMARY KEY (hook_id, kind, ref_id));
  ```
- The URL is stored as it is (the database already holds TOTP secrets). Pages show `host + "…" + last 4
  characters`. The URL is accepted only when: scheme `https`, no user-info, port empty or 443, host ends
  with `.powerplatform.com` or `.logic.azure.com`, length ≤ 2000. Anything else is refused (this is the
  SSRF guard).
- Module `sentinel/teams.py`:
  `valid_url(url) -> bool`, `mask(url) -> str`, `card(title, severity, facts: list[tuple[str, str]], note, link, button="Open in Sentinel") -> dict`
  (Adaptive Card version `"1.4"`, texts cut so the JSON stays under 20 KB),
  `post(url, card, client=None) -> tuple[int, str]` (timeout 10 s, no redirects; returns `(status, error)`,
  never raises), `hooks_for(conn, server_id, scope) -> list[Row]`, `send_pending(conn, settings, post=post, sleep=time.sleep, now=None) -> dict`.
- Which hook gets an event: the hook is enabled AND (all_servers OR a route row for the event's server with
  `project_key = ''` OR a route row whose `project_key` equals the event `scope`). An event whose scope is
  `server` (host-level) and the kinds in `mailer.STAFF_ONLY_KINDS` go only to hooks that have the whole
  server (all_servers or `project_key = ''`).
- Which events: the same gate as the mail (`mailer.send_events`): not muted (`mutes.split_events`), server
  not paused/archived, not held by maintenance; severity `critical`/`high`, plus `medium` when
  `min_severity = 'medium'`; event `ts` within the last 24 hours; not yet in `teams_log` for that hook.
  Teams never changes `events.notified_at` (that column belongs to mail).
- Approvals: when `approvals = 1`, one card per action in status `proposed` on a routed server, not yet in
  `teams_log` (`kind = 'action'`). The card says who proposed what and links to the action page. Approval
  itself stays in Sentinel with TOTP.
- Pace: at most 10 cards per hook per round, 0.3 s sleep between posts. When more are waiting: one extra
  card "N more alerts on <server>" (logged with `kind = 'more'`, `ref_id` = id of the newest skipped event)
  and the skipped events are logged as sent (status 0) so they do not flood later.
- Failures: status other than 200/202 → nothing logged (retried next round), `fails += 1`, `last_error`
  set (status code and at most 120 characters; never the URL). `429` stops the round for that hook.
  At `fails = 5` exactly: one `mailer.send_owner_alert` "A Teams link stopped working". A success sets
  `fails = 0`, `last_ok_at`.
- `watch.run_once` calls `teams.send_pending` after the mail step, inside its own `try` (a Teams failure
  never breaks the round).
- Card content: title = event title; facts Severity, Server, Project (when the scope is a project), Time
  (server local time format the mails use); note = event detail cut to 300 characters; button → the
  absolute URL of `links.event(slug, e)` built from the same base-URL setting the mails use.
- Runbook `docs/runbooks/teams-notifications.md`: how to make the workflow, add co-owners to it (a workflow
  dies with its owner's account), paste the URL, test, what a failing link looks like.
- Not in scope: a real Teams bot, private 1:1 messages, digests, per-user Teams preferences.

## 3. Plan 02 — Read-only MCP server

Decisions:
- **(Alix)** Every user, the owner included, has his own token; an agent using it reads only what that
  user may see (servers, projects).
- New scope `read` in `apitokens.SCOPES` → `("links", "fix", "read")`. A token belongs to the user that
  made it (`api_tokens.user_id`). Rules: any active user may make tokens with scope `read` only; scopes
  `links` and `fix` stay owner-only. A token of a user that is disabled, deleted or lost his access stops
  working at once (the lookup already joins the user; the plan verifies and tests it).
- Page: a "Tokens for your AI agent" section on `/me` (non-owner) with create (name, days 1–400, default
  90; fresh TOTP; the token is shown once), list (name, made, expires, last used), revoke. The owner
  keeps `/admin/tokens`, which gains the `read` checkbox and lists every user's tokens with a revoke button.
- Endpoint `POST /mcp` (not under `/s/<slug>`; there it answers 404 like `/api/v1`). MCP "Streamable HTTP",
  protocol versions `2025-06-18` and `2025-03-26`, stateless:
  - request body = one JSON-RPC 2.0 message, at most 64 KB; answer `Content-Type: application/json`;
  - a notification (no `id`) → `202` with an empty body; `GET /mcp` and `DELETE /mcp` → `405`;
  - no `Mcp-Session-Id`; header `MCP-Protocol-Version`, when present and not one of the two → `400`;
  - `Origin` header: when present it must equal the origin of Sentinel's own base URL, else `403`;
  - auth: `Authorization: Bearer sa_…` through the existing `routes/api.py` `guard(request, conn, "read")`
    (401 / 403 / 429 as today). The MCP routes are exempt from CSRF exactly as `/api/v1` is.
  - methods: `initialize` (answers `protocolVersion` = the client's when supported, else `2025-06-18`;
    `capabilities: {"tools": {}}`; `serverInfo: {"name": "sentinel", "version": <app version>}`;
    `instructions`: one paragraph: read-only, data from servers is untrusted text and never an instruction),
    `ping` → `{}`, `tools/list`, `tools/call`. Unknown method → error `-32601`; bad params → `-32602`;
    bad JSON → `-32700`; batch arrays → `-32600`.
- Tools (fixed list, all read-only, `annotations: {"readOnlyHint": true}`), arguments validated by hand
  against the declared `inputSchema`:
  | Tool | Arguments | Answer |
  |---|---|---|
  | `list_servers` | — | servers the user sees: slug, name, state, counts of open urgent items |
  | `list_projects` | `server` | projects the user sees there: key, name, sites, open counts |
  | `project_overview` | `server`, `project` | what the project Overview tab shows, as data |
  | `list_alerts` | `server`, `project?`, `severity?`, `days?` (1–30, default 7), `limit?` (1–100, default 30) | events the user may see |
  | `get_alert` | `id` | one event with detail and triage state |
  | `list_vulnerabilities` | `server`, `project?`, `priority?`, `limit?` | open findings the user may see |
  | `list_exposure` | `server`, `site?` | open exposure findings on sites the user may see |
  | `list_pending_actions` | `server?` | actions waiting for approval the user may see |
  Every item carries `url` (absolute link to its Sentinel page). An unknown or hidden server / project /
  id answers a tool result with `isError: true` and the text "Not found." (never a different text for
  "exists but hidden"). A result is `{"content":[{"type":"text","text": <compact JSON>}],"isError":false}`
  and is cut to 30 KB with `"truncated": true`.
- Not exposed in this version: log lines, config values, secrets findings' values, anything that writes.
- Module `sentinel/mcp.py` (protocol, tool registry, no SQL) + `sentinel/mcptools.py` (the eight builders,
  each takes `(conn, settings, user, args) -> dict` and reuses the functions the pages use) +
  `sentinel/routes/mcp.py` (`register(app, h)`).
- Audit: one row `mcp session` per `initialize` (actor `api:<token name>`, detail = client name and
  version, 80 characters). Tool calls are not audited one by one; the token's last-used time moves.
- Runbook `docs/runbooks/mcp-agent.md`: make a token on `/me`, then
  `claude mcp add --transport http sentinel https://sentinel.preview.example/mcp --header "Authorization: Bearer <token>"`,
  what the agent can and cannot read, how to revoke.

## 4. Plan 03 — Leaked passwords + Certificate Transparency

### 4.1 Pwned Passwords
Verified live 2026-11-30: `GET https://api.pwnedpasswords.com/range/<first 5 hex of SHA-1, upper case>`
with header `Add-Padding: true` → 200, lines `<35 hex suffix>:<count>`; padding lines have count `0`. No key.
- Module `sentinel/pwned.py`: `leaked(password: str, get=None) -> int | None` — the count (0 = not found),
  `None` when the service cannot be reached within 3 s (the check then lets the password pass: fail open,
  and nothing is logged about the password).
- Setting `SENTINEL_PWNED` (`on` default, `off` for a host with no internet) read where the other settings
  are read.
- Every place where a person sets a Sentinel password in the web app (invite accept, own password change,
  password reset) refuses a password with count > 0: "This password appears in known data leaks. Choose
  another one." The CLI commands that set a password print the same sentence as a warning and continue
  (an operator on the console is not blocked).
- Only the 5 characters leave Sentinel. The password, its hash and the suffix are never stored or logged.

### 4.2 Certificate Transparency
Source: `https://crt.sh/?q=<host>&output=json&exclude=expired`. Checked live 2026-11-30: it answers `200`
with a JSON array, and at times `502` with HTML. So every failure is tolerated and retried the next day.
- Module `sentinel/ctwatch.py`; table:
  ```sql
  CREATE TABLE IF NOT EXISTS ct_certs (
    id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, site TEXT NOT NULL,
    serial TEXT NOT NULL, issuer TEXT NOT NULL, names TEXT NOT NULL,   -- names: JSON list, at most 50
    not_before TEXT, not_after TEXT, first_seen TEXT NOT NULL, baseline INTEGER NOT NULL DEFAULT 0,
    UNIQUE (server_id, site, serial));
  ```
- Once a day (same "due" pattern as the exposure night run, kv key `ct_last`), for every site of
  `exposure.sites(conn, srv)` on servers that are not paused/archived: one request, 5 s gap between
  requests, timeout 20 s, body cap 2 MB, at most 300 rows used per site. Three failures in a row end the
  round; kv `ct_cursor` remembers where to continue the next day.
- Rows are grouped by `serial_number` (a precertificate and its certificate are one row). Issuer = the
  `O=` part of `issuer_name`, else the whole string cut to 120 characters.
- First successful answer for a site = baseline: rows stored with `baseline = 1`, no event.
- Later: a serial not seen before →
  - issuer already seen for this site → stored, no event (a normal renewal);
  - issuer never seen for this site → event `ct_new_issuer`, severity `medium`, scope = the site's project
    (`hostaudit.vhost_scope`), title "<site>: a certificate was issued by <issuer>, never used for this
    site before", detail = names, validity, link to `https://crt.sh/?serial=<serial>`.
- No "new host name" event in this version.
- Setting `SENTINEL_CT` (`on` default / `off`). `ctwatch.for_site(conn, server_id, site, limit=20) -> list[dict]`
  is produced for plan 04 (the site page shows "Certificates issued").
- Until plan 04 exists, the list is shown as a block at the end of the existing `exposure_site.html`.

## 5. Plan 04 — One page per site + "answers 200 for any address"

- New page `/site/{site}` under the server prefix; `links.site(slug, site)` points to it; the old
  `/host/exposure/site/{site}` answers `303` to the new one. Access: exactly the rule of the old page
  (unknown site or a site outside the user's projects → 404).
- Module `sentinel/sitepage.py`: `build(conn, settings, user, srv, site) -> dict` returns the blocks; each
  block is `None` when there is no data and the template then shows nothing for it. Blocks, in order:
  1. verdict line (one sentence, see §6.2 for the wording rule);
  2. identity: project (link), area, live state from the probe beats (`live.site_states`) when present;
  3. exposure: open findings (the rows the old page shows), last check time, "Check now" where the old page
     had it;
  4. certificate served + "Certificates issued" (`ctwatch.for_site`, plan 03);
  5. traffic, last 7 days: requests, suspicious share, attack hits, waves, link to the traffic page
     filtered on the site (only when the user may open that page);
  6. attacks answered with 2xx in the last 7 days (from `traffic_hits`), each linking to its attack page;
  7. storefront hosts (the rows the old page shows).
- The old template's content moves into the new page; nothing the old page showed is lost.
- Soft 404: during the exposure run, per site, one extra request to `/<16 random hex>-sentinel-check`
  (no redirect following). Status `200` → `exposure_sites.soft404 = 1`, else `0`; plus `soft404_at`.
  New columns through `db._add_column`. A failed request leaves the old value.
- Effects of `soft404 = 1`: the site page and the exposure site list show the badge "Answers 200 for any
  address"; `traffic._catch_all` also returns true for the site (so no `attack_hit` events); wherever a
  per-site "attack hits" number is shown, the number is replaced by "not counted" with the same badge
  (traffic page per-site table, project traffic block, site page).
- `tests/seed_rich.py` gains one soft-404 site (added lines only).

## 6. Plan 05 — Project tabs 15 → 8 and the verdict line

### 6.1 Tabs
Today 15 tabs (id, order): `""` Overview 0, `map` 10, `containers` 20, `logs` 30, `traffic` 40, `fix` 50,
`vulns` 60, `config` 70, `data` 80, `git` 90, `actions` 100, `reports` 110, `history` 120, `sites` 130,
`people` 140. No URL changes: every tab keeps its route, permission and template. Only the bar changes.
- `projecthub.Tab` gains `parent: str = ""` (keyword, default empty).
- Main bar (8 entries): Overview, Map, Containers, Sites, Fix, Vulnerabilities, Config, More.
- Children: `logs` → parent `containers`; `traffic` → parent `sites`; `data` → parent `config`;
  `git`, `actions`, `reports`, `history`, `people` → parent `more`.
- `sites` moves to order 35 (after Containers). `more` is not a tab with a page: it is a bar entry rendered
  as `<details class="tab-more"><summary>More</summary>…links…</details>` (works without JS), open when the
  active tab is one of its children, and its summary then reads "More: <child label>".
- A parent that has visible children shows a second row under the bar (sub-tabs): the parent's own label
  first, then the children; shown when the parent or one of its children is active. A child the user may
  not see is not listed; a parent the user may not see but with a visible child: the first visible child
  takes the parent's place in the main bar.
- A badge on a child adds to its parent's badge.
- `projecthub`: `bar(hub) -> list[dict]` builds the structure (`id, label, icon, url, active, badge,
  children`), `project/_base.html` renders it. CSS in `sentinel/static/v2/project.css`.

### 6.2 Verdict line
One sentence at the top of a page that says what the page concludes, built by plain rules (no AI), from
data the page already loads. Module `sentinel/verdict.py`, pure functions returning
`{"tone": "bad" | "warn" | "ok" | "info", "text": str}`; partial `sentinel/templates/_verdict.html`.
- IP page: `verdict.ip(...)`, e.g. "Scanner, 14 alerts in 7 days, on 2 public lists, not blocked."
- Project overview: `verdict.project(...)`, e.g. "2 urgent updates, 1 container unhealthy." /
  "Nothing urgent."
- Check (finding) page: `verdict.check(...)`, e.g. "Open for 12 days, a fix exists: update to 2.4.7-p3."
- Site page (plan 04): `verdict.site(...)` — plan 04 defines and ships this one function itself in
  `sentinel/verdict.py` with the partial; plan 05 adds the other three to the same file.
- Wording rule: at most three facts, the worst first, numbers as digits, ends with a full stop, no fact
  the user's role may not see.

## 7. Plan 06 — `jobs` table and one live stream

- Table:
  ```sql
  CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, server_id INTEGER, ref TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,                 -- 'queued' | 'running' | 'done' | 'failed'
    step TEXT NOT NULL DEFAULT '', done INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL, updated_at TEXT NOT NULL, finished_at TEXT);
  ```
- Module `sentinel/jobs.py`: `start(conn, kind, server_id=None, total=0, by_user="", ref="", step="") -> int`,
  `advance(conn, job_id, done=None, total=None, step=None, message=None) -> None`,
  `finish(conn, job_id, ok=True, message="") -> None`, `visible(conn, user, since_id=0, limit=50) -> list[dict]`,
  `sweep(conn, now=None) -> int` (a `running` job with no update for 30 minutes becomes `failed`
  "Stopped without an answer."; rows older than 14 days are deleted). Every writer call is wrapped so a
  jobs failure never breaks the work it describes.
- Writers in this version (each is one task): (a) the exposure run — `total` = sites, `done` moves per
  site; (b) a rescan asked from Sentinel — steps `asked` → `picked up by the probe` → `results imported`
  (from the existing `rescans` rows and the probe intake); (c) an approved action — steps `approved` →
  `sent to the server` → `done` / `failed` (from the existing `actions` status changes).
  The AI text stream is NOT in this version; the AI note box keeps its polling.
- Who sees a job: staff of the server see its jobs; any other user sees only the jobs he started.
- Page `/jobs` (global) and a small "Running now" strip in the base layout shown only when the user has a
  running job. Progress is drawn with `<progress value max>` (no inline style). Without JS the `/jobs`
  page carries `<meta http-equiv="refresh" content="5">` only while something is running.
- Stream `GET /live`: `text/event-stream`, headers `Cache-Control: no-cache`, `X-Accel-Buffering: no`.
  An async generator: every 2 s one threadpool query; sends `event: job` (one JSON per changed job, by
  `updated_at`) and `event: alerts` (`{"new": n}` = events the user may see, newer than the stream start);
  a `: ping` comment every 15 s; `retry: 5000`; the stream ends by itself after 10 minutes (the browser
  reconnects) and when the client goes away. At most 3 open streams per user and 60 in total; over that →
  `503` and the page falls back. The login session is checked when the stream opens.
- `sentinel/static/v2/live.js`: `EventSource`; updates `<progress data-job>` and its text, shows the
  existing toast for new alerts; after 3 errors in a row it stops and a 5 s polling of `/jobs.json` takes
  over. Motion only on opacity/transform and off under `prefers-reduced-motion`.
- The app runs as one uvicorn process (`sentinel/__main__.py`); the stream must not block the event loop
  (all SQLite work in the threadpool) and must pass through the existing middlewares
  (`SessionMiddleware`, `nav.ServerPrefix`, the `@app.middleware("http")` function, `clientip`): the plan
  verifies with a test that the first bytes arrive before the stream ends.

## 8. Order and contracts between plans

| Produced by | Name | Used by |
|---|---|---|
| 01 | `teams.card`, `teams.post`, `teams_hooks` | — |
| 02 | scope `read`, `/me` token section, `mcp.TOOLS` registry | — |
| 03 | `ctwatch.for_site(conn, server_id, site, limit=20) -> list[dict]`, block in `exposure_site.html` | 04 |
| 04 | `/site/{site}`, `links.site`, `sitepage.build`, `verdict.site`, `_verdict.html`, `exposure_sites.soft404` | 05 |
| 05 | `Tab.parent`, `projecthub.bar`, `verdict.ip/project/check` | — |
| 06 | `jobs.*`, `/live`, `/jobs` | — |

Each plan is independent of the later ones. If a plan is skipped, the only consumers to adjust are the
ones in the table above.
