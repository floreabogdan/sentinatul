# Part 2.1 — per-server roles + UI/UX redesign (design)

Status: draft for Alix's approval. Base: main `f66dcfe` (part 2 access live on redwood-staging).
After approval: `writing-plans` → one plan per branch (section 9).

## 1. Goal

- One person (Alix) owns Sentinel; everyone else has a **role per server**.
- A developer gets a dashboard showing his own projects first. He can view everything else but act only on his own projects.
- A PM, client or hosting provider (viewer) sees only what a manager gave them and cannot change anything.
- Navigation has two levels: **Fleet** (all my servers) → **one server** (its own left menu).
- Fleet looks like a product: charts, motion, its own mark. Fix plan becomes cards. Software search gets a real purpose. The Servers admin pages get cleaned up.

Constraints kept from the existing app:
- No JS framework.
- Strict CSP: `script-src 'self'`, no inline script or style.
- Every page works without JS.
- Charts are inline SVG rendered on the server.
- Motion is CSS only and is switched off under `prefers-reduced-motion`.
- TOTP is required for every change that runs something on a server.

## 2. Today (what changes)

| Piece | Today | File |
|---|---|---|
| Global role | `users.role` ∈ viewer/admin; owner = fixed e-mail (`auth.SUPERADMIN_EMAIL`), always admin | sentinel/auth.py:15-27 |
| Server access | admin → every enabled server; viewer → rows in `user_servers` | sentinel/servers.py:59-66 |
| Projects | `user_scopes(user, server, scope)`; scope `'*'`, `'server'` or an area key. One list does two jobs: "my projects" and "what I get mailed" | sentinel/access.py, sentinel/db.py:194-236 |
| Who may change things | `admin_user` dependency on every POST: actions propose/approve/reject, accept/revoke risk, key note/remove, CrowdSec poll, all /admin/*, /audit | sentinel/web.py:229 (+28 routes) |
| Action approval | `actions.approve` requires `role == 'admin'` + TOTP | sentinel/actions.py:164 |
| AI | `ai_key_ok` checks visible servers; viewers cannot request `project:`/`update:` notes | sentinel/web.py:914-961 |
| Mail | `mailer.recipients` = SENTINEL_MAIL_TO + users with `user_scopes` on the server who are admin or in `user_servers` | sentinel/mailer.py:85-98 |
| Server choice | session + `?server=<slug>`, top-bar switcher, `form_server` hidden field | sentinel/web.py:234-255, 749-760; templates/base.html:62-75 |
| Audit | no server column; `/audit` admin only | sentinel/db.py:51 |
| Probe token | only the sha256 is stored. Shown once on add/rotate as a config.json. Rotate has no TOTP | sentinel/servers.py:175-218, web.py:1442 |
| Software search | searches `v_findings` only → packages without CVEs never show | sentinel/software.py |

Prod users (DB copy 17:29): alix + tavi, daniel, robert, marco. All five are admins; there are no viewers yet.

## 3. Roles

**Superuser** = Alix (the account with `SUPERADMIN_EMAIL`). He has every permission on every server, is the only one who creates or deletes servers, can add or remove any manager anywhere, and approves access requests on servers that have no manager. He has no member rows, so nobody can demote or remove him.

Per-server roles (one per user per server):

| | Manager | Developer | Viewer |
|---|---|---|---|
| Who | devops of that server | developers | PM, PO, client, hosting provider |
| Gets the role | Alix (at server creation, later, or by invite) | manager or Alix (invite / request) | manager or Alix (invite / request) |
| Sees | whole server | **own projects by default**; a "Show all projects" toggle shows the rest | **only the projects assigned to him**, no toggle; host pages only if given the *Host* item |
| Host pages (Host, Access/SSH keys, Threats) | yes | yes (read only) | only with *Host* assigned |
| Ban / unban IP, remove SSH key, key notes, CrowdSec "poll now", "Update now" | yes | no | no |
| Restart / update container (propose + approve with TOTP) | any container | only containers of **his assigned projects** | no |
| Accept / revoke risk | any target or whole server | only targets of his assigned projects (never "all targets") | no |
| AI note on demand | yes, no limit | yes, 5 per hour | yes, 5 per hour |
| Assign projects, change roles (incl. making another manager), remove members, approve requests | yes, on this server; every change audited with `server_id` | no | no |
| Invite users | to this server, any role | no | no |
| Request access to another server | yes | yes | no (viewers only come by invite) |
| Server settings, probe key | read; "Generate new key" (TOTP) | no | no |
| Audit log | rows of this server | own rows | own rows |
| Mail | can subscribe to anything on the server | anything on the server | only within his assigned projects (+ Host if assigned) |

Rules:
- "Own / assigned projects" are set by a manager (or Alix), never by the user himself (decided m01527). Otherwise a developer could give himself actions on any project.
- A manager may make another manager on his server, demote or remove one (decided m01527). Alix can always undo it. A manager can also remove himself.
- AI quota: the quick-wins branch adds `ai_usage` (one row per queued on-demand text) and a limit of 5 per hour (`ai.QUOTA_LIMIT`, `ai.QUOTA_WINDOW`). Roles only change who is unlimited: Alix, plus anyone who is manager on at least one server (today: `users.role == 'admin'`).
- **Assignment and mail are separate.** Assignment decides what a viewer sees and where a developer may act. Mail subscriptions are self-service on `/me`, limited to what the user may see.
- A project's containers come from the snapshot (`area["containers"]`). An action on a container that belongs to no project (host-level) counts as a host action, so it is manager-only.
- Every check runs on the server side, in one module. Templates only hide buttons; hiding is never the protection.

## 4. Data model + migration

New tables (in `db.ROLES_SCHEMA`, applied once by `migrate_roles`, `BEGIN IMMEDIATE` with a re-check, as in `migrate_access`):

```sql
CREATE TABLE server_members(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('manager','developer','viewer')),
  added_by TEXT, added_at TEXT, PRIMARY KEY(user_id, server_id));
-- what a manager assigned: area key, '*' (all projects) or 'server' (the Host item)
CREATE TABLE user_projects(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  item TEXT NOT NULL, assigned_by TEXT, assigned_at TEXT, PRIMARY KEY(user_id, server_id, item));
-- members-ui branch:
CREATE TABLE access_requests(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  server_id INTEGER NOT NULL, role TEXT NOT NULL, note TEXT, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',          -- pending|approved|rejected|cancelled
  decided_by TEXT, decided_at TEXT, decided_role TEXT);
```

Already on main through the quick-wins branch, merged before this part and reused as is:
- `audit.server_id` + `audit_server` index + back-fill (`db.migrate_audit_server`), `db.audit(..., server_id=)`, and the `/audit?on=<sid>` filter.
- `ai_usage(id, user_id, ts, ai_key)` with `ai.quota(user)`, `ai.quota_left`, `ai.record_usage`.
- Shared `update:<pkg>` notes.

`access_requests` is created by the `members-ui` branch, the one that uses it. `roles-core` creates only `server_members` and `user_projects`.

- `user_scopes` keeps its meaning of "what I get mailed" only.
- `user_servers` stays in the DB, unread, so a rollback can use it.
- `users.role` stays, but no access check reads it. Superuser = `auth.is_superadmin(user)`.
  - CLI `user add --role admin` (and `auth.create_user(..., "admin")`) makes the new user manager on every server that exists at that moment; `viewer` gives no server.
  - Invites and the web pages set roles per server.
- `invites.access` JSON becomes `{server_id: {"role": r, "projects": [...]}}`.
  - The old shape `{sid: [scopes]}` still parses. Role is mapped from the invite's global role (admin→manager, viewer→viewer). The scopes become both projects and mail, as in part 2.
  - An old invite with `access` NULL gives redwood-staging as viewer (admin invite: manager on every server).

Migration of today's data (no one loses access on deploy day):

| Today | After |
|---|---|
| owner (alix) | superuser, no member rows needed |
| every other user (today tavi, daniel, robert, marco — all admins; any viewer too) | **Developer on redwood-staging only** (decided by Alix, m01509). No access to meridian/birch until Alix adds them. **No own projects** (`user_projects` empty): Alix assigns them himself |
| `user_scopes` (mail subscriptions) | kept as mail only, never copied into `user_projects`. Own projects unlock container actions and accept-risk, so copying mail lists would grant actions nobody chose. Rows for meridian/birch stay in the table but send nothing (recipients require membership) and come back to life if Alix adds the user to that server |
| `user_servers` | left as is, unread (rollback only) |
| old audit rows | `server_id` NULL; shown to Alix and managers as "general" |

Effect on deploy day: the four users keep seeing redwood-staging in full (a developer can view everything with "Show all"). They stop seeing meridian/birch, and they can no longer approve actions, accept risks or remove SSH keys until Alix makes them managers or assigns projects. No server has a manager yet, so access requests go to Alix.

## 5. Access module (one place for every check)

`sentinel/access.py` grows into the single gate (pure functions, table-driven tests):

- `member_role(conn, user, sid) -> 'superuser'|'manager'|'developer'|'viewer'|None`
- `visible_servers(conn, user)` replaces `servers.visible`. Superuser: all enabled. Others: enabled servers with a member row.
- `can(conn, user, srv, perm, *, project=None, target_id=None) -> bool`. `perm` ∈ `host_view, host_act, container_act, accept, ai, members, invite, server_settings, probe_key, audit_server`.
- `view_scope(conn, user, srv, show_all) -> Scope(tids: set|None, projects: set|None, host: bool)`. It is applied to the snapshot by `snap.restrict(scope)`, which is built on `Snapshot.scope_tids`:
  - Manager or superuser: everything.
  - Developer: everything when `show_all` is on, otherwise his projects plus Host.
  - Viewer: only what was assigned.
- Route guards: `require(conn, user, srv, perm, ...)` (403) replaces `admin_user` on server-scoped POSTs; `superuser_user` covers server create/delete/config, status and account-wide user changes; `user_admin` (superuser or manager anywhere) covers the Users pages.

Access checks that change:

| Check | New rule |
|---|---|
| server pages (`current_server`) | member or superuser; viewer queries go through `view_scope` (Overview counts, findings, fix plan, inventory, EOL, map, timeline, vuln page rows, software). A project page outside the scope → 404 |
| `ai_key_ok` | `host:*`/`threat:` need `host_view`. `project:` needs the project in scope. `vuln:` needs a finding on a target in scope. `update:<pkg>` (now shared, below) needs an open finding of pkg on a target in scope on any visible server |
| `/ai/request` | all roles (quick-wins). `ai.quota` becomes `quota(conn, user)`: None (no limit) for the superuser or a manager of any server, otherwise `QUOTA_LIMIT` (5) per `QUOTA_WINDOW` (1 h). A written or waiting text is free (quick-wins `would_queue`) |
| `/actions/propose`, `/approve`, `/reject` | `ban_ip`/`unban_ip`/`remove_key` → `host_act`. `restart_container`/`update_container` → `container_act` for the project owning the container. Approve = the same permission + own TOTP. `actions.approve` drops its `role == 'admin'` test and gets the decision from the caller |
| `/accepted/add`, `/revoke` | `accept` with target. Developer: target in his projects and `target_id` required |
| `/access/keys/*`, `/threats/poll`, update-now | `host_act` |
| `mailer.recipients` | joins `server_members` (or superuser) instead of `role='admin' OR user_servers`. A viewer's scopes are intersected with his `user_projects` at send time, so a stale subscription never leaks |
| `/audit` | superuser: all. Manager: `server_id` of his servers + NULL rows he wrote. Others: `username = me`. Every `audit()` call that is about a server passes `server_id` |
| `/admin/users*` | superuser: all users. Manager: users who are members of his servers; he edits only the memberships on his servers (any role, including manager). Account-wide changes (e-mail, reset, 2FA reset, delete) stay superuser-only |
| `timeline.build(admin=…)`, ip dossier "protected reason", software `all=1` | `admin` → `can(host_act)` on that server |

## 6. Navigation and page map

URLs become server-scoped: **`/s/<slug>/…`**. The URL then names the server, so tabs and mail links stay right without a session switcher or the `form_server` hidden field. Compatibility:
- `/findings?server=meridian` → 307 to `/s/meridian/findings`.
- A bare `/findings` → `/s/<last server or first visible>/findings`.
- `/areas/<key>` and `/project/<key>` → `/s/<slug>/project/<key>`.
- Mail links switch to `/s/<slug>/…` (`mailer.server_link`).
- Templates build links with a `u(path)` helper. About 190 hard-coded `href`/`action` values change mechanically.

**Fleet level** (left menu when no server is open; the logo always leads here):
- **Fleet** (landing after login, for everyone)
- **My projects**: every assigned project across servers, worst first. This replaces `/mine`.
- **Software**: fleet-wide, see 7.3.
- **Requests**: request access, and approve requests if he is a manager or Alix.
- **Account** `/me`: profile, 2FA, and mail subscriptions per server (self-service).
- **Admin** (Alix; managers see a reduced version): Users, Servers (Alix; a manager sees his own server's page), Audit, Status (Alix).

**Server level** (`/s/<slug>/…`; the left menu shows the server name and mark at the top and a "← Fleet" link):
- Overview
- Projects (rename of "Areas"; the project page is already `/project/`)
- Vulnerabilities
- Fix plan
- Accepted risks
- Inventory
- End of life
- Map
- Timeline
- *Host group:* Host, Access, Threats, Actions. Shown when the user has `host_view`. Actions is shown to developers too, filtered to their containers.
- *Manage group:* Members, Server. Shown when the user has `members` or `server_settings`.

Rules:
- The top switcher is removed. Switching server = Fleet, or the server list at the top of the menu (a `<details>` list, no JS).
- **Breadcrumbs with a back link on every page**: `Fleet › meridian › Vulnerabilities › CVE-…`. Each detail page names its parent (vuln → findings, project → projects, action → actions, fixplan item → fixplan, check → host, ip → threats).
- **Developer toggle**: "My projects / All projects" switch in the server header. It is a GET link (`?all=1`), remembered per server in the session. Viewers never see it, and the server ignores `all=1` for them.
- Pages with no server (`/me`, `/requests`, admin pages) render with the Fleet menu.

## 7. Page designs

### 7.1 Fleet (landing)
- **Header band**:
  - Product name **"Sentinel Fleet"** with its own simple mark: a small **node network** (one centre node linked to 4–5 outer nodes), inline SVG with `currentColor`, in the existing red (decided m01509). It replaces the red-frame look only on Fleet-level pages, ships as `static/img/fleet-mark.svg`, and is the logo that links back to Fleet.
  - Next to it, four big numbers: open P1 · P2 · KEV · servers needing attention.
  - A 30-day fleet trend: a stacked area SVG from `insights.trend` summed over the visible servers.
- **Server cards** (worst first, existing `fleet.rows` sort). Each card shows:
  - name + probe/local badge + health dot (scan, upload and poll freshness), and **my role** chip;
  - a severity donut (P1–P4) and a 14-day sparkline;
  - KEV / exploit / failed host checks chips, and "3 of my projects need work";
  - the whole card links to `/s/<slug>/`.
  - A viewer's numbers are computed through his scope (no totals for the whole server).
- **Motion (CSS only)**: cards fade/rise in with a staggered `animation-delay` set by an nth-child rule, SVG strokes draw in (`stroke-dashoffset`), the health dot pulses when stale. All of it is off under `prefers-reduced-motion`. View transitions are already in place.
- **Charts**: helpers in a new `sentinel/charts.py` (donut, sparkline, stacked area, bars), extracted from `web.trend_chart`/`bars`. Each chart has a `<title>` and a text fallback so screen readers get numbers.

### 7.2 Fix plan → cards + detail
- `/s/<slug>/fixplan`: one card per remedy. Each card shows:
  - the action line ("Update image nginx:1.25 → 1.27", "composer update magento/framework in /var/www/x");
  - CVEs cleared, P1/P2/KEV/exploit chips, projects affected, and an effort hint (patch / minor / major version jump);
  - cards ordered as today, with the top 50 limit and `?all=1` kept.
  - Developers default to their projects.
- `/s/<slug>/fixplan/<rid>` (`rid` = sha1 of server, target and package/image, 12 hex; stable across scans) explains:
  - what to run and where (target, compose dir, lockfile path);
  - why: the CVE list with priority, KEV due date, exploit sources;
  - what it touches: containers, projects, mail recipients;
  - the remedy's slice of the project fix prompt (projfix, fenced as today);
  - the AI note `update:<pkg>`;
  - buttons, by permission: propose `update_container` and accept risk.
- `fixplan.build` gains `rid` per remedy plus a `get(conn, sid, rid, tids)`.

### 7.3 Software → "Where do we run X?"
It is empty today because it only knows packages that have a CVE. New purpose: an **inventory catalogue across the fleet**.
- **Without a query**, it shows tiles: OS releases, kernels, PHP/Node/Python versions, web servers, databases, Magento/Mage-OS versions, and container image repos. Each tile has counts per version and an EOL badge from `product_versions`. Clicking a version lists where it runs (server › project › target).
- **With a query**: package, version, where it runs, open CVEs (0 is shown too), EOL status. Results are scoped to what the user may see.
- **Data**: today the page can use targets, images, Magento versions, EOL items and lockfile packages. It becomes complete once the **full package inventory** (decided yes, m01466) is collected by the collector and the probe into a new `packages(server_id, target_id, name, version, kind)` table. That collection belongs to the probe 1.x work, not to this part. The page states which servers only have partial data.

### 7.4 Admin › Servers (Alix) and the server's own Server page (manager)
- **List**: cards instead of the table. Each card shows name (big), address with its label, kind/probe version, health line, last upload/poll ("5 min ago"), and an enabled switch.
- **Detail page in sections**:
  - **Identity** (decided m01527):
    - **Display name** = the server's real hostname or its main domain (e.g. `oakdale.example`). It is the name shown everywhere.
    - **Alias** = Alix's own reference (`redwood-staging`, `meridian`, `birch`…). It is shown small next to the display name where useful (Fleet cards, switcher list, admin pages) and is searchable.
    - Both are set at creation and editable later. The page suggests the hostname the probe/collector last reported (`runs.hostname`): "Reported hostname: X — use it".
    - Note and address are in this section too. The slug stays fixed, shown read-only as "ID used in URLs and on disk".
    - Migration: new column `servers.alias`, filled with today's slug. `name` stays until Alix edits it.
  - **Probe**: version, blind spots, install command, "Generate new key".
  - **Collection**: project dirs (comma-separated, e.g. `/var/www, /home/*/projects`) and expected ports.
  - **Actions**: ban method and enabled actions.
  - **Members**: manager first. Alix sets the manager here.
- **Add form**: grouped fieldsets with labels, help lines and placeholders (`11.22.33.55`, `38501`). It is validated on the server and re-shows the typed values on error, and has an optional **Manager** field (an existing user or an invite e-mail).
- **Probe key** (decided m01483: never stored in plain text):
  - It is shown **once** on a full-page "Install the probe" screen after creation. The screen holds the config.json and the exact commands (scp the probe + install.sh, `sudo ./install.sh --replace-config …`), copy buttons (progressive JS; the text stays selectable), and a warning that it won't be shown again.
  - **"Generate new key"** (superuser or that server's manager) requires a TOTP code. The old key dies at once; the new one shows once on the same install screen with the reinstall steps. Audited with `server_id`.
  - No show/hide button: nothing is stored that could be shown.
- **Server name everywhere**:
  - The `ip` / `iptext` filters also label every server `address` with its display name and alias: `11.22.33.55 [elmwood.example · meridian]`. This covers pages, timeline and the IP dossier.
  - Audit rows render the display name from the `server_id` join, not the slug baked into the detail text.
  - Mail subjects use `[display name]` (`mailer.subject_prefix`). Mail bodies name the server as "display name (alias)", never only the IP.

### 7.5 Users, members, requests
- **`/admin/users`**:
  - At the top, a **role explainer** table (section 3 in plain words: what each role can and cannot do).
  - Then the users table: user · e-mail · 2FA · last login · servers as chips `meridian: developer`.
  - Managers see only members of their servers.
- **User page**: one row per server: role select (manager/developer/viewer), assigned projects as checkboxes plus *Host* and *All projects*, remove from server. A manager sees only the rows of his servers.
- **Invite**: username, e-mail, then per server a role (any, including manager) and the projects. A manager's form lists only his servers.
- **Requests** (`/requests`):
  - Only users who are developer or manager on at least one server can request (decided m01527). Viewers and accounts without a server never see the server list; viewers come only by invite.
  - The user picks a server, the role he wants (developer or viewer) and a note.
  - The request is mailed to that server's managers (to Alix if there are none).
  - The approver picks the role and the projects; the requester gets a mail.
  - An account with no server lands on a "No servers yet — ask the person who invited you" page.
- **`/me`**: own roles and assigned projects (read only), plus mail subscriptions per server as checkboxes within what he may see.

## 8. Testing

- A table-driven test of `can()` and `view_scope()`: every role × every permission × own/foreign project.
- **Leak crawler** (extends `/tmp/smoke/smoke.py` into `tests/test_scope_leaks.py`): a fixture DB with two projects on one server. As the viewer of project A, crawl every server page and link and assert that no name, target, CVE row or container of project B appears, and that B's project, vuln and fixplan item pages return 404. The same runs as a developer with the toggle off (B hidden) and on (B shown, B actions refused).
- A POST matrix: every state-changing route as each role → expected 303/403/404.
- A migration test on a copy of the prod DB checks:
  - Alix is superuser with no member rows.
  - Every other user is exactly one `server_members` row: (redwood-staging, developer).
  - `user_projects` is empty and `user_scopes` is unchanged.
  - `mailer.recipients` for redwood-staging is unchanged.
  - For meridian/birch it is only SENTINEL_MAIL_TO + Alix (when he is subscribed).
  - Running the migration twice is a no-op.
- Smoke crawl of all pages as each role on the prod copy: all 200 and under 0.5 s.

## 9. Build order (separate branches, each reviewed + deployable)

1. **`roles-core`** (largest; no visual redesign):
   - Built on top of quick-wins (`audit.server_id`, `ai_usage`, shared `update:<pkg>`), which merges first.
   - Schema + `migrate_roles`, the access module, permission checks on every route.
   - `view_scope` applied to all server pages.
   - Mail recipients, `ai_key_ok`, actions/accept rules, scoped `/audit`, AI quota by role.
   - The current UI shows the role chip and the developer toggle. The existing user page swaps "server access" for a role select per server and "projects" for assigned projects, so Alix can fix roles at once.
   - Tests from section 8.
   - Plan: docs/superpowers/plans/2026-11-24-roles-core.md.
2. **`members-ui`**: Users page redesign with the role explainer, the user page, invites with role per server, `/requests` flow + mails, `/me` mail self-service, manager-scoped admin.
3. **`servers-admin`**: Servers cards and sections, display name + `servers.alias` + reported-hostname hint, add form with manager, one-time install screen, "Generate new key" with TOTP, display names in the ip filters, audit and mails.
   - Merge the unmerged `probe-1.1` (blind spots on the Servers page) first, or rebase on it.
4. **`shell-nav`**: `/s/<slug>/` routes and redirects, `u()` link helper, two-level left menu, no switcher, logo → Fleet, breadcrumbs/back, developer toggle, Areas → Projects, mail links.
   - It touches every template, so it runs alone (no parallel branch on templates).
5. **`fleet-look`**: Fleet landing with `charts.py`, the Fleet mark and motion; Fix plan cards + detail; Software catalogue (current data, ready for the `packages` table).

Order: 1 → (2 ∥ 3) → 4 → 5. Branches 2 and 3 both touch `web.py`. Splitting `web.py` routes into `routes/members.py` and `routes/servers.py` inside each branch reduces conflicts. Each branch deploys with a DB backup (`data/sentinel.db.pre-<branch>-<date>`) as before.

## 10. Decisions (formerly questions)

- m01509: the logo is "Sentinel Fleet" with a simple red node-network mark. Every current user except Alix becomes Developer on redwood-staging only, with no own projects.
- m01527:
  - A developer's own projects are set only by a manager or Alix.
  - Access requests are only for users who are developer or manager somewhere; viewers come by invite.
  - A manager can make another manager on his server (audited; Alix can always undo).
  - Servers get a display name (real hostname or main domain) plus Alix's name as alias; the slug stays fixed.

No open questions for roles-core.
