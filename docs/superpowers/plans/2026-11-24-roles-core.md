# roles-core (part 2.1, branch 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the global viewer/admin role with a per-server role (manager / developer / viewer) plus a superuser (Alix). Every page and every state change is decided by one access module, without the visual redesign.

**Architecture:**
- Two new tables: `server_members` (role per user per server) and `user_projects` (projects a manager assigned).
- `sentinel/access.py` becomes the single gate: `member_role`, `visible_servers`, `can(perm)` and `view_scope`.
- Pages read through a `Scope` (target ids + host flag + project keys) applied to the snapshot and to SQL.
- Write routes call `require(...)` before doing anything.
- `users.role` is still written but no access check reads it.

**Tech Stack:** Python 3.13 (app container), FastAPI, Jinja2, SQLite, pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-24-roles-ui-design.md` (sections 3, 4, 5, 8, 9.1). Read sections 3–5 before any task.

**Base:** branch `roles-core` from `main` **after quick-wins is merged**. quick-wins already provides:
- `audit.server_id` and `db.audit(..., server_id=)`
- the `ai_usage` table, `ai.quota/quota_left/record_usage`, and `/ai/request` open to all users
- shared `update:<pkg>` notes
- `/audit?on=` filter.

Line numbers below are from `sentinel-quick` and may shift by a few lines.

## Global Constraints

- Roles per server: exactly `('manager','developer','viewer')`. Superuser = `auth.is_superadmin(user)` (e-mail `auth.SUPERADMIN_EMAIL`). The superuser has no `server_members` rows and cannot be demoted, removed or locked out.
- Assigned project items: an area key, `'*'` (all projects) or `'server'` (the Host item). The same vocabulary as `user_scopes`.
- `user_scopes` = mail subscriptions only. It is never read as "my projects" and never copied into `user_projects`.
- Migration: every user except the superuser → **developer on server 1 (redwood-staging) only**, with no `user_projects`. `user_servers` and `users.role` stay untouched (rollback).
- Server pages:
  - A user who is not a member (and not the superuser) gets 404 for that server's pages and forms.
  - A project, vuln or update page outside the user's permission scope returns 404, not 403. Its existence must not leak.
- Every check runs on the server side. Templates only hide controls.
- The developer toggle is `?scope=all|mine` (`all=1` is already taken by fix plan and software). It is remembered per server in the session. Viewers' `scope=` is ignored.
- A developer with no assigned projects on a server defaults to "all" on that server.
- AI quota: no limit for the superuser or a manager of any server. Everyone else: `ai.QUOTA_LIMIT` per `ai.QUOTA_WINDOW` (5 per hour, from quick-wins).
- Account-wide user changes are superuser-only: e-mail, password reset, 2FA reset, delete, invite of an account-wide admin.
- A manager edits memberships (any role incl. manager), projects and mail of users **on his servers only**.
- `/admin/servers*` and `/admin/status` stay superuser-only in this branch.
- No JS needed, strict CSP unchanged. Test command (from the worktree): `/home/alix/web/sentinel/.venv/bin/python -m pytest -q`.

## Review Focus

1. **Empty means nothing, not everything.** A viewer with zero assigned projects on a server sees no targets, findings, projects or fixes. `Snapshot.scope_tids(set())` returns `set()`, and code must never treat it as `None`. Test: `test_viewer_without_projects_sees_nothing` (Task 3).
2. **Forged forms.** POST with a `server_id` where the user is a viewer or no member, or with a container or `target_id` from a project he doesn't own, must be refused (403/404) and nothing must be written. Test: `test_post_matrix` (Task 5).
3. **Membership removed mid-session.** A session that remembers a server the user just lost falls back to another visible server (or the "No servers" page), never a 500 or that server's data. Test: `test_removed_member_falls_back` (Task 3).
4. **Stale part-2 mail rows.** A viewer subscribed to `'*'` but assigned only project A gets mail only for A; a developer removed from meridian gets no meridian mail. Test: `test_recipients_intersect_viewer_projects` (Task 6).
5. **AI and side doors.** A viewer of A asking an AI note for `project:B`, `vuln:<CVE only in B>`, `update:<pkg only in B>` or `host:<slug>:checks` (without Host) is refused. So is a direct `/update?pkg=`, `/vuln/<id>` or `/project/<B>` hit. Test: `test_scope_leaks` (Task 4).

---

### Task 1: Schema, migration, membership store

**Files:**
- Modify: `sentinel/db.py` (new `ROLES_SCHEMA`, `migrate_roles`, call from `connect()` after `migrate_access`, ~db.py:208)
- Modify: `sentinel/access.py` (membership functions)
- Modify: `sentinel/auth.py:39` (`create_user` writes memberships)
- Modify: `sentinel/__main__.py` (`member` subcommand)
- Test: `tests/test_roles_core.py` (new)

**Interfaces:**
- Produces in `sentinel/access.py`:
  - `ROLES = ("manager", "developer", "viewer")`
  - `memberships(conn, uid: int) -> dict[int, str]` (server_id → role)
  - `members(conn, sid: int) -> list[sqlite3.Row]` (id, username, email, role)
  - `set_member(conn, uid: int, sid: int, role: str, by: str) -> None` (upsert; `ValueError` on an unknown role)
  - `remove_member(conn, uid: int, sid: int) -> bool` (also deletes that server's `user_projects`; keeps `user_scopes`)
  - `projects(conn, uid: int, sid: int) -> set[str]`
  - `set_projects(conn, uid: int, sid: int, items: set[str], by: str) -> None` (replace)
- Produces in `sentinel/db.py`: `migrate_roles(conn) -> bool` (True when it ran).

- [ ] **Step 1: Write failing tests** in `tests/test_roles_core.py`:
  - `test_migration_maps_users`: build a DB in the pre-roles shape with `db.connect` + raw `DROP TABLE server_members; DROP TABLE user_projects`, or a helper that skips `migrate_roles`. Users: alix (superadmin e-mail, admin), bob (admin), ana (viewer with `user_servers` on 2 and `user_scopes` {(2,'*'),(1,'shop')}). Servers 1, 2. After `migrate_roles(conn)`:
    - `memberships(alix) == {}`, `memberships(bob) == {1: 'developer'}`, `memberships(ana) == {1: 'developer'}`.
    - `projects(...)` is empty for everyone.
    - `user_scopes` and `user_servers` rows are unchanged, so is `users.role`.
  - `test_migration_runs_once`: a second `migrate_roles` returns False and changes nothing.
  - `test_fresh_db_has_tables_and_no_rows`.
  - `test_set_member_and_remove`: an unknown role → ValueError. Remove deletes `user_projects` for that server only.
  - `test_create_user_roles`: `create_user(..., "admin")` → manager on every existing server; `create_user(..., "viewer", server_ids=[2])` → `{2: 'viewer'}`; `create_user(..., "viewer")` → `{}`.

- [ ] **Step 2: Run — expect FAIL** (`ImportError`/no table).
  `/home/alix/web/sentinel/.venv/bin/python -m pytest -q tests/test_roles_core.py`

- [ ] **Step 3: Implement.**
  - **Tables:**
    - `server_members(user_id, server_id, role CHECK IN roles, added_by, added_at, PRIMARY KEY(user_id, server_id))`
    - `user_projects(user_id, server_id, item, assigned_by, assigned_at, PRIMARY KEY(user_id, server_id, item))`
    - Both have `user_id ... REFERENCES users(id) ON DELETE CASCADE`; index `server_members_server(server_id)`.
  - `ROLES_SCHEMA` must **not** be in `SCHEMA`, because `migrate_roles` decides whether to run by checking that `server_members` is absent. Same pattern as `migrate_access` (db.py:225-254): check `sqlite_master` → `BEGIN IMMEDIATE` → re-check → create → insert → commit.
  - The superuser is detected as `lower(email) = lower(auth.SUPERADMIN_EMAIL)`. If importing `auth` from `db` is circular, move `SUPERADMIN_EMAIL` into `sentinel/config.py` and re-export it from `auth`.
  - The migration inserts `(uid, 1, 'developer', 'migration', now)` for every other user. `servers.LOCAL_SERVER` is 1.
  - `create_user` stops writing `user_servers`.
  - CLI: `python -m sentinel member <username> <slug> manager|developer|viewer|none`. Copy the `adduser` subparser pattern at `sentinel/__main__.py:70`; `none` = `remove_member`. It prints the new memberships and logs an audit row with `server_id`.

- [ ] **Step 4: Run — expect PASS**, then run the whole suite. Fixtures that create admins *before* inserting servers by raw SQL (e.g. `tests/test_part2_access.py` fixture `web`, servers 2/3) now give those admins manager only on server 1. Fix such fixtures with explicit `access.set_member(...)`. Do not loosen assertions.

- [ ] **Step 5: Commit** `feat(roles): server_members/user_projects tables, migration, membership store`

---

### Task 2: Policy — role, visible servers, can(), Scope

**Files:**
- Modify: `sentinel/access.py`
- Modify: `sentinel/servers.py:59-66` (`visible` becomes a wrapper around `access.visible_servers`; local import to avoid a cycle)
- Modify: `sentinel/insights.py` (`Snapshot.containers_of(tids) -> set[str]` helper if missing)
- Test: `tests/test_roles_core.py`

**Interfaces:**
- Consumes: Task 1 store.
- Produces (all in `sentinel/access.py`):
  - `member_role(conn, user, sid: int) -> str | None`: `'superuser'` for the superadmin, else the member role or None.
  - `visible_servers(conn, user) -> list[sqlite3.Row]`: superuser → `servers.enabled(conn)`; others → enabled servers with a member row, in the same order.
  - `is_manager_anywhere(conn, user) -> bool` (True for the superuser).
  - `PERMS = ("host_view", "host_act", "container_act", "accept", "ai", "members", "audit_server", "server_settings", "probe_key")`.
  - `can(conn, user, srv, perm: str, *, container: str | None = None, target_id: int | None = None) -> bool`. An unknown perm → `ValueError`.
  - `@dataclass(frozen=True) class Scope: tids: frozenset[int] | None; host: bool; projects: frozenset[str] | None`. `None` = everything; property `limited -> bool`.
  - `view_scope(conn, user, srv, show_all: bool) -> Scope`
  - `perm_scope(conn, user, srv) -> Scope` = `view_scope(..., show_all=True)`: what the user may read at all.
  - `own_scope(conn, user, srv) -> Scope`: the user's own assigned projects, used for acting.

- [ ] **Step 1: Write failing tests:**
  - `test_can_matrix`: parametrized over roles `superuser, manager, developer, viewer, none` × every perm, with a fixture server whose snapshot has project A (container `a-web`, target tA) and project B (container `b-web`, target tB). Developer and viewer are assigned `{'A'}`.
    - `host_view`: superuser, manager, developer → True; viewer → False; viewer with items `{'A','server'}` → True.
    - `host_act`, `members`, `audit_server`: superuser and manager only.
    - `container_act`: superuser/manager with any container → True. Developer: `a-web` → True; `b-web` → False; a container in no project → False. Viewer → False.
    - `accept`: superuser/manager with `target_id=None` → True. Developer: `target_id=tA` → True; `target_id=tB` → False; `None` → False. Viewer → False.
    - `ai`: every member → True; none → False.
    - `server_settings`: superuser only. `probe_key`: superuser and manager.
  - `test_view_scope`:
    - manager → `Scope(None, True, None)`.
    - Developer with `show_all=False` → tids = `snap.scope_tids({'A','server'})`, host True, projects `{'A'}`. With `show_all=True` → everything.
    - Developer with no items, `show_all=False` → everything.
    - Viewer `{'A'}` → tids of A only, host False, projects `{'A'}`. Viewer `{'*'}` → tids of all areas (not None), projects = all area keys, host False.
  - `test_viewer_scope_ignores_show_all`.
  - `test_visible_servers`: the superuser sees every enabled server (never disabled ones, as today). A member of 2 sees only 2. A member server that is disabled is hidden.

- [ ] **Step 2: Run — expect FAIL.**

- [ ] **Step 3: Implement** the interfaces above.
  - Containers of a project come from `snap.areas_by_key[key]["containers"]` (names). With `'*'`, a developer owns the containers of every area.
  - A viewer's tids with `'*'` = the union of all areas' tids. Host targets come only via `'server'`.
  - `view_scope` calls `insights.snapshot(conn, srv["id"])`, which is cached.

- [ ] **Step 4: Run — expect PASS**, then the whole suite.

- [ ] **Step 5: Commit** `feat(roles): access policy (member_role, can, view_scope)`

---

### Task 3: Server scope on snapshot pages + developer toggle

**Files:**
- Modify: `sentinel/insights.py` (`Snapshot.restrict`)
- Modify: `sentinel/web.py`:
  - `current_server` (243), `session_server` (234), `shell_ctx` (257)
  - pages dashboard 381, map 405, areas 412, mine 421, project 462, targets 660, eol 673, fixplan 548
- Test: `tests/test_roles_core.py`

**Interfaces:**
- Consumes: `access.visible_servers`, `view_scope`, `perm_scope`, `member_role`.
- Produces:
  - `Snapshot.restrict(scope: access.Scope) -> Snapshot`: returns `self` when `scope.tids is None`. Otherwise it returns a shallow copy with `targets`, `by_target` and `fixable` filtered to `scope.tids`, plus recomputed `total`, `layers` and `areas` (only keys in `scope.projects`, when not None) and `areas_by_key`. The cached snapshot is never mutated.
  - In `web.py`: `server_scope(request, user, conn, srv) -> access.Scope` reads and stores the toggle: `?scope=all|mine` → session key `scope:<sid>`.
  - `shell_ctx` adds `role` (from `member_role`), `scope` (the Scope), `show_all: bool`, and `perms: dict[str, bool]` for `host_view, host_act, accept, members, audit_server`. Per-row permissions (container, target) come in Task 5.
  - `fixplan.build(conn, server_id, tids=None)` is called with `tids=scope.tids`.

- [ ] **Step 1: Write failing tests** with a `TestClient` fixture `roles_web`: the server-1 snapshot holds projects A and B (reuse `project_run` from `tests/test_part2_access.py:18`; move it to `tests/helpers.py` if importing it is awkward). Users: manager `mm`, developer `dd` (A), viewer `vv` (A), viewer `v0` (no projects), plus `out` (no membership).
  - `test_viewer_pages_show_only_A`: for `/`, `/areas`, `/map`, `/targets`, `/fixplan`, `/eol`, `/mine`, the response contains A's project name and not B's (project name, container name, target name).
  - `test_viewer_without_projects_sees_nothing`: `v0` gets 200 pages without A or B names, and dashboard counts are 0.
  - `test_developer_toggle`: `dd` on `/areas` → only A. `/areas?scope=all` → A and B. A following `/areas` (no param) still shows both. `?scope=mine` → only A.
  - `test_viewer_scope_param_ignored`: `vv` with `/areas?scope=all` → only A.
  - `test_project_page_outside_scope_404`: `vv` on `/project/B` → 404; `dd` on `/project/B` → 200 (permission scope = all).
  - `test_non_member_server_404`: `out` with `?server=<slug of 1>` → the "No servers" page or 404, never data.
  - `test_removed_member_falls_back`: `dd` is a member of 1 and 2 and has server 2 in his session. `remove_member(dd, 2)` → the next `/` renders server 1.

- [ ] **Step 2: Run — expect FAIL.**

- [ ] **Step 3: Implement.**
  - `current_server` and `session_server` use `access.visible_servers`.
  - Each listed page computes `scope = server_scope(...)` and uses `snap = insights.snapshot(...).restrict(scope)`.
  - `/project/<key>` checks `key in perm_scope(...).projects` (when not None), else 404.
  - `/mine` and the Fleet "my projects" columns read `access.projects`, no longer `useraccess.scopes`.
  - The developer toggle link sits in the page header partial (`templates/base.html` near the server name). It shows only when `shell.role == 'developer'`: "Showing: my projects · show all" / "Showing: all projects · only mine". It is a plain link.
  - A role chip goes next to the username in `base.html:50`: `shell.role`, or "owner" for the superuser.

- [ ] **Step 4: Run — expect PASS**, then the whole suite.

- [ ] **Step 5: Commit** `feat(roles): scoped snapshot pages and developer toggle`

---

### Task 4: Scope on SQL pages, host-gated pages, leak crawler

**Files:**
- Modify: `sentinel/web.py`:
  - findings 501, vuln 621, accepted 576, update 561, software 649, fleet 683, timeline 696
  - host 798, check 824, access 722, threats 842, ip 880, actions list 988, action detail 1004
- Modify: `sentinel/software.py:27`, `sentinel/timeline.py:164`, `sentinel/fleet.py:34`, `sentinel/accepted.py:91`, `sentinel/update.py:57`
- Test: `tests/test_scope_leaks.py` (new)

**Interfaces:**
- Consumes: `server_scope`, `perm_scope`, `Snapshot.restrict`, `can(..., 'host_view')`.
- Produces:
  - `access.tid_sql(scope, col: str = "target_id") -> str`: `"1"` when unlimited, else `"<col> IN (…ints…)"`, or `"0"` when empty. Ints only, never user text.
  - `software.search(conn, srvs, q, scopes: dict[int, access.Scope], limit=LIMIT)`
  - `timeline.build(conn, srv, scope: access.Scope, can_host_act: bool, days, now=None)`: replaces `admin: bool`.
    - Events and host actions appear only when `scope.host`.
    - Container actions appear only for containers in the scope's projects.
    - Risks appear only for targets in scope (NULL-target acceptances are shown).
    - Audit rows: `can_host_act` only.
  - `fleet.rows(conn, settings, visible, scopes: dict[int, access.Scope], now=None)`: counts come from the restricted snapshot.
  - `accepted.listing(conn, server_id, show_old=False, tids=None)`
  - `update.gather(conn, srv, snap, pkg)` already gets the restricted snap; its SQL must also filter by `snap.targets` keys.

- [ ] **Step 1: Write failing tests** in `tests/test_scope_leaks.py` (fixture as in Task 3, plus distinct CVEs `CVE-2099-0001` only in A and `CVE-2099-0002` only in B, and packages `pkg-a` / `pkg-b`):
  - `test_scope_leaks` (parametrized: viewer `vv`, developer `dd` with `scope=mine`). Crawl every GET route of a server page listed in Tasks 3–4, plus the links found on them (same-origin, depth 2, the `/tmp/smoke/smoke.py` approach). Assert:
    - no response contains `CVE-2099-0002`, `pkg-b`, B's project/container/target names;
    - `/vuln/CVE-2099-0002`, `/update?pkg=pkg-b` and `/project/B` → 404 for `vv`;
    - for `dd`, the same pages → 200 (he may read all).
  - `test_host_pages_need_host_view`: `vv` on `/host`, `/access`, `/threats`, `/check/<id>`, `/ip/1.2.3.4` → 404. `vv` with items `{'A','server'}` → 200. `dd` → 200.
  - `test_software_and_fleet_scoped`: `vv`'s `/software?q=pkg` lists `pkg-a` only. `/fleet` counts for server 1 equal A's counts, not the server total.
  - `test_timeline_scoped`: a container action on `b-web` and a ban action exist. `vv` sees neither; `dd` (mine) sees neither; `mm` sees both.
  - `test_actions_list_scoped`: the same two actions on `/actions` and `/actions/<id>`. `vv` → 404 on both detail pages; `dd` sees the `b-web` detail (permission scope) but not in the list with `scope=mine`.

- [ ] **Step 2: Run — expect FAIL.**

- [ ] **Step 3: Implement.**
  - Findings: add `access.tid_sql(scope)` to `where`.
  - Vuln page: filter rows by scope (permission scope for the 404 decision, display scope for the rows). 404 when no row is left in the permission scope and the user is limited.
  - Host pages: `if not access.can(conn, user, srv, "host_view"): raise HTTPException(404)`.
  - The IP dossier's "protected reason" needs `host_act`.

- [ ] **Step 4: Run — expect PASS**, then the whole suite.

- [ ] **Step 5: Commit** `feat(roles): scope SQL pages, gate host pages, leak crawler test`

---

### Task 5: Write routes, actions, accepted risks, AI

**Files:**
- Modify: `sentinel/web.py`:
  - routes `/accepted/add` 583, `/accepted/{aid}/revoke` 605, `/access/keys/note` 765, `/access/keys/remove` 777, `/threats/poll` 891
  - the ui-1b "Update now" poll route
  - `/actions/propose` 1021, `/approve` 1038, `/reject` 1049
  - `ai_key_ok` 912, `/ai/request`, `project_mails` (~444)
- Modify: `sentinel/actions.py:164` (drop the role test)
- Modify: `sentinel/ai.py:368-403` (`quota(conn, user)`)
- Test: `tests/test_roles_core.py`, `tests/test_scope_leaks.py`

**Interfaces:**
- Consumes: `access.can`, `perm_scope`, `own_scope`, `is_manager_anywhere`.
- Produces:
  - `web.require(conn, user, srv, perm, **kw) -> None`: raises `HTTPException(403, "Not allowed on this server.")`.
  - `web.action_perm(kind: str, params: dict) -> tuple[str, dict]`:
    - `ban_ip`, `unban_ip`, `remove_key` → `("host_act", {})`
    - `restart_container`, `update_container` → `("container_act", {"container": params["container"]})`
  - `ai.quota(conn, user) -> int | None`: None when `access.is_manager_anywhere(conn, user)`. All callers are updated.
  - `actions.approve(conn, settings, aid, user, code, ip="")`: its signature is unchanged, but it no longer checks a role. The caller must have checked `action_perm` on the action's server.
  - Template context: `shell.own` = `access.own_scope(...)` and `shell.own_containers: set[str] | None` (None = all) for per-row buttons.

- [ ] **Step 1: Write failing tests:**
  - `test_post_matrix` (parametrized). Routes: propose/approve/reject for `ban_ip` and `restart_container` (`a-web`, `b-web`, and a no-project container), accept with `target_id` tA / tB / empty, revoke, key note, key remove, threats poll, update-now. Users: `mm`, `dd` (A), `vv`, `out`, and `mm` posting with the `server_id` of a server where he is only a viewer. Expected:
    - `mm` allowed everywhere on his server.
    - `dd` allowed only for `a-web` container actions and accept/revoke on tA.
    - `vv`, `out` and the forged `server_id` → 403 or 404, and the DB is unchanged (count rows in `actions`, `accepted_risks`, `ssh_keys`, `audit` before and after).
  - `test_approve_needs_same_permission`: `dd` cannot approve a `ban_ip` proposed by `mm` (403). `dd` can approve a `restart_container a-web` proposed by himself, with TOTP.
  - `test_ai_key_ok_scoped`:
    - `vv` with `project:A` → ok; `project:B`, `vuln:CVE-2099-0002`, `update:pkg-b`, `host:checks` → refused (403).
    - `vv` with `'server'` assigned → `host:checks` ok.
    - `dd` → all of the above ok.
  - `test_ai_quota_by_role`: `mm` (manager on one server) → `quota` None. `dd` → 5, and the 6th request within the hour → 429.
  - `test_project_mails_only_for_members_perm`: the "who gets mail about this project" block is visible to `mm`, not to `dd`/`vv`.

- [ ] **Step 2: Run — expect FAIL.**

- [ ] **Step 3: Implement.**
  - Every route above swaps `Depends(admin_user)` for `Depends(current_user)` + `form_server` (unchanged: 404 when the server is not visible) + `require(...)` **before** any write or TOTP check.
  - Accept: a limited user (not `can(accept)` without target) must send `target_id`.
  - Revoke: `require(accept, target_id=a["target_id"])`. A NULL-target acceptance can only be revoked with full `accept`.
  - `ai_key_ok`:
    - `host:*` needs `host_view` on that server.
    - `threat:<ip>` needs the superuser, or `host_view` on every server having alerts for that IP.
    - `project:` needs the key in `perm_scope.projects`.
    - `vuln:` and `update:` need a matching row whose `target_id` is in `perm_scope.tids` on some visible server (`tid_sql`).
  - Template buttons switch from `user.role == 'admin'` to `shell.perms[...]`, `shell.own_containers` and `shell.own` (list in the spec summary).
    - Files: accepted.html:25, access.html:48, _access.html:7,15, action.html:31, actions.html:48,67, area.html:68,99,110,125, ip.html:17, threats.html:34,44,53,156,165, vuln.html:62,73,79.
    - `base.html:39` (Admin menu) shows when `shell.perms.members or is_superuser`.

- [ ] **Step 4: Run — expect PASS**, then the whole suite.

- [ ] **Step 5: Commit** `feat(roles): permission checks on every state change, AI by scope`

---

### Task 6: Mail recipients, audit, user administration

**Files:**
- Modify: `sentinel/mailer.py:85-98` (`recipients`)
- Modify: `sentinel/web.py`:
  - `/audit` 1061, `/admin/status` 1090, `/admin/users` 1101
  - invite create 1155, user page 1218, `/notify` 1242
  - remove `/servers` 1270 and `/role` 1332
  - `/email` 1299, `/reset` 1323, `/reset-2fa` 1353, `/delete` 1370, invite revoke 1389
  - `/admin/servers*` 1427-1484, `/me` 1205
- Modify: `sentinel/access.py` (`parse_invite`, `apply_invite`; delete the `user_servers` helpers once unused: `server_ids`, `grant`, `revoke`, `ensure_some_server`, `reset_to_local`)
- Modify: `sentinel/servers.py:205` (`add` copies `'*'` mail rows only for the superuser)
- Modify: templates `users.html`, `user.html`, `me.html`, `_roles.html`, `areas.html:13`, `area.html:68`
- Test: `tests/test_roles_core.py`; update `tests/test_part2_access.py`, `tests/test_users.py`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `mailer.recipients(conn, settings, server=None)`: same return shape. A user is included only if he is the superuser or a member of the server. A viewer's scopes become `effective_mail(mail, assigned)`: if `'*'` is in mail, he gets all assigned items; else `mail ∩ assigned`; if `'*'` is in assigned, he gets his mail unchanged. Developers and managers keep their mail scopes as is.
  - `access.effective_mail(mail: set[str], assigned: set[str]) -> set[str]`
  - `superuser_user` dependency (403 "Only the owner can do this.") for `/admin/servers*`, `/admin/status`, and the account-wide user routes.
  - `user_admin` dependency: superuser or manager anywhere (403 otherwise) for `/admin/users`, the user page, invites.
  - `managed_servers(conn, user) -> list[Row]` (superuser: all enabled).
  - New POST routes, CSRF and audited with `server_id`; the target server must be in `managed_servers`, else 404:
    - `/admin/users/{uid}/member`: form `server_id`, `role` ∈ ROLES ∪ {`none`}
    - `/admin/users/{uid}/projects`: form `server_id`, `items` (multi). Validated against the server's area keys ∪ {`'*'`, `'server'`}; unknown → 400.
  - Invites, `access` JSON new shape `{sid: {"role": r, "projects": [...]}}`:
    - `parse_invite(raw, invite_role) -> dict[int, dict]` also reads the old `{sid: [scopes]}` shape (role admin→manager, viewer→viewer; scopes → projects and mail).
    - NULL → `{1: viewer}`, or manager on every enabled server for an old admin invite.
    - `apply_invite(conn, uid, parsed)` writes `server_members`, `user_projects` and `user_scopes` (mail = projects).

- [ ] **Step 1: Write failing tests:**
  - `test_recipients_intersect_viewer_projects`: viewer with mail `{'*'}` and assigned `{'A'}` → `{'A'}`. Developer removed from server 2 but with a `user_scopes` row on 2 → not a recipient for 2. Superuser with a mail row → included without membership. `SENTINEL_MAIL_TO` → `'*'` as today.
  - `test_audit_scoped`: superuser sees all. `mm` (manager of 1) sees server-1 rows and his own NULL rows, not server-2 rows. `dd` sees only his own rows. A viewer gets 200 (no longer 403) with only his rows.
  - `test_manager_admin_scope`: `mm` opens `/admin/users` → lists only members of server 1 (+ himself). His POST `member`/`projects` for server 2 → 404. His POST `/admin/users/{uid}/email` → 403. Making `dd` a manager of 1 is allowed and audited. Removing himself is allowed.
  - `test_superuser_only_routes`: `mm` → 403 on `/admin/servers`, `/admin/status`, delete user, reset 2FA.
  - `test_invite_new_and_old_shapes`: a new-shape invite creates the member rows plus projects plus mail. An old `{"2": ["*"]}` viewer invite → viewer on 2 with projects `{'*'}`. An old NULL viewer invite → viewer on 1, no projects.
  - `test_superuser_cannot_be_demoted`: a POST `member` for the superuser → 400, no row.
  - Rewrite the tests of `tests/test_part2_access.py` that assert the old model: `test_grant_and_revoke_are_admin_only_audited`, `test_revoking_the_last_server_warns`, the `/role` tests in `tests/test_users.py`. The behavior they check moves to the new routes; delete the ones with no equivalent and say which ones in the commit message.

- [ ] **Step 2: Run — expect FAIL.**

- [ ] **Step 3: Implement.**
  - `/audit`: replace `admin_user` with `current_user`. SQL filter: superuser → none; else `(server_id IN (<managed ids>) OR username = ?)`. The `?on=` filter is kept.
  - User page `templates/user.html`: one row per managed server with a role `<select>` (manager/developer/viewer/no access) and project checkboxes (`'*'` "All projects", `'server'` "Host", then each area). Same no-JS form style as today.
  - `/me` lists own memberships and assigned projects, read only.
  - `_roles.html` shows the role table from spec section 3 (manager / developer / viewer + owner).
  - `areas.html:13` and `area.html:68` text: "A manager of this server sets your projects".

- [ ] **Step 4: Run — expect PASS**, then the whole suite.

- [ ] **Step 5: Commit** `feat(roles): mail recipients, scoped audit, per-server user administration`

---

### Task 7: Prod-copy verification + deploy notes

**Files:**
- Create: `deploy/roles-check.py`. A one-shot script, stdlib + `sentinel` imports. Run against a DB copy, it prints a JSON report:
  - per user: memberships, projects, visible server slugs;
  - per server: `mailer.recipients` before (computed with the old SQL, embedded in the script) and after.
- Modify: `NEXT.md` (a roles-core section: what changed, what Alix must do after deploy)
- Test: run against `/tmp/smoke/sentinel.db` (prod copy) — not part of pytest.

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Run the check on a fresh prod copy**:
  - `cp /tmp/smoke/sentinel.db /tmp/roles-check.db && /home/alix/web/sentinel/.venv/bin/python deploy/roles-check.py /tmp/roles-check.db`
  - Expected:
    - alix is `owner` with no memberships; tavi, daniel, robert and marco each have exactly `{"redwood-staging": "developer"}` and no projects;
    - recipients for redwood-staging are unchanged;
    - recipients for meridian/birch = `SENTINEL_MAIL_TO` (+ alix if he has mail rows);
    - a second run reports `migrated: false`.
- [ ] **Step 2: Smoke crawl** with `/tmp/smoke/smoke.py` on the migrated copy as alix, then as one developer. Expected: every page returns 200 and none takes longer than 0.5 s. meridian and birch pages are not reachable for the developer.
- [ ] **Step 3: Write the deploy notes in `NEXT.md`:**
  - Order: stop app → backup `data/sentinel.db.pre-roles-<date>` → `run --rm app python -m sentinel server list` (runs the migration) → up.
  - Effect: the four users lose meridian/birch and every action until Alix acts.
  - Commands for Alix: `python -m sentinel member <user> <slug> manager`, or the user page.
  - Rollback: the old image works because `user_servers` and `users.role` are untouched; the new tables are ignored.
- [ ] **Step 4: Run the whole suite — expect PASS.**
- [ ] **Step 5: Commit** `chore(roles): prod-copy check script and deploy notes`
