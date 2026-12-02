# members-ui Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use subagent-driven-development (recommended) or
> executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** People ask for access to a server and that server's manager (or Alix) decides; the Users pages
explain the roles and show each account's role per server; everyone picks their own mail per server on /me.

**Architecture:** One new module `sentinel/accessreq.py` (the access-request store and rules, no web code)
and one route module `sentinel/routes/members.py` holding every Users/invite/me/requests route, moved out of
`sentinel/web.py`. Invitation creation moves to `sentinel/invites.py` so `servers-admin` can invite a
manager from the Add-server form. Policy questions still go through `sentinel/access.py` (`can`,
`member_role`, `managed_servers`); this branch adds no new permission names.

**Tech Stack:** Python 3.13, FastAPI, Jinja2, SQLite, pytest + FastAPI TestClient, pyotp in tests.

**Spec:** docs/superpowers/specs/2026-11-24-roles-ui-design.md (§3 roles table, §4 `access_requests`,
§7.5 Users/Requests/me, §8 testing, §9 build order).

**Base:** `main` after `roles-core` and `probe-updater` are merged, plus the shared Task 0 commit below.
Worktree `/home/alix/web/sentinel-members`, branch `members-ui`. Tests:
`/home/alix/web/sentinel/.venv/bin/python -m pytest -q` from the worktree.

## Global Constraints

- No JS framework. CSP stays `script-src 'self'`, no inline script or style. Every page and form works
  without JS (`data-copy`, `data-confirm`, `data-autosubmit` in `static/app.js` are progressive only).
- Every state-changing route: POST, `check_csrf`, an `audit(...)` row with `server_id` when it is about
  one server. Deny by default: a route the actor may not use returns 404 when the object is outside
  what he may see (server, user, request), 403 when he sees it but may not change it.
- Roles are exactly `access.ROLES = ("manager", "developer", "viewer")`; the owner
  (`auth.is_superadmin`) has no membership rows and may do everything.
- Do not redesign navigation (sidebar, `/s/<slug>/` URLs, breadcrumbs): that is `shell-nav`.
- No new CSS in this branch: reuse `.tag`, `.card`, `.grid` (there is no `.chips` class; server chips are `.tag`).
  `servers-admin` owns all `style.css` changes; this avoids an append conflict.
- Do not edit `tests/roles_fixture.py`; new fixtures go in the new test files.
- Server names on these pages: `s["name"]` (the display name). The alias (`servers.alias`) belongs to
  `servers-admin`; showing it on Users pages is a follow-up after both merge.

## Review Focus

- A viewer, or an account with no server, can never list servers or create a request — Task 3
  (`test_viewer_and_noserver_cannot_request`).
- Approving a request can only grant on a server the approver manages (owner: any) and writes role,
  projects and first mail list exactly like an accepted invite — Task 3 (`test_approve_sets_role_projects_mail`).
- Request mails go to that server's managers, to the owner when it has none, never to other servers'
  managers — Task 4 (`test_request_mail_recipients`).
- Self-service mail on /me never subscribes to anything the user may not see — Task 6
  (`test_me_mail_cut_to_visible`).
- Every POST of this branch × every role gives the expected status — Task 7 (`test_post_matrix`).

## Shared files (parallel with servers-admin)

| File | members-ui | servers-admin |
| --- | --- | --- |
| `sentinel/web.py` | Task 1 removes the Users/invite/me block (today ~lines 1234–1563 and 1663–1716) | removes the servers block (~1565–1661) |
| `sentinel/db.py` | adds `access_requests` to `SCHEMA` | adds `migrate_alias()` call in `connect()` |
| `sentinel/mailer.py` | appends two request mail functions after `send_invite` | edits `subject_prefix`, event/digest body labels |
| `sentinel/templates/noserver.html` | text change | — |
| `sentinel/static/style.css` | — | all CSS |

Distinct hunks; merge `members-ui` first, then `servers-admin` (or the reverse) and re-run the full suite.

---

## Task 0 (shared, run ONCE on main before either branch starts): route modules + invites module

**Files:**
- Create: `sentinel/routes/__init__.py` (empty), `sentinel/routes/members.py`, `sentinel/routes/servers.py`,
  `sentinel/invites.py`, `tests/test_route_modules.py`
- Modify: `sentinel/web.py`

**Interfaces:**
- Produces: `web.Helpers` — a `types.SimpleNamespace` built at the end of `create_app` with exactly:
  `settings, templates, db, current_user, superuser_user, user_admin, render, flash, check_csrf,
  client_ip, csrf_token, target_user, admin_users, managed, server_areas, parse_inv, invite_text`
  (the last six are today's closures in web.py's admin block; they move to `routes/members.py` in Task 1
  and are re-exported through `h` there, so keep them on `h` only from Task 1 on — in Task 0 list only
  the first eleven).
- Produces: `routes.members.register(app: FastAPI, h) -> None` and `routes.servers.register(app, h) -> None`,
  both empty bodies in Task 0; `create_app` calls them, members first, then servers, then the probe API
  routes stay in web.py after them.
- Produces: `invites.create(conn, settings, by: str, ip: str, username: str, email: str,
  grants: dict[int, dict] | None, reset: bool = False, role: str = "viewer") -> tuple[str, str]`
  returning `(link, mailed_to)` (`mailed_to` = "" when not mailed). Same DB writes, mail and audit rows
  as today's `make_invite` in web.py; no flash (the caller flashes). `invites.describe(conn, grants) -> str`
  = today's `invite_text`.

- [ ] **Step 1: Write the failing test** `tests/test_route_modules.py`:
  ```python
  from sentinel import invites
  from sentinel.routes import members, servers as server_routes
  from tests.roles_fixture import make_roles_db

  def test_route_modules_register_and_invite_create(tmp_path):
      assert callable(members.register) and callable(server_routes.register)
      s, c = make_roles_db(tmp_path)
      link, sent = invites.create(c, s, "own", "1.2.3.4", "newbie", "", {1: {"role": "viewer", "projects": ["alpha"]}})
      assert link.startswith(s.base_url + "/invite/") and sent == ""
      row = c.execute("SELECT * FROM invites WHERE username = 'newbie'").fetchone()
      assert row["access"] == '{"1": {"role": "viewer", "projects": ["alpha"]}}'
      assert c.execute("SELECT detail FROM audit WHERE action = 'user invited'").fetchone()[0].startswith("newbie")
  ```
- [ ] **Step 2: Run** `pytest -q tests/test_route_modules.py` — expect ImportError.
- [ ] **Step 3: Implement** the three modules and the `h` namespace; `make_invite` in web.py becomes a
  thin wrapper that calls `invites.create` and flashes exactly today's messages.
- [ ] **Step 4: Run** the full suite — all pass (the pre-existing date failure
  `test_dashboard_all_good_line_needs_a_known_reboot_state` excepted, if still there).
- [ ] **Step 5: Commit** `refactor(web): route modules and invites module for members-ui/servers-admin`.

---

## Task 1: Move the Users, invite and /me routes into routes/members.py

Pure move, no behaviour change.

**Files:**
- Modify: `sentinel/web.py` (delete the moved block), `sentinel/routes/members.py`

**Interfaces:**
- Consumes: `h` from Task 0.
- Produces: in `routes/members.py`, module-level functions taking `(conn, user)` instead of closures:
  `managed(conn, user) -> dict[int, Row]`, `admin_users(conn, user) -> list[Row]`,
  `server_areas(conn, sid) -> list[dict]`, `parse_inv(conn, inv) -> dict[int, dict]`,
  `access_rows(conn, u, srvs) -> list[dict]`. Routes moved unchanged: `GET /admin/users`,
  `POST /admin/users/invite`, `GET /admin/users/{uid}`, `GET /me`, `POST /admin/users/{uid}/member`,
  `/projects`, `/notify`, `/email`, `/reset`, `/reset-2fa`, `/delete`, `POST /admin/invites/{iid}/revoke`,
  `GET|POST /invite/{token}`.

- [ ] **Step 1: Check the existing tests cover the move** — run
  `pytest -q tests/test_users.py tests/test_roles_admin.py tests/test_part2_access.py tests/test_roles_pages.py`
  and note the count (baseline).
- [ ] **Step 2: Move** the code; web.py keeps no `/admin/users`, `/me`, `/invite` route
  (`grep -n '"/admin/users\|"/me"\|"/invite' sentinel/web.py` prints nothing).
- [ ] **Step 3: Run** the same tests, then the full suite — same counts, all pass.
- [ ] **Step 4: Commit** `refactor(members): users, invite and me routes in routes/members.py`.

---

## Task 2: access_requests table and store

**Files:**
- Create: `sentinel/accessreq.py`, `tests/test_access_requests.py`
- Modify: `sentinel/db.py` (`SCHEMA`)

**Interfaces:**
- Produces table (in `SCHEMA`, so every connect creates it):
  ```sql
  CREATE TABLE IF NOT EXISTS access_requests(
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    server_id INTEGER NOT NULL, role TEXT NOT NULL, note TEXT, created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',          -- pending|approved|rejected|cancelled
    decided_by TEXT, decided_at TEXT, decided_role TEXT);
  CREATE INDEX IF NOT EXISTS access_requests_open ON access_requests(server_id, status);
  ```
- Produces in `sentinel/accessreq.py`:
  - `REQUEST_ROLES = ("developer", "viewer")`, `NOTE_MAX = 500`, `STATUSES = ("pending", "approved", "rejected", "cancelled")`
  - `class RequestError(ValueError)` — message shown to the user as is.
  - `can_request(conn, user) -> bool` — True only for a non-owner who is developer or manager on at least one server.
  - `requestable(conn, user) -> list[Row]` — enabled servers where the user is not a member and has no pending request.
  - `create(conn, user, server_id: int, role: str, note: str) -> int` — raises `RequestError` when
    `not can_request`, server not in `requestable`, role not in `REQUEST_ROLES`; note stripped and cut to `NOTE_MAX`.
  - `approvers(conn, server_id) -> list[Row]` — users who are manager of that server; when none, the owner account(s).
  - `may_decide(conn, user, req) -> bool` — owner: any request; manager: requests on servers he manages.
  - `pending_for(conn, user) -> list[Row]` — pending requests `may_decide` is True for, oldest first,
    joined with `users.username`, `users.email`, `servers.name`, `servers.slug`.
  - `mine(conn, user, limit=20) -> list[Row]` — the user's own requests, newest first.
  - `decide(conn, req_id, actor, approve: bool, role: str | None = None, projects=()) -> Row` —
    pending only (else `RequestError("That request is already decided.")`); approve: `role` in
    `access.ROLES`, projects ⊆ `{"*", "server"} ∪ area keys`, then `access.set_member`,
    `access.set_projects`, `access.set_scopes(projects)` (same as `access.apply_invite`), status
    `approved`, `decided_role = role`; reject: status `rejected`. Sets `decided_by`, `decided_at`.
  - `cancel(conn, req_id, user) -> None` — only the requester, only pending.

- [ ] **Step 1: Write the failing tests** in `tests/test_access_requests.py` (fixture `make_roles_db`;
  `dd` is developer on redwood-staging, `out` viewer on meridian, `mm` manager on redwood-staging, `vv` viewer):
  ```python
  def test_only_developers_and_managers_request(tmp_path):
      s, c = make_roles_db(tmp_path)
      assert accessreq.can_request(c, user(c, "dd")) and accessreq.can_request(c, user(c, "mm"))
      assert not accessreq.can_request(c, user(c, "vv")) and not accessreq.can_request(c, user(c, "out"))
      assert not accessreq.can_request(c, user(c, "own"))
      assert [r["slug"] for r in accessreq.requestable(c, user(c, "dd"))] == ["meridian"]

  def test_create_rules(tmp_path):
      s, c = make_roles_db(tmp_path)
      dd = user(c, "dd")
      rid = accessreq.create(c, dd, 2, "developer", "  need logs " + "x" * 600)
      row = c.execute("SELECT * FROM access_requests WHERE id = ?", (rid,)).fetchone()
      assert row["status"] == "pending" and len(row["note"]) == 500 and row["note"].startswith("need logs")
      with pytest.raises(accessreq.RequestError):
          accessreq.create(c, dd, 2, "developer", "")         # one pending per server
      with pytest.raises(accessreq.RequestError):
          accessreq.create(c, dd, 1, "viewer", "")            # already a member
      with pytest.raises(accessreq.RequestError):
          accessreq.create(c, user(c, "mm"), 2, "manager", "")  # manager is not requestable

  def test_approvers_fall_back_to_owner(tmp_path):
      s, c = make_roles_db(tmp_path)
      assert [u["username"] for u in accessreq.approvers(c, 1)] == ["mm"]
      assert [u["username"] for u in accessreq.approvers(c, 2)] == ["own"]

  def test_decide_and_cancel(tmp_path):
      s, c = make_roles_db(tmp_path)
      rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
      assert not accessreq.may_decide(c, user(c, "mm"), accessreq.get(c, rid))   # mm manages redwood-staging only
      accessreq.decide(c, rid, user(c, "own"), True, "viewer", ["gamma"])
      assert access.memberships(c, user(c, "dd")["id"])[2] == "viewer"
      assert access.projects(c, user(c, "dd")["id"], 2) == {"gamma"}
      assert access.scopes(c, user(c, "dd")["id"], 2) == {"gamma"}
      with pytest.raises(accessreq.RequestError):
          accessreq.decide(c, rid, user(c, "own"), False)
  ```
  (`accessreq.get(conn, req_id) -> Row | None` is part of the module.)
- [ ] **Step 2: Run** `pytest -q tests/test_access_requests.py` — fails (no module).
- [ ] **Step 3: Implement** the table and module.
- [ ] **Step 4: Run** the file, then the full suite — pass.
- [ ] **Step 5: Commit** `feat(members): access_requests table and store`.

---

## Task 3: /requests page and its POST routes

**Files:**
- Create: `sentinel/templates/requests.html`, `tests/test_requests_web.py`
- Modify: `sentinel/routes/members.py`

**Interfaces:**
- Consumes: `accessreq.*` (Task 2), `members.server_areas`.
- Produces routes:
  - `GET /requests` — 404 unless `can_request(user)` or `pending_for(user)` is non-empty or the user is the owner.
    Sections: "Ask for access" (only when `can_request`; select of `requestable`, role select
    developer/viewer, note textarea, button), "Your requests" (`mine`, status tag, Cancel button on pending),
    "Waiting for you" (`pending_for`: requester, e-mail, server name, asked role, note, age; per row one
    form with role select defaulting to the asked role, project checkboxes like the invite form —
    `All projects`, `Host: SSH, attacks, host checks`, each area — Approve; and a Reject form).
  - `POST /requests` (server_id, role, note) → 303 `/requests`; `RequestError` → flash bad, 303.
  - `POST /requests/{rid}/cancel` → 404 unless the requester.
  - `POST /requests/{rid}/approve` (role, items list) and `POST /requests/{rid}/reject` →
    404 unless `may_decide`.
  - Audit actions (exact strings): `"access requested"`, `"access request cancelled"`,
    `"access request approved"`, `"access request rejected"`; detail `"<username> on <slug>: <role>"`;
    `server_id` set.
- Produces in `templates/noserver.html`: heading `No servers yet` and text
  `Ask the person who invited you to add you to a server.` (no server list, no request form).

- [ ] **Step 1: Write the failing tests** (`roles_app`, `as_user`, `csrf` helper from `tests.test_sentinel`):
  ```python
  def test_viewer_and_noserver_cannot_request(tmp_path):
      app, s, c = roles_app(tmp_path)
      vv = as_user(app, "vv")
      assert vv.get("/requests").status_code == 404
      assert post(vv, "/requests", server_id=2, role="viewer").status_code == 404
      assert c.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0

  def test_request_flow(tmp_path):
      app, s, c = roles_app(tmp_path)
      dd = as_user(app, "dd")
      page = dd.get("/requests").text
      assert "meridian" in page or "MERIDIAN corp" in page
      assert post(dd, "/requests", server_id=2, role="developer", note="deploys").status_code == 303
      rid = c.execute("SELECT id FROM access_requests").fetchone()[0]
      mm = as_user(app, "mm")
      assert post(mm, f"/requests/{rid}/approve", role="developer").status_code == 404   # not his server
      own = as_user(app, "own")
      assert "deploys" in own.get("/requests").text
      r = post(own, f"/requests/{rid}/approve", role="developer", items=["gamma"])
      assert r.status_code == 303
      assert access.memberships(c, user(c, "dd")["id"])[2] == "developer"
      assert c.execute("SELECT server_id FROM audit WHERE action = 'access request approved'").fetchone()[0] == 2

  def test_approve_sets_role_projects_mail(tmp_path):
      # mm decides a request on redwood-staging from 'out' (developer on meridian after a direct set_member)
      ...  # role viewer + items ["alpha", "server"]: projects == scopes == {"alpha", "server"}

  def test_cancel_only_own(tmp_path):
      ...  # dn cannot cancel dd's request (404); dd can (303, status cancelled)

  def test_noserver_page_text(tmp_path):
      ...  # a user with no membership gets 403 noserver page containing "No servers yet" and no "<select"
  ```
  (`post(tc, path, **data)` = GET `/requests` or `/me` for the csrf then POST with `follow_redirects=False`;
  write it once at the top of the file.)
- [ ] **Step 2: Run** — fails (404 on GET /requests for dd).
- [ ] **Step 3: Implement** routes and template.
- [ ] **Step 4: Run** the file and the full suite — pass.
- [ ] **Step 5: Commit** `feat(members): /requests: ask for access, decide, cancel`.

---

## Task 4: Request mails

**Files:**
- Modify: `sentinel/mailer.py`, `sentinel/routes/members.py`
- Test: `tests/test_requests_web.py`

**Interfaces:**
- Produces in `mailer.py`:
  - `send_access_request(settings, to: list[str], requester: str, server, role: str, note: str, link: str) -> str`
    — subject `f"{subject_prefix(server)} {requester} asks for {role} access"`; body names the server
    with `server["name"]`, the note (plain text, cut to 500), and `link` (`{base_url}/requests`). Uses
    `render("message.html", ...)`. Returns the subject.
  - `send_request_decision(settings, to: str, server, approved: bool, role: str | None) -> str` —
    subject `f"{subject_prefix(server)} Your access request was approved"` / `"... was not approved"`.
- Routes call them after the DB commit, only when SMTP is configured
  (`settings.smtp_host and settings.smtp_from`) and the address exists; a send error writes audit
  `"request mail failed"` with the exception text cut to 300 and never fails the request.
- Recipients of a new request: e-mails of `accessreq.approvers(conn, server_id)` (owner fallback).

- [ ] **Step 1: Write the failing test** (monkeypatch `mailer.send` to record `(subject, to)`; settings
  with `smtp_host="smtp.test"`, `smtp_from="s@test"`):
  ```python
  def test_request_mail_recipients(tmp_path, monkeypatch):
      sent = []
      monkeypatch.setattr(mailer, "send", lambda st, subj, text, html=None, to=None: sent.append((subj, list(to))))
      app, s, c = roles_app(tmp_path, smtp_host="smtp.test", smtp_from="s@test")
      dd = as_user(app, "dd")
      post(dd, "/requests", server_id=2, role="viewer")
      assert sent == [("[MERIDIAN corp] dd asks for viewer access", [auth.SUPERADMIN_EMAIL])]
      # a request from 'out' on redwood-staging goes to mm only
      ...
      assert sent[-1][1] == ["mm@redwood.example"]

  def test_decision_mail_and_mail_failure_does_not_block(tmp_path, monkeypatch):
      ...  # approve → ("[MERIDIAN corp] Your access request was approved", ["dd@redwood.example"]);
           # send raising RuntimeError → 303, status approved, audit 'request mail failed'
  ```
  (Check `roles_app(..., **kw)` passes smtp settings through `settings_for`; if not, set them on `s` before
  `create_app` in the test.)
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — pass; full suite.
- [ ] **Step 5: Commit** `feat(members): mail access requests and decisions`.

---

## Task 5: Users page — role explainer on top, servers as chips, request count

**Files:**
- Modify: `sentinel/templates/users.html`, `sentinel/templates/_roles.html`, `sentinel/routes/members.py`
- Test: `tests/test_members_pages.py` (create)

**Interfaces:**
- `users.html` order: page head → `{% include "_roles.html" %}` → Invite form → Accounts → Pending invitations.
- Accounts table columns exactly: `User`, `E-mail`, `2FA`, `Last login`, `Servers`, actions. `Servers` cell:
  one `<a class="tag" href="/admin/users/{id}#servers">{server name}: {role}</a>` per membership the
  viewer of the page may see (manager: only his servers); owner row: one tag `every server: owner`.
- `_roles.html` table gets the rows the spec §3 lists and today's file lacks:
  `Invite people` (viewer no · developer no · manager to this server, any role),
  `Ask for access to another server` (no · yes · yes),
  `Probe key and server settings` (no · no · read, new key with 2FA code).
- Page head shows `N access requests waiting` linking to `/requests` when `pending_for` is non-empty.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_users_page_explainer_first_and_chips(tmp_path):
      app, s, c = roles_app(tmp_path)
      html = as_user(app, "own").get("/admin/users").text
      assert html.index("What each role can do") < html.index("Invite someone") < html.index("Accounts")
      assert 'class="tag" href="/admin/users/' in html and "MERIDIAN corp: viewer" in html
      assert "Ask for access to another server" in html and "Probe key and server settings" in html

  def test_manager_sees_only_his_server_chips(tmp_path):
      app, s, c = roles_app(tmp_path)
      html = as_user(app, "mm").get("/admin/users").text
      assert "MERIDIAN corp" not in html

  def test_requests_waiting_link(tmp_path):
      ...  # after dd requests meridian: own's /admin/users contains '1 access request waiting' and href="/requests"
  ```
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — pass; full suite.
- [ ] **Step 5: Commit** `feat(members): users page explains roles first, servers as tags`.

---

## Task 6: /me — self-service mail per server, request link

**Files:**
- Modify: `sentinel/routes/members.py`, `sentinel/templates/me.html`
- Test: `tests/test_members_pages.py`

**Interfaces:**
- Produces `POST /me/mail` (server_id, scope list) — 404 when the server is not in
  `servers.visible(conn, user)`; allowed values: `access.effective_mail` rule applied with the user's
  own assignment — viewer: `effective_mail(want, projects(uid, sid), area keys)`; developer and manager:
  `want ∩ ({"*", "server"} ∪ area keys)`; `"*"` alone replaces a list (as `/admin/users/{uid}/notify`).
  Audit `"mail list changed"`, detail `"<username> on <slug> (self): <scopes or none>"`, `server_id` set.
  Redirect `303 /me?on=<sid>#mail`.
- `GET /me?on=<sid>` shows the read-only role/projects table (`_access.html`, unchanged) and one mail form
  for the chosen server (default: first visible), checkboxes only for what he may pick (viewer: his
  assigned projects, and `server` only when assigned; others: Everything, Server, each area).
- Shows `Ask for access to another server` link to `/requests` only when `accessreq.can_request`.
- The owner still redirects to his user page (today's behaviour).

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_me_mail_cut_to_visible(tmp_path):
      app, s, c = roles_app(tmp_path)
      vv = as_user(app, "vv")                       # viewer on redwood-staging, project alpha only
      assert post(vv, "/me/mail", server_id=1, scope=["alpha", "beta", "server", "*"]).status_code == 303
      assert access.scopes(c, user(c, "vv")["id"], 1) == {"alpha"}
      assert post(vv, "/me/mail", server_id=2, scope=["gamma"]).status_code == 404

  def test_me_mail_developer(tmp_path):
      ...  # dd: scope ["beta", "server", "nope"] → {"beta", "server"}; ["*", "beta"] → {"*"}

  def test_me_request_link_only_for_requesters(tmp_path):
      ...  # dd's /me has href="/requests"; vv's has not
  ```
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — pass; full suite.
- [ ] **Step 5: Commit** `feat(members): /me picks own mail per server`.

---

## Task 7: POST matrix and leak tests for every members route

**Files:**
- Create: `tests/test_members_matrix.py`

**Interfaces:**
- Consumes everything above. No production code unless a row fails (then fix in the owning module,
  same commit).

- [ ] **Step 1: Write the test:** one table `CASES = [(path_template, form, {role: expected_status})]`
  for every POST in `routes/members.py` (invite, member, projects, notify, email, reset, reset-2fa,
  delete, invites revoke, requests create/cancel/approve/reject, me/mail) × actors
  `own, mm, dd, dn, vv, v0, out` plus anonymous (expect 303 to `/login`). Targets: a meridian-only user
  (`out`) for manager rows (expect 404 for `mm`), redwood-staging users for allowed rows (303).
  Plus GET leaks: `/admin/users` as `dd`/`vv` → 403; `/admin/users/<out id>` as `mm` → 404;
  `/requests` page of `mm` never contains `MERIDIAN corp` in "Waiting for you".
  ```python
  @pytest.mark.parametrize("path,form,expect", CASES)
  def test_post_matrix(tmp_path, path, form, expect):
      app, s, c = roles_app(tmp_path)
      for who, status in expect.items():
          tc = anonymous(app) if who is None else as_user(app, who)
          assert post(tc, fill(path, c), **form).status_code == status, (who, path)
  ```
- [ ] **Step 2: Run** — expect pass if Tasks 1–6 are right; investigate any failure (do not loosen the matrix).
- [ ] **Step 3: Commit** `test(members): POST matrix and leak tests`.

---

## Task 8: Report and deploy notes

**Files:**
- Create: `/home/alix/web/sentinel/.superpowers/sdd/2026-11-24-session2/members-report.md`

- [ ] **Step 1:** Run the full suite and the prod-copy check `python deploy/roles-check.py <copy of prod DB>`
  (from roles-core): no error; `access_requests` exists after connect.
- [ ] **Step 2:** Report: what changed, routes added, mails, the deploy step (DB backup
  `data/sentinel.db.pre-members-<date>`, no data migration — only a new table), follow-ups
  (alias on Users pages after servers-admin; Requests menu entry in shell-nav).
- [ ] **Step 3: Commit** nothing (report lives outside the repo).

---

## Self-review

- Spec coverage: §4 table (Task 2), §7.5 requests flow (3, 4), role explainer + chips (5), manager sees
  only his servers (5, 7), invite with role per server incl. manager (already in roles-core; covered by
  Task 7 matrix), no-server page (3), /me self-service mail (6), §8 POST matrix (7), §9 route split (0, 1).
- Not in this plan: nav redesign (shell-nav), alias display (servers-admin follow-up).
- Types: `server_id` is `int` everywhere; projects are `set[str]` in `access`, lists in forms.
