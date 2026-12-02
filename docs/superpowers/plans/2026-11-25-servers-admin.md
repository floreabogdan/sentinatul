# servers-admin Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use subagent-driven-development (recommended) or
> executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Admin › Servers becomes cards plus a clear detail page; every server has a display name (real
hostname or main domain) and an alias (Alix's internal name) shown wherever its IP, slug or name appears;
the probe key is shown once on an "Install the probe" screen and can be regenerated with a 2FA code; the
probe update policy is editable (off/manual only — auto stays disabled for now); the server's manager may
press the probe "Update now" (2FA) too.

**Architecture:** `sentinel/servers.py` stays the registry (adds `alias`, `label`, `address_labels`,
`reported_hostname`, `regenerate_key`). Every `/admin/servers…` route moves from `sentinel/web.py` to
`sentinel/routes/servers.py` (module created empty by the shared Task 0 of the members-ui plan).
Templates: `servers.html` (cards + add form), `server.html` (sections), new `server_install.html`
(the one-time key screen). Probe update routes from `probe-updater` move with them; logic stays in
`sentinel/probeupdates.py`.

**Tech Stack:** Python 3.13, FastAPI, Jinja2, SQLite, pytest + TestClient, pyotp.

**Spec:** docs/superpowers/specs/2026-11-24-roles-ui-design.md §3 (server settings/probe key row),
§7.4 (Admin › Servers, name everywhere), §8, §9; docs/superpowers/specs/2026-11-24-probe-management-part5-design.md
(update policy, signed releases).

**Base:** `main` after `roles-core` and `probe-updater` are merged, plus the shared Task 0 commit of
docs/superpowers/plans/2026-11-25-members-ui.md. Worktree `/home/alix/web/sentinel-servers`, branch
`servers-admin`. Tests: `/home/alix/web/sentinel/.venv/bin/python -m pytest -q` from the worktree.

## Global Constraints

- No JS framework; CSP `script-src 'self'`, no inline script/style; all forms work without JS
  (`data-copy` buttons are progressive; text stays selectable).
- The slug never changes (URLs, `data/inbox/<slug>/`, AI keys `host:<slug>:checks`, Trivy job files).
- The probe token is never stored in plain text (only `token_sha256`) and never shown again after the
  response that created it. No show/hide control.
- Generating a new key requires a 2FA code (`auth.verify_totp`), is allowed to the owner and to that
  server's manager (`access.can(conn, user, sid, "probe_key")`), and is audited with `server_id`.
- Creating/deleting servers and editing collection/actions/identity stays owner-only (`superuser_user`).
  Managers get a read-only detail page of their servers (plus "Generate new key").
- Do not redesign navigation (`shell-nav`). This branch owns all `sentinel/static/style.css` changes.
- Local server (`is_local`, redwood-staging): no probe key, no install screen; only identity fields editable.
- Probe auto-update stays OFF (Alix m01801): the UI offers only `off` and `manual`; no auto toggle is
  rendered; no data change (`servers.auto_update` stays 0, so `probeupdates.offer_for` never auto-offers).
  The redwood-staging canary comes later, in its own branch.

## Out of scope (Alix m01801)

- Glob project roots (`/home/*/projects`) → probe 1.3. Roots stay absolute paths; reject `*`/`?` with
  "Globs are not supported yet (probe 1.3)".
- cPanel `project_dirs` field → added with the client (Lite) rollout.
- Auto-update policy and canary rules.
- Re-inviting stale invites (stefan, marius) — Alix does it by hand after deploy; no code.

## Review Focus

- The new key is shown exactly once and the old token stops working at once — Task 5
  (`test_new_key_once_and_old_token_dead`).
- A manager can generate a key only for his server, only with a valid fresh 2FA code; developers,
  viewers and other managers get 404 — Task 5 (`test_new_key_permissions`).
- Every place that printed a server IP, slug or bare name now prints the display name with the alias —
  Task 2 (`test_ip_filter_labels_server_addresses`, `test_audit_shows_server_label`,
  `test_mail_subject_and_body_use_label`).
- Partial edits never blank other fields (the "use reported hostname" button posts only `name`) —
  Task 3 (`test_use_reported_hostname_changes_only_name`).
- Explicit `/enable` and `/disable` routes; no `/{sid}/{state}` catch-all left that could swallow
  `/key` or `/probe/policy` — Task 4 (`test_no_catch_all_route`).
- A manager can request a probe update only on his own server, only with a fresh 2FA code; `auto` can
  never be set from the UI — Task 7 (`test_manager_update_now`, `test_update_policy`).

## Shared files (parallel with members-ui)

| File | servers-admin | members-ui |
| --- | --- | --- |
| `sentinel/web.py` | removes the servers block (~1565–1661) and probe-update routes; changes `ip_tag`/`iptext` (~153–170) and `/audit` `srv_names` | removes the Users/invite/me block |
| `sentinel/db.py` | `migrate_alias()` + call in `connect()` | `access_requests` in `SCHEMA` |
| `sentinel/mailer.py` | `subject_prefix`, event/digest body labels | appends two request-mail functions |
| `sentinel/static/style.css` | all new CSS | none |
| `sentinel/invites.py` | consumes `invites.create` (manager by e-mail) | creates it in Task 0 |

---

## Task 1: servers.alias column and label helpers

**Files:**
- Modify: `sentinel/db.py`, `sentinel/servers.py`
- Create: `tests/test_server_identity.py`

**Interfaces:**
- Produces migration `db.migrate_alias(conn)` called from `connect()` after the existing migrations:
  `ALTER TABLE servers ADD COLUMN alias TEXT NOT NULL DEFAULT ''` (ALTER-if-missing with the existing
  OperationalError race guard), then `UPDATE servers SET alias = slug WHERE alias = ''` once
  (only in the same call that added the column). `name` is not touched.
  The same function also adds `ssh_user TEXT NOT NULL DEFAULT ''` and `ssh_port INTEGER` (Alix m01801:
  SSH user on the add/edit form, used in the install commands; today `ssh_port` is only folded into
  `expected_ports`, so it is stored too). No backfill: existing servers show `<user>` / the port parsed
  from nothing until Alix fills them in.
- `servers.EDITABLE` gains `"alias"`, `"ssh_user"`, `"ssh_port"`; `servers.add(...)` gains keywords
  `alias: str = ""` (empty → slug) and `ssh_user: str = ""`, and stores `ssh_port`.
- Validation: `ssh_user` empty or `^[a-z_][a-z0-9_.-]{0,31}$` (it is printed inside shell commands);
  `ssh_port` 1–65535.
- `servers.label(server) -> str` — `"name · alias"`; just `name` when alias is empty or equals name
  (case-insensitive); `name` falls back to slug.
- `servers.address_labels(conn) -> dict[str, str]` — `{address: label}` for every server with a
  non-empty address (disabled included).
- `servers.reported_hostname(conn, sid) -> str | None` — `hostname` of the newest run of that server
  with a non-empty hostname; None when none or when it equals the current name.
- Validation in `add`/`update`: alias ≤ 40 chars, `[A-Za-z0-9._ -]`; name ≤ 80 chars, no `<>"[]`
  (it goes into mail subjects) — `ServerError` with a readable message.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_migration_fills_alias_with_slug(tmp_path):
      s, c = make_roles_db(tmp_path)          # server 2 meridian named 'MERIDIAN corp'
      row = c.execute("SELECT name, alias FROM servers WHERE slug = 'meridian'").fetchone()
      assert (row["name"], row["alias"]) == ("MERIDIAN corp", "meridian")

  def test_label():
      assert servers.label({"name": "elmwood.example", "alias": "meridian", "slug": "meridian"}) == "elmwood.example · meridian"
      assert servers.label({"name": "meridian", "alias": "meridian", "slug": "meridian"}) == "meridian"
      assert servers.label({"name": "", "alias": "", "slug": "birch"}) == "birch"

  def test_reported_hostname(tmp_path):
      s, c = make_roles_db(tmp_path)
      c.execute("INSERT INTO runs(server_id, dir, started_at, hostname) VALUES (2, 'meridian/x', '2026-11-25T00:00:00Z', 'srv1.elmwood.example')")
      assert servers.reported_hostname(c, 2) == "srv1.elmwood.example"

  def test_name_validation(tmp_path):
      s, c = make_roles_db(tmp_path)
      with pytest.raises(servers.ServerError):
          servers.update(c, 2, "own", "1.2.3.4", name="bad [name]")

  def test_ssh_user_and_port_stored_and_validated(tmp_path):
      s, c = make_roles_db(tmp_path)
      servers.update(c, 2, "own", "1.2.3.4", ssh_user="alix", ssh_port=38501)
      row = c.execute("SELECT ssh_user, ssh_port FROM servers WHERE id = 2").fetchone()
      assert (row["ssh_user"], row["ssh_port"]) == ("alix", 38501)
      for bad in ("root; rm -rf /", "Alix", "a b"):
          with pytest.raises(servers.ServerError):
              servers.update(c, 2, "own", "1.2.3.4", ssh_user=bad)
  ```
  (Adjust the `runs` INSERT columns to the real `runs` schema — read `db.SCHEMA` first.)
- [ ] **Step 2: Run** `pytest -q tests/test_server_identity.py` — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file and the full suite — pass.
- [ ] **Step 5: Commit** `feat(servers): alias column and label helpers`.

---

## Task 2: Display name everywhere (filters, audit, timeline, IP dossier, mails)

**Files:**
- Modify: `sentinel/web.py` (`ip_tag`, `iptext`, `/audit`), `sentinel/mailer.py`,
  `sentinel/templates/mail/events.html`, `sentinel/templates/mail/digest.html` (where the host name prints)
- Test: `tests/test_server_identity.py`

**Interfaces:**
- `ip_tag` and `iptext` become `@pass_context` filters: label lookup = `settings.ip_labels` merged with
  `servers.address_labels(conn)` (server labels win). The mapping is computed once per request in
  `render` and put in the template context as `ip_names`; filters read `ctx["ip_names"]` and fall back to
  `settings.ip_labels` when absent (mail templates). Output format unchanged:
  `11.22.33.55 [elmwood.example · meridian]`.
- `/audit`: `srv_names` values become `servers.label(row)`.
- `mailer.subject_prefix(server) -> str` = `f"[{server['name'] or server['slug']}]"` (display name only;
  short subjects). Mail bodies that name a server use `servers.label(server)`; event/digest headers say
  `"<label> (<address>)"` when address is set.
- Pages that print a server name in lists (Fleet cards, timeline, IP dossier "this is our server"):
  use `servers.label`. List them by `grep -rn "\['name'\]\|\.name }}\|srv_names" sentinel/templates sentinel/web.py`
  and change each; record the list in the commit message.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_ip_filter_labels_server_addresses(tmp_path):
      app, s, c = roles_app(tmp_path)
      c.execute("UPDATE servers SET name = 'elmwood.example', address = '11.22.33.55' WHERE slug = 'meridian'"); c.commit()
      own = as_user(app, "own")
      html = own.get("/ip/11.22.33.55").text
      assert "elmwood.example · meridian" in html

  def test_audit_shows_server_label(tmp_path):
      ...  # audit row with server_id 2 → /audit shows "elmwood.example · meridian"

  def test_mail_subject_and_body_use_label(tmp_path, monkeypatch):
      ...  # mailer._send_event_mail for server 2: subject starts "[elmwood.example]", html contains "elmwood.example · meridian"
  ```
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file, `tests/test_mailer*.py`, then the full suite — pass. Fix existing
  assertions that expected `[meridian]`/`[redwood-staging]` subjects only where the fixture now has a different
  display name (do not change fixture names).
- [ ] **Step 5: Commit** `feat(servers): show display name and alias wherever a server appears`.

---

## Task 3: Move server routes to routes/servers.py; partial edit

**Files:**
- Modify: `sentinel/web.py` (delete servers block + probe update routes), `sentinel/routes/servers.py`,
  `sentinel/servers.py`
- Test: `tests/test_server_identity.py`

**Interfaces:**
- Moved unchanged first: `GET /admin/servers`, `POST /admin/servers/add`, `GET /admin/servers/{sid}`,
  `POST /admin/servers/{sid}/edit`, `/rotate`, `/{state}`, `POST /admin/servers/{sid}/probe/update`,
  `/probe/auto`, `GET /admin/probe-releases`, `POST /admin/probe-releases/{seq}/yank`.
  Module-level helpers: `server_rows(conn, rows) -> list[dict]`, `target_server(conn, sid) -> Row` (404).
- Then: `POST /admin/servers/{sid}/edit` — every form field optional (`Form(None)`); only fields present
  in the form are passed to `servers.update` (None = unchanged). Sections post their own fields:
  identity (`name`, `alias`, `address`, `ssh_user`, `ssh_port`, `note`), collection (`roots`, `expected_ports`),
  actions (`ban`, `actions` list + hidden `actions_present=1` so "no actions" is distinguishable from
  "field not sent"). Local server: only identity fields accepted (others ignored, as today).

- [ ] **Step 1: Write the failing test:**
  ```python
  def test_use_reported_hostname_changes_only_name(tmp_path):
      app, s, c = roles_app(tmp_path)
      before = dict(c.execute("SELECT * FROM servers WHERE id = 2").fetchone())
      own = as_user(app, "own")
      r = post(own, "/admin/servers/2/edit", name="srv1.elmwood.example")
      assert r.status_code == 303
      after = dict(c.execute("SELECT * FROM servers WHERE id = 2").fetchone())
      assert after["name"] == "srv1.elmwood.example"
      assert {k: v for k, v in after.items() if k != "name"} == {k: v for k, v in before.items() if k != "name"}
  ```
- [ ] **Step 2: Run** — fails (today an edit without roots/ban/actions blanks them).
- [ ] **Step 3: Move routes, implement partial edit.** `grep -n '"/admin/servers\|probe-releases' sentinel/web.py`
  prints nothing afterwards.
- [ ] **Step 4: Run** the full suite — pass (all old servers/probe-update tests unchanged).
- [ ] **Step 5: Commit** `refactor(servers): routes in routes/servers.py, partial edits`.

---

## Task 4: Server cards, detail sections, explicit enable/disable, manager read-only

**Files:**
- Modify: `sentinel/routes/servers.py`, `sentinel/templates/servers.html`, `sentinel/templates/server.html`,
  `sentinel/static/style.css`
- Create: `tests/test_servers_admin_pages.py`

**Interfaces:**
- `GET /admin/servers`: owner sees all servers; a manager sees only servers he manages (read-only cards,
  no add form); anyone else 403 (`user_admin` gate, then filter). Card content: display name (big),
  alias small next to it, `address` (`|ip_tag`), kind (`local`/`full`/`lite`) and probe version,
  health line (`servers.health`), "last upload 5 min ago" / "last poll 1 min ago", enabled state
  (owner: a small form button Enable/Disable). Card links to the detail page.
- `GET /admin/servers/{sid}`: owner any; manager only his (else 404). Sections in this order, each a
  `<section class="card" id="...">`:
  `identity` (form: display name, alias, address, SSH user, SSH port, note; slug read-only with help "ID used in URLs and on
  disk"; when `reported_hostname` is set, a line "Reported hostname: X" + separate one-field form
  "Use it"), `probe` (version, blind spots, the probe-updates block from probe-updater, "Generate new key"
  form — Task 5), `collection` (project roots comma-separated with help "Absolute paths, comma-separated,
  e.g. /var/www, /home/meridian/projects"; expected ports), `actions` (ban method, enabled actions),
  `members` (server members with role, manager first; owner gets "Set manager" select of existing users
  — calls `access.set_member(conn, uid, sid, "manager", by)` + audit `"manager set"`).
  Manager view: same sections, all inputs `disabled`, no submit buttons except "Generate new key".
- Routes `POST /admin/servers/{sid}/enable` and `/disable` (owner). The `/{sid}/{state}` route is deleted.
- Route `POST /admin/servers/{sid}/manager` (owner; `user_id`), audit with `server_id`.
- CSS: `.server-cards` grid (auto-fill, minmax 18rem), `.server-card` with `.alias` muted small, health
  dot colors reuse existing `--ok/--warn/--bad` variables; motion only under
  `@media (prefers-reduced-motion: no-preference)`.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_cards_owner_and_manager(tmp_path):
      app, s, c = roles_app(tmp_path)
      html = as_user(app, "own").get("/admin/servers").text
      assert html.count('class="server-card') == 2 and "Add a server" in html
      mm = as_user(app, "mm").get("/admin/servers").text
      assert mm.count('class="server-card') == 1 and "Add a server" not in mm and "MERIDIAN corp" not in mm
      assert as_user(app, "dd").get("/admin/servers").status_code == 403

  def test_detail_sections_and_manager_read_only(tmp_path):
      ...  # own: ids identity/probe/collection/actions/members present; mm on /admin/servers/1: inputs disabled,
           # no 'action="/admin/servers/1/edit"' submit; mm on /admin/servers/2 → 404

  def test_no_catch_all_route(tmp_path):
      app, s, c = roles_app(tmp_path)
      paths = {r.path for r in app.routes}
      assert "/admin/servers/{sid}/{state}" not in paths
      assert {"/admin/servers/{sid}/enable", "/admin/servers/{sid}/disable"} <= paths

  def test_set_manager(tmp_path):
      ...  # own posts user_id of dn to /admin/servers/2/manager → access.memberships(dn)[2] == "manager", audit "manager set"
  ```
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.** Render both pages once in a browser-free check: the smoke crawler
  `/tmp/smoke/smoke.py` (if present) against a prod DB copy must give 200 for both pages.
- [ ] **Step 4: Run** the full suite — pass.
- [ ] **Step 5: Commit** `feat(servers): cards, detail sections, manager read-only view`.

---

## Task 5: "Install the probe" screen and "Generate new key"

**Files:**
- Create: `sentinel/templates/server_install.html`, `tests/test_probe_key.py`
- Modify: `sentinel/routes/servers.py`, `sentinel/servers.py`, `sentinel/probereleases.py`

**Interfaces:**
- `servers.regenerate_key(conn, sid, by, ip) -> str` — same as today's `rotate` (new token, store sha256)
  but audit action `"probe key generated"` with `server_id`; `rotate` stays as an alias for the CLI.
- `probereleases.fingerprint() -> str | None` — the release key id grouped by 4 hex chars
  (`"dbb2 2f89 … a676 4fce"` form; same grouping the probe-releases page uses today — move that code here).
- `server_install.html` context: `server`, `config_json` (pretty JSON of `servers.probe_config(settings, server, token)`),
  `fingerprint`, `first` (bool), `python_hint`. SSH user and port come from `server["ssh_user"]` /
  `server["ssh_port"]` (stored, Task 1); when empty the commands print `<user>` / `22` and a line
  "Set the SSH user on the server page to fill this in."
  Content:
  1. Warning: "This key is shown once. Copy it now; Sentinel keeps only a fingerprint of it."
  2. `config.json` in a `<pre data-copy>`.
  3. First install commands (when `first`):
     ```
     scp -P <ssh_port> -r probe-bundle/ <ssh_user>@<address>:/tmp/sentinel-probe/
     ssh -p <ssh_port> <ssh_user>@<address>
     cd /tmp/sentinel-probe && sudo sh install.sh --python /usr/bin/python3 --collect-now
     ```
     with a line "probe-bundle = probe/releases/<latest seq>/ files + sentinel-probe-updater.py,
     release-key.json, install.sh, the systemd units, and this config.json" and
     "Check the release key fingerprint printed by install.sh: <fingerprint>".
  4. New-key commands (when not `first`): `scp -P <ssh_port> config.json <ssh_user>@<address>:/tmp/sentinel-probe/`,
     then on the server
     `sudo sh install.sh --replace-config --python "$(readlink -f /opt/sentinel-probe/python3)"`
     (+ `--systemd-old` hint for systemd < 230), and "The old key stopped working now; the probe reports
     401 until you replace the config."
  The page is only ever returned as the response body of a POST (status 200, `Cache-Control: no-store`),
  never reachable by GET.
- `POST /admin/servers/add` success → renders `server_install.html` with `first=True` (instead of today's
  config block on the detail page).
- `POST /admin/servers/{sid}/key` (`code`) — 404 unless owner or `access.can(conn, user, sid, "probe_key")`;
  local server 400; wrong/reused code → audit `"probe key refused"` + 303 back with flash
  "Wrong 2FA code."; success → `regenerate_key` and `server_install.html` with `first=False`.
- `POST /admin/servers/{sid}/rotate` is removed (the CLI `server rotate` stays).

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_new_key_once_and_old_token_dead(tmp_path):
      app, s, c = roles_app(tmp_path)
      own = as_user(app, "own")
      old = servers.rotate(c, 2, "test", "127.0.0.1")
      c.execute("UPDATE users SET totp_last = 0"); c.commit()
      r = post(own, "/admin/servers/2/key", code=pyotp.TOTP(own.secret).now())
      assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
      token = re.search(r'"token": "([^"]+)"', r.text).group(1)
      assert token != old and "shown once" in r.text and "--replace-config" in r.text
      assert token not in own.get("/admin/servers/2").text
      assert upload_status(app, "meridian", old) == 401 and upload_status(app, "meridian", token) != 401
      assert c.execute("SELECT server_id FROM audit WHERE action = 'probe key generated'").fetchone()[0] == 2

  def test_new_key_permissions(tmp_path):
      ...  # mm on server 1 (his, but local) → 400; make meridian managed by mm in the test → 200 with a fresh code;
           # dd/vv/dn → 404; mm with wrong code → 303, audit 'probe key refused', token unchanged

  def test_add_shows_install_screen(tmp_path):
      ...  # own posts add form (slug birch2, address 66.77.77.14, ssh_port 35722) → 200, "Install the probe",
           # "scp -P 35722", fingerprint text, "--collect-now"; GET /admin/servers/<id> has no token
  ```
  (`upload_status(app, slug, token)` = POST a minimal invalid body to the probe upload endpoint with
  `Authorization: Bearer <token>`; 401 means rejected token, anything else means accepted auth. Read the
  existing probe API tests for the header and path before writing it.)
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file and the full suite — pass.
- [ ] **Step 5: Commit** `feat(servers): install screen and 2FA-protected new probe key`.

---

## Task 6: Add form — fieldsets, help, re-show typed values, optional manager

**Files:**
- Modify: `sentinel/templates/servers.html`, `sentinel/routes/servers.py`
- Test: `tests/test_servers_admin_pages.py`

**Interfaces:**
- Fieldsets: `Identity` (display name — help "Real hostname or main domain, e.g. elmwood.example", alias —
  help "Your own short name, e.g. meridian", slug — help "Lower-case ID used in URLs and on disk; cannot change
  later", address placeholder `11.22.33.55`, SSH user placeholder `alix` with help "Account you log in
  with to install the probe; used only in the install commands", SSH port placeholder `38501`, note),
  `Probe` (variant full/lite, update policy off/manual, default manual — no auto), `Collection` (project
  roots, help as Task 4),
  `Actions` (ban method, actions checkboxes), `Manager` (optional: select of existing non-owner users,
  or an e-mail + username to invite as manager).
- On `ServerError` or any validation error: status 400, the same page with the form filled with what was
  typed and the error above the fieldset that caused it (no redirect, nothing written).
- Manager by invite: `invites.create(conn, settings, by, ip, username, email, {sid: {"role": "manager", "projects": ["*"]}})`
  after the server row is committed; the install screen shows "Invitation sent to <email>" or the link
  when mail is off. Existing user: `access.set_member(..., "manager", by)` + audit `"manager set"`.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_add_form_reshows_values_on_error(tmp_path):
      app, s, c = roles_app(tmp_path)
      own = as_user(app, "own")
      r = post(own, "/admin/servers/add", slug="meridian", name="dup.example", address="10.0.0.9",
               ssh_user="deploy", ssh_port="2222")
      assert r.status_code == 400 and 'value="dup.example"' in r.text and 'value="2222"' in r.text
      assert 'value="deploy"' in r.text
      assert c.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 2

  def test_add_stores_ssh_user_in_commands(tmp_path):
      ...  # slug birch2, address 66.77.77.14, ssh_user alix, ssh_port 35722 → install screen contains
           # "scp -P 35722 -r probe-bundle/ alix@66.77.77.14:" and the row has ssh_user 'alix', ssh_port 35722

  def test_add_rejects_glob_roots(tmp_path):
      ...  # roots "/home/*/projects" → 400 with "Globs are not supported yet (probe 1.3)", nothing written

  def test_add_with_manager_invite(tmp_path):
      ...  # manager_email new@redwood.example + manager_username newm → invites row access == {"<sid>": {"role": "manager", "projects": ["*"]}}

  def test_add_with_existing_manager(tmp_path):
      ...  # manager_user = dn id → memberships(dn)[new sid] == "manager"
  ```
- [ ] **Step 2: Run** — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — pass; full suite.
- [ ] **Step 5: Commit** `feat(servers): clearer add form with optional manager`.

---

## Task 7: Update policy (off / manual) and "Update now" for managers

Alix (m01801): the server's manager may press the probe "Update now" too (2FA + CSRF); auto-update stays
disabled for now.

**Files:**
- Modify: `sentinel/routes/servers.py`, `sentinel/templates/server.html` (probe section), `sentinel/servers.py`,
  `sentinel/probeupdates.py` (only if needed, see below)
- Test: `tests/test_probe_key.py`

**Interfaces:**
- First check the merged base: `probeupdates.can_manage_probe`. At probe-updater head a611dc7 it is
  `can_manage_probe(user, server) -> bool` returning `auth.is_superadmin(user)` (owner only). impl-updater
  was asked to allow managers; if the merged base already does, this task only adjusts the template.
  Otherwise change it to `can_manage_probe(conn, user, server) -> bool` = owner, or
  `access.member_role(conn, user, server["id"]) == "manager"`; update every caller
  (`grep -rn can_manage_probe sentinel tests`). The update POST keeps its 2FA check
  (`probe_code_ok`, audit `"probe update refused"` on a bad code) and CSRF. Not for the local server.
- `servers.UI_UPDATE_POLICIES = ("off", "manual")` — what the UI may set. `UPDATE_POLICIES` (incl.
  `auto`) stays as the stored/probe-config domain.
- `servers.set_update_policy(conn, sid, policy, by, ip) -> None` — policy in `UI_UPDATE_POLICIES`
  else `ServerError`; audit `"probe update policy"` detail `"<slug>: <old> → <new>"` with `server_id`.
- `POST /admin/servers/{sid}/probe/policy` (`policy`) — owner only (`superuser_user`), CSRF, no 2FA
  (it changes only what Sentinel offers at the next poll). Local server: 400.
- Probe section: a 2-option select (off / manual) + Save, with one line each:
  off = "never offer an update", manual = "only when someone presses Update now (2FA)". When the stored
  value is `auto` (today redwood-staging/meridian/birch), show "auto (turned off for now — works like manual)"
  as the current value; no auto toggle is rendered (the `/probe/auto` route is not linked from any page;
  it stays owner-only and unchanged).
- "Update now" form (release select + 2FA code) is shown to the owner and to that server's manager.

- [ ] **Step 1: Write the failing tests:**
  ```python
  def test_update_policy(tmp_path):
      app, s, c = roles_app(tmp_path)
      own = as_user(app, "own")
      assert post(own, "/admin/servers/2/probe/policy", policy="off").status_code == 303
      assert c.execute("SELECT update_policy FROM servers WHERE id = 2").fetchone()[0] == "off"
      assert post(own, "/admin/servers/2/probe/policy", policy="auto").status_code == 400
      assert post(own, "/admin/servers/2/probe/policy", policy="always").status_code == 400
      assert post(as_user(app, "mm"), "/admin/servers/2/probe/policy", policy="manual").status_code in (403, 404)
      assert "/probe/auto" not in own.get("/admin/servers/2").text

  def test_manager_update_now(tmp_path):
      ...  # make mm manager of meridian (access.set_member); add a signed release row the way the probe-updater
           # tests do; mm GET /admin/servers/2 shows the "Update now" form; mm posts seq + fresh code → 303 and
           # an open probe_update_requests row; wrong code → audit 'probe update refused', no row;
           # dd (developer on meridian) and mm on a server he does not manage → 404
  ```
- [ ] **Step 2: Run** — fails. **Step 3: Implement.** **Step 4: Run** — pass; full suite.
- [ ] **Step 5: Commit** `feat(servers): probe policy off/manual, managers may update the probe`.

---

## Task 8: POST matrix, report, deploy notes

**Files:**
- Create: `tests/test_servers_matrix.py`; report `/home/alix/web/sentinel/.superpowers/sdd/2026-11-24-session2/servers-report.md`

- [ ] **Step 1: Write the matrix test** for every POST in `routes/servers.py` (add, edit, enable, disable,
  manager, key, probe/update, probe/auto, probe/policy, probe-releases yank) × `own, mm, dd, dn, vv, out`,
  anonymous → 303 `/login`. Expected: owner 2xx/303; manager only `key` and `probe/update` on his
  non-local server (others 403/404); everyone else 403 or 404, never 2xx.
- [ ] **Step 2: Run** — pass; fix the owning code if a row fails.
- [ ] **Step 3: Run** the full suite + `deploy/roles-check.py` on a prod DB copy: `alias` filled with slug
  for redwood-staging, meridian, birch; names unchanged.
- [ ] **Step 4: Report:** changes, deploy step (backup `data/sentinel.db.pre-servers-admin-<date>`;
  migration only adds `alias`, `ssh_user`, `ssh_port`), after deploy Alix sets display names (e.g. meridian →
  its real hostname) and SSH user/port for meridian (alix, 38501) and birch (35722); mail subjects will then
  change from `[meridian]` to `[<display name>]`. Stale invites (stefan, marius): Alix re-invites by hand.
- [ ] **Step 5: Commit** `test(servers): POST matrix`.

---

## Self-review

- Spec coverage §7.4: cards (T4), identity with alias + reported hostname + read-only slug (T1, T3, T4),
  probe section (T4, T5, T7), collection/actions/members (T4), add form with fieldsets/help/placeholders/
  re-show/manager (T6), key shown once + new key with 2FA, no show/hide (T5), name everywhere incl.
  filters/audit/mails (T2). §3: manager reads settings + new key + probe update (T4, T5, T7).
  §9: route split (T3). Alix m01801: SSH user field (T1, T5, T6), policy off/manual (T7), out-of-scope list.
- Types: `sid` int; UI policy str in `UI_UPDATE_POLICIES`; `ssh_port` int or None; `regenerate_key`
  returns the plain token only to the route that renders it.

## Decisions taken (Alix m01801)

1. A server's manager may press "Update now" (2FA + CSRF) — Task 7.
2. Glob project roots → probe 1.3 (out of scope; rejected with a clear message).
3. cPanel `project_dirs` → with the client rollout (out of scope).
4. "SSH user" field on add/edit, stored, used in install commands — Tasks 1, 5, 6.
5. Subjects `[display name]`, bodies "name · alias" — Task 2 as planned.
6. Auto-update disabled for now: UI offers off/manual only — Task 7.

## Open questions for Alix

- Show the alias next to server names on the Users pages (members-ui)? Proposed as a small follow-up
  after both branches merge.
