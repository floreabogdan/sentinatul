# Probe updater Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The probe updates itself to a release Alix signed: Sentinel offers it ("Update now" with TOTP, or auto-update after the 24 h redwood-staging canary), the probe downloads and checks it, a small root updater verifies again, self-tests, swaps atomically and rolls back by itself when the new version does not check in within 1 hour. Probe 1.2.0 is the first updatable version.

**Architecture:** Sentinel side: `sentinel/probeupdates.py` decides the offer per poll (header `X-Probe-Release: <seq>; kind=<manual|auto>`), serves the three release files to the server it offers them to, records what the probe reports in `probe_updates`, and drives the server page (Update now / auto toggle / history). Probe side: the poll fetches and checks a candidate into `state/update/`, a separate trust-anchor file `sentinel-probe-updater.py` (changed only by reinstall) installs it under `releases/<seq>/`, swaps the `current` symlink and runs the watchdog. `probe/relsig.py` is inlined into both built files by `probe/build.py`.

**Tech Stack:** Python 3.9+ stdlib (probe, updater), POSIX sh (`install.sh`), systemd units (birch systemd 229 compatible), Python 3.13 FastAPI/Jinja/SQLite (Sentinel), pytest, docker for the installer scenario test.

**Spec:** `docs/superpowers/specs/2026-11-24-probe-management-part5-design.md` §3.4, §4 (4.1–4.5), §6 step 2, §11 decisions 2–3.

**Base:** `main` with `probe-signing` merged (`probe/relsig.py`, `sentinel/probereleases.py`, `probe_releases` table, `probe/release-key.json` committed by Alix).

## Global Constraints

- Root layout (exact): `/opt/sentinel-probe/{release-key.json, sentinel-probe-updater.py, releases/<seq>/sentinel-probe.py, current -> releases/<seq>, config.json, python3, state/}`. Units run `/opt/sentinel-probe/current/sentinel-probe.py`. The updater and `release-key.json` are written only by `install.sh`.
- Local policy key `updates` in `config.json`: `"off" | "manual" | "auto"`; absent = `"manual"`; any other value → config error. `auto` accepts offers of kind `manual` and `auto`; `manual` accepts only `manual`; `off` accepts none. Sentinel writes `"auto"` for redwood-staging/meridian/birch and `"manual"` for other servers (column `servers.update_policy`, default `'manual'`).
- Offer header: `X-Probe-Release: <seq>; kind=<manual|auto>` on the 200 answer of `GET /api/probe/v1/actions`; the JSON body stays exactly `{"items": [...]}`. Probe parses it with `^(\d{1,9}); kind=(manual|auto)$`; anything else is ignored.
- Download: `GET /api/probe/v1/releases/<seq>/{manifest.json|manifest.sig|sentinel-probe.py}`, bearer token, https only, caps 64 KB / 1 KB / 2 MB (`relsig.MAX_PROBE`).
- Probe checks before handing over: signature + schema (`relsig.check_release`), `seq` equals the offered seq, `seq` > `state/release-seq`, `seq` not in `state/bad-seq`, `min_from_seq` ≤ current seq, `min_python` ≤ running Python, `needs_reinstall` false. The updater repeats all of them itself.
- Rollback window: **1 hour** (`DEADLINE = 3600`). Confirmation = both markers `state/update/ok-poll-<seq>` (a poll answered 200) and `state/update/ok-upload-<seq>` (a bundle upload answered 200) written by the new code.
- Keep only `current` and the previous release in `releases/`.
- Auto-update offers a release only when it was `confirmed` on server 1 (redwood-staging) ≥ 24 h ago and never `rolled_back` there; server 1 itself needs no canary. Until redwood-staging runs the probe (branch `staging-on-probe`) auto-update offers nothing: use "Update now". **Changed in review (I4):** the canary is the server named by `SENTINEL_PROBE_CANARY` (default redwood-staging, Alix 2026-11-25), and a release rolled back on any server is never auto-offered. Auto-update is off for now behind `SENTINEL_PROBE_AUTO_UPDATE` (Alix 2026-11-25): updates go by "Update now".
- "Update now" and turning auto-update on: superuser (`auth.is_superadmin`) + TOTP. (The roles branch will widen this to the server's manager; keep the check in one helper `can_manage_probe(user, server) -> bool`.) Turning auto-update off needs no TOTP.
- A reported `rolled_back` turns `auto_update` off for that server, mails `auth.SUPERADMIN_EMAIL` (`mailer.send(..., to=[...])`, subject `"[<server name>] probe update to <version> rolled back"`), writes an audit row, and closes the open request.
- systemd: no `ProtectSystem=strict`, no directives newer than 229 beyond those already used; timers/paths are never enabled by `install.sh` (`"enable"` must not appear in it).
- Probe 1.x (no `release_seq` in its status) is never offered anything; the server page shows "reinstall with probe ≥ 1.2 to enable updates".

## Review Focus

- A candidate written to `state/update/` that is a symlink, oversize, or whose `ready` names another seq than the directory → updater refuses, nothing in `releases/` changes → Task 5.
- Updater interrupted between the symlink swap and writing `pending.json` (crash, power loss): the next tick must end up either confirmed-path or rolled back, never "new code, no watchdog" → Task 5 (write `pending.json` **before** the swap; a pending whose seq ≠ `current` target is finished as rollback-to-previous).
- An offer for the seq the probe already runs, or for a seq in `bad-seq`, repeated every minute → no download, no log spam (one line per seq per day at most) → Task 4.
- Download endpoint asked by server B for a release offered only to server A, or for a yanked release → 404 → Task 2.
- A `manual` request for a release with `needs_reinstall` or `min_from_seq` above the server's seq → refused at request time with the reason shown, never offered → Task 1.

---

### Task 1: Sentinel — schema, status keys, offer logic (`sentinel/probeupdates.py`)

**Files:**
- Modify: `sentinel/db.py` (tables + `ALTER TABLE servers ADD COLUMN` guarded like lines 173–186)
- Modify: `sentinel/servers.py` (`STATUS_KEYS`, `clean_status`, `probe_config`, `health`)
- Create: `sentinel/probeupdates.py`
- Create: `tests/test_probe_updates.py`

**Interfaces:**
- Consumes: `probereleases.get/listing`, `db.audit`, `servers.get`, `servers.is_local`, `db.LOCAL_SERVER`.
- Produces:
  - Columns: `servers.auto_update INTEGER NOT NULL DEFAULT 0`, `servers.update_policy TEXT NOT NULL DEFAULT 'manual'` (migration sets `'auto'` for slugs `redwood-staging`, `meridian`, `birch`).
  - Tables: `probe_update_requests(id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, seq INTEGER NOT NULL, requested_by TEXT, requested_at TEXT NOT NULL, taken_at TEXT, closed_at TEXT, result TEXT)`; `probe_updates(id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, seq INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT, at TEXT, recorded_at TEXT NOT NULL)` + index `(server_id, recorded_at)`.
  - `servers.STATUS_KEYS` gains `"release_seq"`, `"updates"`, `"update"`; `clean_status` keeps `release_seq` only as int 1..10^9, `updates` only in `("off","manual","auto")`, `update` only as `{"seq": int, "state": one of UPDATE_STATES, "reason": str[:200], "at": str[:25]}`.
  - `probeupdates.UPDATE_STATES = ("downloaded", "refused", "swapped", "confirmed", "rolled_back")`
  - `probeupdates.reported(server) -> dict` (`{"release_seq": int|None, "updates": str|None}` from `probe_info`)
  - `probeupdates.offerable(conn, server, seq) -> str | None` (None = OK, else the reason: unknown/yanked/needs reinstall/min_from_seq/not newer/probe 1.x/updates off)
  - `probeupdates.request_update(conn, server, seq, by, ip) -> int` (raises `UpdateError(reason)`; closes an older open request with result `"replaced"`; audit `probe update requested`)
  - `probeupdates.set_auto(conn, server, on: bool, by, ip) -> None` (audit)
  - `probeupdates.canary_ok(conn, seq, now) -> bool`
  - `probeupdates.offer_for(conn, server, now, mark: bool = False) -> tuple[int, str] | None` (manual request first; then auto; `mark=True` sets `taken_at` once; closes requests that became pointless with the reason)
  - `probeupdates.record(conn, settings, server, update: dict, now) -> None` (insert when `(seq, state)` differs from the server's last row; on `confirmed`/`refused`/`rolled_back` close the open request for that seq with `"<state>: <reason>"`; on `rolled_back` the effects in Global Constraints; mail failure is logged, never raised)
  - `servers.record_status` calls `probeupdates.record` when the cleaned status has `update`.
  - `servers.probe_config` adds `"updates": server["update_policy"]`.
  - `servers.health(...)["outdated"]`: when `probe_releases` has a non-yanked release, `release_seq` < that max seq (or no `release_seq`); otherwise the current sha256 rule.

- [ ] **Step 1: Failing tests** (`tests/test_probe_updates.py`, temp DB, releases inserted directly as rows; servers with `probe_info` JSON set by hand):
  - `test_clean_status_update_keys` (bad types dropped, `updates` "maybe" dropped, reason cut to 200)
  - `test_no_offer_to_probe_1x` (`probe_info` without `release_seq` → `offer_for` None, `offerable` reason mentions reinstall)
  - `test_manual_request_offered_and_marked` (request seq 8, server on 7 → `(8, "manual")`; `mark=True` sets `taken_at` once)
  - `test_request_refused` parametrized: yanked, needs_reinstall, `min_from_seq` 8 > 7, seq 7 not newer, reported `updates` "off" → `UpdateError` with reason, no row
  - `test_request_closed_when_probe_already_there` (reported seq 8 → `offer_for` None and request closed `"already on seq 8"`)
  - `test_auto_needs_canary` (auto on, server meridian on 7, release 8 confirmed on server 1 23 h ago → None; 25 h ago → `(8, "auto")`; rolled back on server 1 → None)
  - `test_auto_requires_local_policy_auto` (reported `updates` "manual" → no auto offer, manual request still offered)
  - `test_auto_skips_seq_rolled_back_on_this_server`
  - `test_record_dedup_and_rollback_effects` (two identical reports → one row; `rolled_back` → `auto_update` 0, audit row, request closed, `mailer.send` called once with `to=[auth.SUPERADMIN_EMAIL]`, subject exact)
  - `test_probe_config_has_updates` and migration sets `'auto'` for the three slugs
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_probe_updates.py` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** new tests + full suite → PASS.
- [ ] **Step 5: Commit** `"sentinel: probe update offers, requests, reports"`

### Task 2: Sentinel API — offer header, hello, release download

**Files:**
- Modify: `sentinel/web.py` (`probe_actions` at the `@app.get("/api/probe/v1/actions")` route; two new routes next to it)
- Test: `tests/test_probe_api.py` (extend)

**Interfaces:**
- Consumes: `probeupdates.offer_for(..., mark=True)`, `probereleases.file_path`, `bearer_server`.
- Produces:
  - `GET /api/probe/v1/actions` → same JSON; header `X-Probe-Release: <seq>; kind=<kind>` when `offer_for` returns one.
  - `GET /api/probe/v1/hello` → `{"ok": true, "server": "<slug>"}`; bearer auth; does not touch `last_poll_at`.
  - `GET /api/probe/v1/releases/{seq}/{name}` → bytes, `application/octet-stream`, `Cache-Control: no-store`; 404 unless `offer_for(conn, server, now, mark=False)` returns this seq; 404 for any other name.

- [ ] **Step 1: Failing tests:** poll with an open request returns the header and body exactly `{"items": []}`; poll by a 1.x status has no header; hello 200 with token / 401 without; download by the offered server returns bytes identical to the stored file; by another server's token → 404; yanked → 404; name `../sentinel.db` and `config.json` → 404.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `"api: X-Probe-Release offer, hello, release download"`

### Task 3: Server page "Probe" section + timeline

**Files:**
- Modify: `sentinel/web.py` (server detail page context; POST routes)
- Modify: `sentinel/templates/server.html` (rendered by `server_page`, `sentinel/web.py:1393`)
- Modify: `sentinel/timeline.py` (`TYPES` gains `"probe": "Probe updates"`; `_probe_updates(conn, sid, since)` rows "probe <state> seq N (version)" + reason)
- Test: new `tests/test_probe_updates_web.py`; extend `tests/test_fleet_timeline.py`

**Interfaces:**
- Consumes: Task 1 functions, `auth.verify_totp`, `check_csrf`.
- Produces:
  - `can_manage_probe(user, server) -> bool` in `sentinel/probeupdates.py` (today: `auth.is_superadmin(user)`).
  - `POST /admin/servers/{sid}/probe/update` (`seq`, `code`, `csrf`) → `request_update`; flash "Update to <version> requested: the probe takes it on its next poll (≤ 1 min)." or the reason.
  - `POST /admin/servers/{sid}/probe/auto` (`on` "1"/"0", `code`, `csrf`; TOTP only when turning on).
  - Section content: installed version + `release_seq` + reported `updates` policy; target dropdown of releases that `offerable` accepts, each with its changelog in `<details>`; the open request with "waiting for the next poll" / "taken at …"; auto-update state; history (last 20 `probe_updates`); the sentence "The probe accepts only releases signed by Alix's key; Sentinel cannot change the code."; for 1.x "reinstall with probe ≥ 1.2 to enable updates" and no buttons; for `updates: off` "this server's config forbids updates" and no buttons.

- [ ] **Step 1: Failing tests:** admin non-superuser sees the section read-only and gets 403 on both POSTs; wrong TOTP → no request; OK → request row + flash text exact; auto on needs TOTP, auto off doesn't; changelog with `<b>` rendered escaped; timeline `type=probe` lists a `rolled_back` row with its reason.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** new + full suite → PASS; smoke crawl `/admin/servers/<id>` 200.
- [ ] **Step 5: Commit** `"web: server probe section (Update now, auto-update, history), timeline"`

### Task 4: Probe side — policy, offer, download, markers, `selftest`, build

**Files:**
- Modify: `probe/relsig.py` (wrap the code between `# >>> relsig` / `# <<< relsig` markers; no logic change)
- Modify: `probe/probe.py`
- Modify: `probe/build.py` (inline the relsig section into `sentinel-probe.py`; `EXAMPLE_CONFIG` gains `"updates": "manual"`)
- Regenerate: `probe/sentinel-probe.py`, `probe/config.example.json`
- Test: extend `tests/test_probe.py`, `tests/test_probe_actions.py`; new `tests/test_probe_update_client.py`

**Interfaces:**
- Consumes: relsig functions (inlined), Sentinel endpoints of Task 2.
- Produces (in `probe/probe.py`):
  - `PROBE_VERSION = "1.2.0"`; `BASE = Path("/opt/sentinel-probe")`; `RELEASE_KEY = BASE / "release-key.json"`; `UPDATE_POLICIES = ("off", "manual", "auto")`; `RE_OFFER = re.compile(r"^(\d{1,9}); kind=(manual|auto)$")`
  - `load_config` validates optional `updates`.
  - `release_seq(state: Path) -> int | None`; `bad_seqs(state: Path) -> set[int]`; `pending(state: Path) -> dict | None`
  - `update_status(state: Path) -> dict | None` (reads `state/update/status.json`) and `write_update_status(state, seq, st, reason="")`
  - `status(cfg, agent)` adds `release_seq`, `updates`, `update`.
  - `_http_get(cfg, path, limit) -> tuple[int, bytes]` (same TLS/redirect/token rules as `_http`; body longer than `limit` → `(413, b"")`)
  - `fetch_update(cfg, state, seq, kind, get=None, key_path=RELEASE_KEY, now=None) -> str` returns `"downloaded"`, `"skipped"` or `"refused"`; writes `state/update/cand-<seq>/{manifest.json,manifest.sig,sentinel-probe.py}` (0600) then `state/update/ready` (content `"<seq>\n"`, written via temp + `os.replace`) and the status file; `"skipped"` (no status write, no log beyond once per seq per day) when policy rejects the kind, seq ≤ current, seq in bad-seq, or a `ready` for that seq already exists.
  - `poll()`: the `http` callable may return `(code, body)` or `(code, body, headers)`; after the items, on 200 with a valid offer header → `fetch_update`; when `pending(state)` has `seq == release_seq(state)` → touch `state/update/ok-poll-<seq>`.
  - `collect()`: after an upload answered 200, same rule → `ok-upload-<seq>`.
  - `selftest(cfg_path) -> int` and CLI `selftest`: load config (root rules), state dir writable (create + remove a temp file in `STATE/tmp`), `build_bundle("audit", cfg, tmp_out, tmp_state)` in temp dirs, `GET /api/probe/v1/hello` == 200; prints `selftest ok` or `selftest failed: <reason>`; 0/1.
  - `main()`: `poll` returns early only when no action kind is enabled **and** `updates == "off"`.
  - `probe/build.py`: `sentinel-probe.py` = … + relsig section + probe body; `--check` covers it.

- [ ] **Step 1: Failing tests** (`tests/test_probe_update_client.py`; throwaway openssl key → `release-key.json` in tmp; fake `get` serving a signed release):
  - `test_config_updates_values` (absent → "manual"; "auto"/"off" OK; "yes" → `ProbeError`)
  - `test_offer_header_parsing` (`"8; kind=manual"` OK; `"8"`, `"8; kind=root"`, `"-1; kind=auto"`, 10 digits → ignored)
  - `test_fetch_downloads_and_hands_over` (files + `ready` == "8\n", status `downloaded`)
  - `test_fetch_policy` matrix: manual policy + auto offer → skipped; off → skipped; auto policy + manual offer → downloaded
  - `test_fetch_refuses` parametrized: bad signature, manifest seq ≠ offered, `min_from_seq` too high, `min_python` "3.99", `needs_reinstall` true, oversize body (413) → `refused`, status file has reason, no `ready`
  - `test_fetch_skips_current_and_bad_seq` and logs at most once per seq per day (capture `log`)
  - `test_poll_accepts_two_and_three_tuple_http` (existing fakes keep working)
  - `test_markers_written_only_for_pending_seq`
  - `test_selftest_ok_and_failures` (config wrong owner → 1; hello 503 → 1)
  - `test_main_polls_without_actions_when_updates_allowed`
  - existing `build.py --check` test passes with the regenerated file; `vermin` 3.9 test (if the suite has one) still passes
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**, then `python3 probe/build.py`. **Step 4: Run** new + full suite → PASS.
- [ ] **Step 5: Commit** `"probe 1.2.0: update offer, verified download, markers, selftest"`

### Task 5: The updater — `probe/updater.py` → `probe/sentinel-probe-updater.py`

**Files:**
- Create: `probe/updater.py` (docstring first; `# >>> updater-body` marker before the body, as `probe.py` does)
- Modify: `probe/build.py` (second output `probe/sentinel-probe-updater.py` = shebang + updater docstring + imports + relsig section + updater body; `--check` covers it)
- Create: `tests/test_updater.py`

**Interfaces:**
- Consumes: relsig (inlined); the probe's `selftest` CLI and the file layout of Global Constraints.
- Produces:
  - `DEADLINE = 3600`; `KEEP = 2`
  - `tick(base: Path, now: float | None = None, run=subprocess.run, after_swap: list[str] | None = None) -> int`
    1. `flock` `state/update.lock` (non-blocking; busy → return 0).
    2. **Watchdog** on `state/pending.json` `{seq, previous, deadline}`: both markers for `seq` → `confirmed` (status file, remove pending + markers, prune `releases/` to `current` + previous). Else if `current` does not point to `releases/<seq>` (crash between pending and swap) → finish as rollback. Else if `now > deadline` → `rollback(base, reason="no check-in within 1 hour")`.
    3. **Candidate** when `state/update/ready` exists and no pending: read seq (≤ 9 digits) — must match an existing `cand-<seq>` dir; open every file with `O_NOFOLLOW`, regular, size caps; `check_release` with `base/release-key.json`; seq > `release-seq`, not in `bad-seq`, `min_from_seq`, `min_python`, `needs_reinstall` false. Copy to `releases/<seq>.tmp/sentinel-probe.py` (0755, root) → rename to `releases/<seq>`. Run `[base/python3, releases/<seq>/sentinel-probe.py, --config, base/config.json, selftest]` (timeout 300 s): failure → status `refused` (`"selftest failed: <last output line>"`), add to `bad-seq`, remove `releases/<seq>`. Success → write `pending.json` (deadline = now + 3600), **then** swap `current` (`os.symlink` to a temp name + `os.replace`), write `state/release-seq`, status `swapped`, run `after_swap` (default: `["systemctl", "start", "--no-block", "sentinel-probe.service"]` when `/run/systemd/system` exists, else nothing).
    4. Always remove `ready` and every `cand-*` dir at the end.
  - `rollback(base: Path, reason: str) -> None` (current → previous, `release-seq` = previous, failed seq into `bad-seq`, status `rolled_back` with reason, remove pending + the failed release dir)
  - `verify(dir: Path, key: Path) -> dict` + CLI `verify DIR [--key FILE]` printing `ok <version> seq <seq>` (used by `install.sh`)
  - CLI: `sentinel-probe-updater.py [--base DIR] {tick|verify DIR [--key FILE]|status}`; must run as root unless `--base` is given (tests, later plain-user installs).

- [ ] **Step 1: Failing tests** (`tests/test_updater.py`; tmp `base` with `release-key.json`, a fake `python3` script that runs the candidate's `selftest` as a stub controlled by the test, `run` injected, `now` injected):
  - `test_install_swap_pending` (candidate 8 over current 7 → `current` → `releases/8`, `release-seq` 8, `pending.json` deadline now+3600, status `swapped`, `after_swap` called, candidate dir gone)
  - `test_selftest_failure_refuses` (stays on 7, 8 in `bad-seq`, `releases/8` gone)
  - `test_confirm_prunes` (markers present → status `confirmed`, `releases/` = {7, 8})
  - `test_deadline_rolls_back` (now = deadline + 1, no markers → current 7, `bad-seq` has 8, status `rolled_back`, reason exact)
  - `test_one_marker_is_not_enough` (only `ok-poll-8` → after deadline still rolls back)
  - `test_crash_between_pending_and_swap` (pending for 8, `current` still 7 → rollback state, no exception)
  - `test_refuses_bad_candidates` parametrized: symlinked file, oversize probe, `ready` says 9 but only `cand-8`, bad signature, seq ≤ current, seq in bad-seq → nothing in `releases/` changes, status `refused`
  - `test_lock_busy_returns_0`
  - `test_verify_cli_output`
  - `build.py --check` covers the updater; `vermin --target=3.9` on the built updater
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**, `python3 probe/build.py`. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `"probe: sentinel-probe-updater (verify, selftest, swap, 1 h watchdog, rollback)"`

### Task 6: `install.sh`, units, README — the 1.2 layout

**Files:**
- Modify: `probe/install.sh`
- Modify: `probe/systemd/sentinel-probe.service`, `sentinel-probe-inventory.service`, `sentinel-probe-poll.service` (ExecStart → `/opt/sentinel-probe/current/sentinel-probe.py`)
- Create: `probe/systemd/sentinel-probe-update.service`, `sentinel-probe-update.path`, `sentinel-probe-update.timer`
- Modify: `probe/README.md` (install from a signed release dir; enable line now `systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path`; matching disable line)
- Modify: `tests/test_probe.py` (`test_units_and_installer`), `tests/fixtures/probe/install-scenario.sh`, `test_installer_in_container` (mount a tmp dir with a throwaway-key signed release)

**Interfaces:**
- Consumes: updater `verify` CLI; release dir = `manifest.json`, `manifest.sig`, `sentinel-probe.py` (from `data/probe-releases/<seq>/` or the signed tar) + repo `probe/sentinel-probe-updater.py`, `probe/release-key.json`, `probe/systemd/*`.
- Produces:
  - Units: `sentinel-probe-update.service` = `Type=oneshot`, `ExecStart=/opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py tick`, `TimeoutStartSec=10min`, `Nice=10`, `MemoryMax=256M`, `ProtectSystem=full`, `PrivateTmp=yes`, `NoNewPrivileges=yes`; `.path` = `PathExists=/opt/sentinel-probe/state/update/ready`, `Unit=sentinel-probe-update.service`, `WantedBy=paths.target`; `.timer` = `OnBootSec=5min`, `OnUnitInactiveSec=5min`, `WantedBy=timers.target`.
  - `install.sh` new rules, all checked before changing anything:
    - source dir must hold `manifest.json`, `manifest.sig`, `sentinel-probe.py`, `sentinel-probe-updater.py`, `release-key.json`; `"$PYTHON" "$SRC/sentinel-probe-updater.py" --base "$SRC" verify "$SRC" --key "$SRC/release-key.json"` must print `ok …` (seq taken from it);
    - installed `release-key.json` that differs from the source one → die `"release key differs from the installed one; pass --new-key to change the trust anchor"` (new flag `--new-key`);
    - installed `state/release-seq` greater than the new seq → die `"installed release <n> is newer than <m>"`;
    - installs `release-key.json` 0644, `sentinel-probe-updater.py` 0755, `releases/<seq>/sentinel-probe.py` 0755, `current` symlink (temp + `mv -T`), `state/release-seq`; removes a 1.1-layout `$DEST/sentinel-probe.py`; `uninstall-ban` path uses `current/`;
    - `SERVICES`/`TIMERS` lists gain the update service/timer and a `PATHS` list with the `.path` unit (installed, disabled on uninstall, never enabled);
    - `--systemd-old` drop-ins also for the update service.
- [ ] **Step 1: Failing tests:** `test_units_and_installer` with the new ExecStarts and the three new units' exact keys; `"enable"` still absent from `install.sh`; scenario script: fresh install from a signed dir, re-run idempotent, refusal on unsigned/tampered dir, refusal on a different key without `--new-key`, refusal on lower seq, 1.1 flat layout migrated (old file removed, `current` present), uninstall removes the new units and `/opt/sentinel-probe`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** full suite (docker scenario included; `systemd-analyze verify` test) → PASS.
- [ ] **Step 5: Commit** `"probe: install.sh and units for the 1.2 signed layout and the updater"`

## After the branch (controller + Alix, not tasks)

1. Merge, deploy Sentinel (migration: new columns/tables).
2. Controller: `python3 tools/probe_release.py prepare 1.2.0 --min-from-seq 1` (writes changelog draft → edit → commit → prepare again). Alix: `python3 tools/probe_release.py sign 1.2.0`, uploads the tar on **Probe releases**.
3. Manual reinstall with the signed dir on meridian, then birch (`--python /opt/sentinel-probe/python/bin/python3 --systemd-old` there); enable the update `.path` + `.timer`; check the server page shows seq, `updates: auto`.
4. Test the update path end to end with a 1.2.1 no-op release (changelog "Update test."): "Update now" on meridian → swapped → confirmed within minutes; then a deliberately broken 1.2.2 on meridian only (selftest fails) → refused, stays on 1.2.1. Yank 1.2.2.

## Notes from the probe-signing review (2026-11-24, signing-review.md) — must hold in this branch
- The probe refuses any `seq` <= its stored seq and any seq in its bad-seq list.
- Document `min_from_seq`: probes installed before signing count as seq 0; the release tool defaults to 1, so they need the manual reinstall.
- Compare `min_python` numerically (tuple of ints), never as strings.
- Cap download sizes (manifest, signature, file) BEFORE calling `check_release`.
- When relsig is inlined into the built probe, `from __future__ import annotations` stays the first statement.
- The trusted public key comes only from install time (`release-key.json` installed by install.sh); never accept or replace it from Sentinel during an update.
