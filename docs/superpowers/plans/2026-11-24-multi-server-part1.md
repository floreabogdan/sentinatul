# Multi-server part 1 (servers, Full probe on meridian + birch, switcher, remote actions) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sentinel keeps running on redwood-staging and also shows meridian and birch: a root "Full" probe on each server uploads an hourly audit and a nightly inventory, Sentinel scans the inventory with Trivy centrally, admins switch servers in the top bar, and the 5 actions (remove key, ban/unban IP, restart/update container) reach the remote servers via a poll API, re-checked by the probe.

**Architecture:** One new dimension `server_id` (default 1 = redwood-staging) through DB, importer, insights, hostaudit, mail, AI, actions, web. A single-file stdlib probe (`probe/sentinel-probe.py`, built from `collector/sentinel-audit.py` + `probe/probe.py` so the audit code has one source) pushes a tar.gz bundle with a Bearer token to `/api/probe/v1/upload`; the web container validates/unpacks it, ingests the audit at once and queues inventories; a host path unit runs `sentinel-collect.py --remote` as `dev` (Trivy in Docker, `--network none`, read-only mount) and `python -m sentinel sync`. Remote actions: probe polls `GET /api/probe/v1/actions` every minute, validates, runs, posts the result.

**Tech Stack:** Python 3.13 (app, FastAPI, SQLite), Python ≥3.9 stdlib (probe; system 3.11 on meridian, python-build-standalone 3.12 on birch), Trivy 0.76.2 in Docker, systemd units (systemd 229 on birch, 252 on meridian), pytest.

**Spec:** [docs/superpowers/specs/2026-11-24-multi-server-probe-design.md](../specs/2026-11-24-multi-server-probe-design.md) — source of truth. Recon: [docs/servers-recon.md](../../servers-recon.md).

---

## Global Constraints

- redwood-staging behaviour stays as it is: same pages, counts, request-file + root-agent flow (`data/host/requests` → `/usr/local/sbin/sentinel-audit`), same kv keys, same `host:checks` AI key, CrowdSec only there. Only visible change for it: mail subjects `[redwood-staging] …` instead of `[sentinel] …` (spec §6).
- Migration copies `sentinel.db` next to itself before touching it (`sentinel.db.pre-servers-<UTC>`), runs in one transaction, keeps every `targets.id` (findings FK `ON DELETE CASCADE`).
- Probe: stdlib only, runs on Python 3.9 (tested in `python:3.9-slim`), never follows a symlink in a path a non-root user can write, never uploads a private key, never self-updates, never installs packages; writes only `/opt/sentinel-probe/state/`, the nginx deny file (meridian), the `SENTINEL-BAN` chain + 2 jumps (birch), `authorized_keys` of the key's user (as that user), and what `docker restart` / `docker compose` of the named service change.
- Files keep owners: never chown/chmod an existing file; user files edited by a child process that dropped to that user; root files edited atomically with a copy in `/opt/sentinel-probe/state/backups/`.
- Every command the probe or the agent runs: fixed argv list, no shell, minimal env (`CMD_ENV`), timeout.
- Probe data is untrusted in Sentinel: per-server token (sha256 stored), size/file-count limits, AI reads it inside `<data>`.
- Secrets never in the repo or in command lines: meridian root via `sudo -S` with `SUDO_PASSWORD` from `~/.config/servers/meridian.sudo.env` on stdin; birch sudo password = `SERVER_PASSWORD` from `~/.config/servers/redwood_docker_birch.env`, also on stdin. Probe tokens are shown once and go straight into `/opt/sentinel-probe/config.json` (mode 600).
- Production meridian/birch are Redwood's own; Alix OK'd root install there (2026-11-24). Anything else on those servers (other containers, nginx config other than one include file, packages, ufw) is not touched.
- Tests: `.venv/bin/python -m pytest -q` (32 passing at start, HEAD a1a6929). Each task ends green.

## Review Focus

1. Migration keeps redwood-staging data identical (ids, counts, P1–P4, active targets) — `tests/test_servers_db.py::test_migration_keeps_local_data`, `::test_migration_on_prod_copy` (Task 1).
2. A token can only write its own server; unknown/disabled/rotated → 401 + audit row — `tests/test_probe_api.py::test_token_isolation` (Task 7).
3. Bundle validation rejects traversal, symlinks, devices, unlisted files, oversize, too many files without touching the DB — `tests/test_probe_api.py::test_bad_bundles_rejected` (Task 7).
4. Probe refuses protected IP, non-allowlisted kind, replayed id, expired approval, malformed item, last key without password login — `tests/test_probe_actions.py::test_probe_refusals` (Task 10).
5. Remote file edits run as the file's owner and keep owner/mode; compose update refused when a compose file/Dockerfile is writable by someone outside root/docker — `tests/test_probe_actions.py::test_remove_key_as_owner`, `::test_update_ownership_rule` (Task 10).

## Decisions where the spec left room or was silent

- **Extra `servers` columns** beyond spec §1: `last_poll_at`, `probe_info` (JSON: allowed kinds, ban method/active, update_container state — §5/§8 need them shown), `expected_ports` (§6 per-server ports), `project_roots`, `ban`, `actions` (so a rotated token can regenerate the same config.json).
- **AI host key of redwood-staging stays `host:checks`** (spec §2 says `host:<slug>:checks`): avoids moving existing notes; remote servers use `host:<slug>:checks`.
- **Inbox/run naming:** redwood-staging keeps `inbox/<UTC>` and `runs.dir = <UTC>`; remote `inbox/<slug>/<UTC>`, `runs.dir = "<slug>/<UTC>"` (`runs.dir` is UNIQUE).
- **Shared audit code** = marker block in `collector/sentinel-audit.py` concatenated by `probe/build.py` into the committed single file; a test fails when the artifact is stale.
- **Two timers** (spec §3): hourly `collect --kind auto` (inventory when the last one is >20 h old and it is 01–05 local), and the 1-minute poll timer (enabled only when actions are configured).
- **Poll status** goes in an `X-Probe-Status` header on `GET /api/probe/v1/actions` (spec says GET).
- **Delivered but unanswered** actions fail after 30 min; 401 audit rows are throttled to one per IP per hour (a misconfigured probe polls every minute).
- **Certificates:** the probe sends metadata only (existing `certs()` via `openssl`), never PEM files; following the root-owned `letsencrypt/live` symlinks is allowed because only root can plant them.
- **meridian nginx bans:** `/etc/nginx/conf.d/sentinel-deny.conf` holds one `include` of the probe's deny file (Debian includes `conf.d/*.conf` in `http`); `nginx.conf` itself is not edited. Server blocks with their own `allow/deny` override it → listed as a blind spot.
- **Upload size on nginx-proxy:** `vhost/sentinel.preview.example_location` (`client_max_body_size 50m`), because a per-host `vhost/sentinel.preview.example` file would replace `vhost/default` and drop the Sentinel ban `if` for that host.
- **systemd 229 (birch):** `ProtectSystem=full` (not `strict`, added in 232) everywhere; `MemoryLimit=` and `SSL_CERT_FILE` via drop-ins.
- **Last-key guard / run as owner** are opt-in parameters (`guard`, `as_owner`) of the shared `remove_key`, used by the probe only, so redwood-staging's root agent behaves as before.

---

## File map

| File | Change |
|---|---|
| `sentinel/db.py` | `servers` table, `server_id` columns, `migrate_servers()`, `PRAGMA user_version = 1` |
| `sentinel/servers.py` (new) | registry: add/rotate/disable, token lookup, config.json, expected ports, visibility, health |
| `sentinel/importer.py` | server from `meta["server"]`, server-qualified `runs.dir`, deactivate within server, latest run per server |
| `sentinel/insights.py` | `Snapshot`/`snapshot`/`trend` per server |
| `sentinel/hostaudit.py` | per-server audit dir, kv keys, events, keys, checks, remote key requests |
| `sentinel/mailer.py` | `[server name]` subject prefix, per-server digest, remote recipients |
| `sentinel/ai.py` | `host:<slug>:checks` keys, per-server host prompt, planner over servers |
| `sentinel/actions.py` | `server_id`, allowed kinds, poll/result, delivered timeout |
| `sentinel/probeapi.py` (new) | bundle unpack/validate, receive, scan job, retention |
| `sentinel/web.py` + templates | switcher, `current_server`, all pages per server, Servers admin page, probe API routes |
| `sentinel/watch.py`, `sentinel/__main__.py` | loops over servers; `server` and `counts` CLI; `sync` imports every server |
| `collector/sentinel-audit.py` | shared-code markers, ban backends (`NginxProxyBan`, `NginxBan`, `FirewallBan`, `NoBan`), `remove_key(as_owner, guard)`, `run_out(user=)` |
| `collector/sentinel-collect.py` | `--remote DATA` (queued jobs) and `--rescan-remote DATA` |
| `probe/probe.py`, `probe/build.py`, `probe/sentinel-probe.py` (built, committed), `probe/systemd/*`, `probe/install.sh`, `probe/config.example.json` (new) | the probe |
| `deploy/sentinel-remote-scan.{path,service}`, `deploy/sentinel-remote-scan.sh`, `deploy/sentinel-scan.sh` | remote scan on redwood-staging |
| `Dockerfile` | copy `probe/sentinel-probe.py` into the image (current release sha256 for the Servers page) |
| `docs/servers-recon.md`, `NEXT.md`, `README.md` | status + install/uninstall |

---

### Task 1: `servers` table and `server_id` migration

**Files:**
- Modify: `sentinel/db.py`
- Modify: `sentinel/__main__.py` (new `counts` subcommand)
- Test: `tests/test_servers_db.py` (new)

**Interfaces:**
- Produces: table `servers(id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, address TEXT, variant TEXT NOT NULL DEFAULT 'full', token_hash TEXT UNIQUE, note TEXT, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT, last_upload_at TEXT, last_inventory_at TEXT, last_poll_at TEXT, probe_version TEXT, probe_sha256 TEXT, probe_info TEXT, expected_ports TEXT, project_roots TEXT, ban TEXT NOT NULL DEFAULT 'none', actions TEXT NOT NULL DEFAULT '[]', last_error TEXT)`; row `(1, 'redwood-staging', 'redwood-staging', '11.22.33.44', 'local', NULL, …)` always present.
- Produces: `server_id INTEGER NOT NULL DEFAULT 1` on `runs`, `targets` (`UNIQUE(server_id, kind, name)`), `events`, `ssh_keys` (`PRIMARY KEY(server_id, fingerprint, user)`), `cs_alerts`, `actions` (+ `delivered_at TEXT`), `key_requests` (+ `delivered_at TEXT`); indexes `targets_server`, `events_server(server_id, ts)`, `runs_server`.
- Produces: view `v_findings_all` gains `t.server_id`.
- Produces: `db.LOCAL_SERVER = 1`, `db.SCHEMA_VERSION = 1`, `migrate_servers(conn: sqlite3.Connection, db_path: Path) -> Path | None` (returns the backup path, None when nothing to migrate), called from `connect()` before `executescript(SCHEMA)`.
- Produces: CLI `python -m sentinel counts` → one JSON line `{"runs","targets_active","findings_open","p1","p2","p3","p4","ssh_keys","events","cs_alerts","actions","key_requests","ai_notes"}` (all for server 1). Helper `db.counts(conn, server_id=1) -> dict` uses exactly the SQL of Task 12 Step 1 (plus `server_id = ?` filters), so the before/after comparison on redwood-staging is like for like.

Migration algorithm (not obvious from the signature):
1. Old DB = `targets` exists and has no `server_id` column. Fresh DB → `executescript(SCHEMA)` creates the new shape, insert server 1, `user_version = 1`, done.
2. `conn.backup(sqlite3.connect(<db>.pre-servers-<UTC>))` (consistent copy even in WAL mode), file mode 600.
3. `PRAGMA foreign_keys = OFF` (outside the transaction), `BEGIN IMMEDIATE`, `DROP VIEW v_findings; DROP VIEW v_findings_all` (ALTER/RENAME checks views), create `servers` + row 1.
4. `ALTER TABLE … ADD COLUMN server_id INTEGER NOT NULL DEFAULT 1` for runs, events, cs_alerts, actions, key_requests; `ADD COLUMN delivered_at TEXT` for actions, key_requests.
5. Rebuild `targets` and `ssh_keys` (unique/PK change): `CREATE TABLE targets_new(<new shape>)`, `INSERT INTO targets_new(id, server_id, …) SELECT id, 1, … FROM targets`, `DROP TABLE targets`, `ALTER TABLE targets_new RENAME TO targets`; same for ssh_keys.
6. `PRAGMA foreign_key_check` must return no rows, else ROLLBACK and raise `RuntimeError("migration: foreign key check failed")`; `PRAGMA user_version = 1`; COMMIT; `PRAGMA foreign_keys = ON`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_servers_db.py
def make_old_db(path):  # the exact pre-migration SCHEMA (copy of db.SCHEMA at a1a6929, kept in tests/fixtures/schema_v0.sql)
    ...
def test_fresh_db_has_local_server(tmp_path):
    c = connect(tmp_path / "n.db")
    assert c.execute("SELECT slug, variant FROM servers WHERE id = 1").fetchone() == ("redwood-staging", "local")
    assert c.execute("PRAGMA user_version").fetchone()[0] == 1

def test_migration_keeps_local_data(tmp_path):
    # old DB with 2 runs, targets (one inactive), findings open/resolved, ssh_keys, events, actions, key_requests
    before = counts(old)            # same SQL as `python -m sentinel counts`, run on the old schema
    ids = [r[0] for r in old.execute("SELECT id FROM targets ORDER BY id")]
    c = connect(path)               # migrates
    assert counts(c) == before
    assert [r[0] for r in c.execute("SELECT id FROM targets ORDER BY id")] == ids
    assert c.execute("SELECT COUNT(*) FROM targets WHERE server_id <> 1").fetchone()[0] == 0
    assert list(tmp_path.glob("t.db.pre-servers-*"))     # backup next to it
    assert connect(path).execute("PRAGMA user_version").fetchone()[0] == 1   # second connect: no-op

def test_same_target_name_on_two_servers(tmp_path):
    # INSERT (server 1, image, nginx:1) and (server 2, image, nginx:1) both succeed; same server twice -> IntegrityError

@pytest.mark.skipif(not os.environ.get("SENTINEL_PROD_COPY"), reason="needs a copy of the production DB")
def test_migration_on_prod_copy(tmp_path):
    # copies $SENTINEL_PROD_COPY to tmp_path, counts() before, connect(), counts() after: equal; insights.snapshot totals equal
```

- [ ] **Step 2: Run, expect failures** — `.venv/bin/python -m pytest tests/test_servers_db.py -q` → `no such table: servers`.
- [ ] **Step 3: Implement** `SCHEMA` new shape (fresh DBs), `migrate_servers`, server-1 insert (`INSERT OR IGNORE`), `user_version`, view column, `counts` CLI (shared helper `db.counts(conn, server_id=1) -> dict`).
- [ ] **Step 4: Run all tests** — `.venv/bin/python -m pytest -q` → all pass (old tests create fresh DBs; nothing else changes yet).
- [ ] **Step 5: Prove it on a copy of the production DB** (read-only on the server; the copy holds password hashes + TOTP secrets → 600, deleted after):

```bash
S=~/.claude/skills/servers
$S/ssh.sh redwood-staging 'cd /var/www/utils/sentinel && docker compose exec -T app python -c "import sqlite3; s=sqlite3.connect(\"/data/sentinel.db\"); d=sqlite3.connect(\"/data/prod-copy.db\"); s.backup(d); d.close()" && chmod 600 data/prod-copy.db'
$S/scp.sh redwood-staging :/var/www/utils/sentinel/data/prod-copy.db /tmp/sentinel-prod-copy.db && chmod 600 /tmp/sentinel-prod-copy.db
$S/ssh.sh redwood-staging 'rm /var/www/utils/sentinel/data/prod-copy.db'
SENTINEL_PROD_COPY=/tmp/sentinel-prod-copy.db .venv/bin/python -m pytest tests/test_servers_db.py -q -k prod_copy
rm -f /tmp/sentinel-prod-copy.db /tmp/sentinel-prod-copy.db-*
```
Expected: `1 passed`. Write the before/after counts into the commit message.
- [ ] **Step 6: Commit** — `git add sentinel/db.py sentinel/__main__.py tests/test_servers_db.py tests/fixtures/schema_v0.sql && git commit -m "DB: servers table, server_id migration (redwood-staging = 1)"`

---

### Task 2: Server-aware importer and insights

**Files:**
- Modify: `sentinel/importer.py`, `sentinel/insights.py`, `sentinel/__main__.py` (`import`, `sync`)
- Test: `tests/test_servers_import.py` (new); existing `tests/test_sentinel.py` keeps passing unchanged

**Interfaces:**
- Consumes: `servers` table, `db.LOCAL_SERVER` (Task 1).
- Produces: `import_run(conn, run_dir: Path, force: bool = False) -> dict` — server = `meta["server"]` slug looked up in `servers` (missing key → server 1; unknown slug → `ValueError("unknown server …")`); `runs.dir` = `run_dir.name` for server 1, `"<slug>/<run_dir.name>"` otherwise; `INSERT … ON CONFLICT(server_id, kind, name)`; deactivation `UPDATE targets SET active = 0 WHERE server_id = ? AND id NOT IN (seen)`.
- Produces: inbox layout: server 1 unchanged (`inbox/<UTC>/`, `inbox/latest`); remote `inbox/<slug>/<UTC>/` + `inbox/<slug>/latest`. `latest_run_dir(inbox: Path, slug: str | None = None) -> Path | None`; `latest_runs(conn, inbox) -> list[Path]` (server 1 + every enabled remote server that has a dir). A remote run dir whose parent name ≠ `meta["server"]` → `ValueError` (a scanner bug can not file a run under another server).
- Produces: `insights.Snapshot(conn, server_id: int = 1)` (latest run, active targets, v_findings of that server only), `insights.snapshot(conn, server_id: int = 1)` (cache dict keyed by server_id, key also includes that server's max run id), `insights.trend(conn, server_id: int = 1, limit: int = 30)`.
- Produces: `python -m sentinel sync` imports `latest_runs()` (each skipped when already imported unless `--force`), then enrich + digest as today; `import [run_dir]` unchanged.

- [ ] **Step 1: Failing tests** (`tests/test_servers_import.py`, reuse `write_run` from `tests/test_sentinel.py` with a `server` meta key):
  - `test_same_image_on_two_servers_is_two_targets`: import local run + `inbox/meridian/<UTC>` run with the same image → 2 targets, `server_id` 1 and 2.
  - `test_deactivation_stays_within_server`: new meridian run without image X → meridian target X inactive, local target X still active.
  - `test_run_dir_names_do_not_collide`: same `<UTC>` name under local and meridian both import.
  - `test_snapshot_and_trend_per_server`: `snapshot(conn, 2).total.counts` only counts meridian findings; `trend(conn, 1)` unchanged by meridian runs.
  - `test_unknown_or_mismatched_server_refused`: meta `server: "nope"` → ValueError; run in `inbox/meridian/` with meta `server: "birch"` → ValueError.
- [ ] **Step 2:** run → fail (`no such column` / wrong counts).
- [ ] **Step 3:** implement as above.
- [ ] **Step 4:** `.venv/bin/python -m pytest -q` → all pass.
- [ ] **Step 5: Commit** — `git commit -am "Importer and insights per server"` (add the new test file).

---

### Task 3: Server-aware host audit, events, mail, AI keys, watcher

**Files:**
- Modify: `sentinel/hostaudit.py`, `sentinel/mailer.py`, `sentinel/ai.py`, `sentinel/watch.py`, `sentinel/templates/mail/*` (subject/heading only)
- Test: `tests/test_servers_host.py` (new); update subject assertions in existing tests (`[sentinel]` → `[redwood-staging]`)

**Interfaces:**
- Consumes: `servers` rows (Task 1), `snapshot(conn, server_id)` (Task 2).
- Produces (`sentinel/servers.py`, minimal part used here; rest in Task 4): `local(conn) -> sqlite3.Row`, `get(conn, sid) -> Row | None`, `by_slug(conn, slug) -> Row | None`, `enabled(conn) -> list[Row]`, `expected_ports(settings, server) -> tuple[int, ...]` (server 1 → `settings.expected_ports`; else parsed `server["expected_ports"]`).
- Produces `hostaudit` (every new parameter defaults to the local server, so existing callers/tests keep working):
  - `audit_dir(settings, server=None) -> Path` — local `settings.host_dir`; remote `settings.host_dir / "servers" / slug`.
  - `load(settings, server=None) -> dict | None` (cache keyed by path).
  - `ingest(conn, data, settings, server=None) -> int` — kv keys `host_audit_at` / `host_state` for local, `host_audit_at:<slug>` / `host_state:<slug>` remote; `ssh_keys` rows with `server_id`; events with `server_id`.
  - `checks(data, settings, server=None)`, `summary(data, settings, server=None)` — expected ports per server; new check area `docker`: compose files/Dockerfiles writable by others (from `data["compose_files"]`, Task 6), severity warn.
  - `keys(data, conn=None, server_id=1)`; `key_requests(conn, limit=20, server_id=1)`.
  - `add_event(conn, source, kind, severity, title, detail="", ref="", ts=None, scope="server", server_id=1)`.
  - `request_removal(conn, settings, key, by, server=None) -> str` — local: unchanged (request file); remote: only the `key_requests` row (`server_id`, status `pending`), delivered by the poll API (Task 9).
- Produces `mailer`:
  - `subject_prefix(server) -> str` = `f"[{server['name']}]"`; every subject (digest, event, invite stays `[sentinel]` because it is not about a server) uses it.
  - `recipients(conn, settings, server=None) -> list[tuple[str, set]]` — local unchanged; remote: `settings.mail_to` + admins (role admin, with email) whose `user_notify` has `*`, all with scopes `{"*"}`.
  - `build_digest(conn, since, base_url, scopes=None, summary=None, server=None)`; `send_digest(conn, settings, force=False)` loops `servers.enabled(conn)`, kv `digest_last` (local) / `digest_last:<slug>`; links carry `?server=<slug>`.
  - `send_events(conn, settings, hostname="")` groups unmailed events by `server_id`; throttle state per server (`events_mailed` local, `events_mailed:<slug>`).
- Produces `ai`:
  - `RE_KEY = ^(vuln:[A-Za-z0-9._:-]{3,80}|host:checks|host:[a-z0-9][a-z0-9-]{1,39}:checks|threat:[0-9a-fA-F.:/]{3,50})$`
  - `host_key(server) -> str` — `"host:checks"` for server 1 (existing notes stay valid), `f"host:{slug}:checks"` otherwise.
  - `host_prompt(settings, server=None) -> str` — local text unchanged; remote: generic context (server name, OS from the audit, variant Full, "no Docker on host nginx" facts) — no redwood-staging wording.
  - `build_prompt` resolves the server from the key; `candidates(conn, settings)` yields host keys for every enabled server with bad/warn checks; `threat:` and ban proposals stay local only.
- Produces `watch.run_once(settings, lapi=None, mail=True)`: local steps unchanged; then for each enabled remote server `hostaudit.load(settings, s)` + `ingest(…, s)` (a no-op when the file did not change, same cache as local). Task 9 adds `actions.expire_delivered` to this loop.

- [ ] **Step 1: Failing tests** (`tests/test_servers_host.py`):
  - `test_remote_audit_is_separate`: write local `audit.json` and `servers/meridian/audit.json` with different keys; ingest both → `ssh_keys` per server, kv `host_state:meridian` set, local `host_state` untouched; second remote ingest with a new key → one `new SSH key` event with `server_id = 2`.
  - `test_expected_ports_per_server`: meridian `expected_ports="80,443,38501"`: port 38501 public → no check; on local 38501 → flagged.
  - `test_mail_subject_and_recipients`: event on server 2 mails subject `[meridian] …`, goes to `mail_to` + an admin with scope `*`, not to a viewer with scope `*` nor a per-area viewer; local event subject `[redwood-staging] …`.
  - `test_digest_per_server_links`: digest for meridian only lists meridian findings, link contains `?server=meridian`.
  - `test_ai_host_keys`: `RE_KEY` matches `host:meridian:checks`, rejects `host:../x:checks`; `host_key(local)` is `host:checks`; `build_prompt` for `host:meridian:checks` contains meridian checks inside `<data>`.
  - `test_world_writable_compose_is_a_check`: audit with `compose_files=[{"path": "/var/www/corporate/docker-compose.yml", "mode": "0777", "owner": "marco"}]` → a `docker` warn check.
- [ ] **Step 2:** run → fail.
- [ ] **Step 3:** implement; update existing subject assertions in `tests/test_phase23.py`/`tests/test_phase45.py`/`tests/test_users.py`.
- [ ] **Step 4:** `.venv/bin/python -m pytest -q` → all pass.
- [ ] **Step 5: Commit** — `git commit -m "Host audit, mail, AI and watcher per server"`.

---

### Task 4: Server registry, tokens, config.json, CLI and Servers admin page

**Files:**
- Modify: `sentinel/servers.py`, `sentinel/__main__.py`, `sentinel/web.py`, `Dockerfile`
- Create: `sentinel/templates/servers.html`, `sentinel/templates/server.html`
- Test: `tests/test_servers_admin.py` (new)

**Interfaces:**
- Produces in `sentinel/servers.py`:
  - `RE_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")`, `VARIANTS = ("local", "full", "lite")`, `BAN_METHODS = ("nginx-proxy", "nginx", "firewall", "none")`, `ACTION_KINDS = ("remove_key", "ban_ip", "unban_ip", "restart_container", "update_container")`, `BLIND_SPOTS: dict[str, list[str]]` (full: "language packages inside images not scanned", "no attack detection (part 5)").
  - `new_token() -> str` (`"sp_" + secrets.token_urlsafe(32)`), `token_hash(token) -> str` (sha256 hex).
  - `add(conn, slug, name, address, ssh_port: int, variant="full", roots=(), ban="none", actions=(), note="") -> tuple[int, str]` — validates slug/variant/ban/actions; `expected_ports = f"80,443,{ssh_port}"`; returns `(id, token)`; audit row.
  - `rotate(conn, sid) -> str`, `set_enabled(conn, sid, enabled: bool)`, `listing(conn) -> list[Row]`, `update(conn, sid, **fields)` (name, address, note, expected_ports, project_roots, ban, actions only).
  - `by_token(conn, token: str) -> Row | None` — enabled non-local servers only.
  - `probe_config(settings, server, token) -> dict` — `{"server": slug, "url": settings.base_url, "token": token, "project_roots": [...], "docker": true, "max_upload_mb": 50, "actions": [...], "protected_ips": ["66.77.77.30", "11.22.33.44", server.address], "protected_keys": [], "ban": method}`.
  - `release_sha256() -> str | None` — sha256 of `/app/probe/sentinel-probe.py` (path `Path(__file__).parent.parent / "probe" / "sentinel-probe.py"`), cached.
  - `health(server, now=None) -> dict` — `{"audit_stale": last_upload > 3 h, "inventory_stale": last_inventory > 30 h, "outdated": probe_sha256 != release_sha256(), "poll_stale": actions and last_poll > 5 min}`.
- Produces CLI: `python -m sentinel server add SLUG --name N --address A --ssh-port P [--variant full] [--roots /var/www ...] [--ban nginx|firewall|none] [--actions remove_key,ban_ip,...] [--note T]` → prints the config.json once (token inside) on stdout and nothing else; `server rotate SLUG` (prints new config.json); `server disable SLUG` / `server enable SLUG`; `server list`.
- Produces routes (admins only, CSRF): `GET /admin/servers`, `POST /admin/servers/add` (form like the CLI; response page shows the config.json once in a `<pre>` + copy button), `GET /admin/servers/{sid}`, `POST /admin/servers/{sid}/edit`, `POST /admin/servers/{sid}/rotate`, `POST /admin/servers/{sid}/enable`, `POST /admin/servers/{sid}/disable`. Server 1 cannot be disabled/rotated. Columns: name, address, variant, probe version (+ "outdated"), last upload, last inventory (warn colours from `health`), last poll, allowed actions + ban method/active (from `probe_info`), blind spots, note, last_error.
- Produces `Dockerfile`: `COPY probe/sentinel-probe.py ./probe/sentinel-probe.py` (file created in Task 6; until then `release_sha256()` returns None and the page shows "—").

- [ ] **Step 1: Failing tests**: `test_add_returns_token_once_and_stores_hash` (DB holds only `token_hash`, `by_token(token)` finds it, `by_token("sp_x")` None); `test_rotate_and_disable_invalidate_token`; `test_cli_server_add_prints_config` (subprocess `python -m sentinel server add meridian … ` with `SENTINEL_DB` → stdout parses as JSON with `"server": "meridian"`, `"token"` starts `sp_`); `test_servers_page_admin_only` (viewer 403, admin sees meridian row; add form shows config once, reload does not); `test_local_server_cannot_be_disabled`.
- [ ] **Step 2:** run → fail. **Step 3:** implement. **Step 4:** full suite green.
- [ ] **Step 5: Commit** — `git commit -m "Servers registry: tokens, probe config, CLI, admin page"`.

---

### Task 5: Server switcher, visibility, every page per server

**Files:**
- Modify: `sentinel/web.py`, `sentinel/templates/base.html` (switcher), `dashboard.html`, `host.html`, `threats.html`, `access.html`, `actions.html` (server name in headings; remote-only notes), `sentinel/mapview.py` (no change expected; check)
- Test: `tests/test_servers_web.py` (new)

**Interfaces:**
- Consumes: `servers.visible`, `servers.expected_ports`, per-server `snapshot`/`hostaudit`/`ai.host_key` (Tasks 2–4).
- Produces `servers.visible(conn, user) -> list[Row]` — role admin → all enabled servers (id order, local first); viewer → `[local]`.
- Produces dependency `current_server(request, user=Depends(current_user), conn=Depends(db)) -> sqlite3.Row`: `?server=<slug>` (visible → `request.session["server"] = slug`; not visible/unknown → flash "No access to that server." and fall back) else `session["server"]` if still visible else local. Every page route gets `srv=Depends(current_server)` and passes `srv` to `render`.
- Produces in `shell_ctx(conn, srv, user)`: `servers` (visible list, switcher shown only when `len > 1`), `server` (current); P1/stale/host_bad/actions counts for `srv`; CrowdSec alert count only for local.
- Page rules: findings/vuln/targets/areas/area/map/dashboard queries add `server_id = ?`; `/vuln/{id}` rows of the current server (404 only when the vuln is unknown everywhere); `/host` expected ports from `servers.expected_ports(settings, srv)`, AI key `ai.host_key(srv)`; `/access` keys/removals/requests of `srv`; `/threats` on a remote server renders "Attacks are not collected on this server yet (part 5)."; `/ai/note` and `/ai/request` accept host keys of visible servers only (viewer asking `host:meridian:checks` → 404).
- Switcher: `<form method=get>` with `<select name=server>` + submit, no JS needed (CSP `script-src 'self'`); keeps current path.

- [ ] **Step 1: Failing tests**: `test_viewer_sees_only_local` (viewer `?server=meridian` → local data, flash, no switcher in HTML); `test_admin_switches_and_pages_follow` (admin `GET /findings?server=meridian` lists meridian CVE, not local; following `/` without param stays on meridian via session; `/host` uses meridian ports; `/threats` shows the not-collected text); `test_mail_link_switches` (`/vuln/CVE-X?server=meridian` shows meridian rows); `test_ai_host_key_visibility`.
- [ ] **Step 2:** fail. **Step 3:** implement. **Step 4:** full suite green (existing page tests run on local, unchanged output).
- [ ] **Step 5: Commit** — `git commit -m "Server switcher; all pages per chosen server; viewers see redwood-staging only"`.

---

### Task 6: Shared audit code and the single-file probe (collection, bundle, dry-run)

**Files:**
- Modify: `collector/sentinel-audit.py` (markers only + `run_out(user=None)`; behaviour unchanged)
- Create: `probe/probe.py`, `probe/build.py`, `probe/sentinel-probe.py` (generated, committed), `probe/config.example.json`
- Test: `tests/test_probe.py` (new), `tests/fixtures/probe/` (fake roots)

**Interfaces:**
- Sharing mechanism: `collector/sentinel-audit.py` gets `# >>> probe-shared` after its imports and `# <<< probe-shared` before `apply_requests`. `probe/build.py` writes `probe/sentinel-probe.py` = shebang + probe docstring + imports union + shared block verbatim + `probe/probe.py` body (from `# >>> probe-body`), and sets `PROBE_VERSION` from `probe/probe.py`. `python probe/build.py --check` exits 1 when the committed file differs. One source of truth: the audit functions (users, ssh_keys, sudoers, sshd_config, logins, fail2ban, listeners, firewall, updates, certs, remove_key, Agent) are only edited in `collector/sentinel-audit.py`.
- Produces in `probe/probe.py`:
  - `PROBE_VERSION = "1.0.0"`, `STATE = Path("/opt/sentinel-probe/state")`, `PREFIXES = ("manifest.json", "audit.json", "host/", "images/", "projects/")`.
  - `load_config(path: Path) -> dict` — refuses a config not owned by root or with mode & 0o077 (unless `--dry-run`); required keys from `probe_config` (Task 4).
  - `identity() -> dict` — `{"version", "sha256" (own file), "variant": "full", "hostname", "os_release": {...}, "uname": {...}, "collected_at", "python"}`.
  - `safe_read(root: str, rel: str, limit: int) -> bytes | None` — opens each path component with `O_NOFOLLOW` (dirs `O_DIRECTORY`) via `dir_fd`; last component must be `S_ISREG`; None otherwise.
  - `walk_projects(roots: list[str], compose_dirs: list[str]) -> list[dict]` — dirs under roots (not symlinks) + compose workdirs; each `{"name", "path", "owner", "lockfiles": [rel...], "magento"}` using `LOCKFILES`, `PRUNE`, `MAX_DEPTH` (same values as `sentinel-collect.py`, defined once in the probe body and asserted equal in a test); `os.walk(followlinks=False)`; skips symlinked dirs.
  - `docker_facts() -> dict` — `{"available": bool, "containers": [...] (shape of sentinel-collect `containers()`, env only `VIRTUAL_HOST`), "compose_files": [{"path", "owner", "group", "mode", "world_writable"}]}`.
  - `image_pkgdb(image_id: str, dest: Path) -> list[str]` — cache `STATE/images/<id>/`; `docker create --name sentinel-probe-<id[:12]> <id> true`, `docker cp -L <ctr>:<p> <tmp>` for `/etc/os-release`, `/usr/lib/os-release`, `/var/lib/dpkg/status`, `/var/lib/dpkg/status.d/`, `/lib/apk/db/installed`, `/var/lib/rpm/`; `docker rm -f` in `finally`; keeps only regular files.
  - `host_facts() -> dict` — os-release, `/etc/debian_version`, kernel `{"release","version","installed","reboot_required"}` (same shape as `kernel_info()`), `ssh_ports`, listeners (shared `listeners()`), services `{name: first line}` from fixed argv `SERVICES = {"nginx": ["nginx", "-v"], "apache2": ["apache2", "-v"], "php": ["php", "-v"], "mysqld": ["mysqld", "--version"], "mariadbd": ["mariadbd", "--version"], "redis-server": ["redis-server", "--version"], "rabbitmq": ["rabbitmqctl", "version"], "elasticsearch": ["/usr/share/elasticsearch/bin/elasticsearch", "--version"], "opensearch": ["/usr/share/opensearch/bin/opensearch", "--version"]}` (missing → skipped, timeout 15 s), vhosts, own addresses (`ip -o addr`).
  - `vhosts() -> list[dict]` — nginx `/etc/nginx/sites-enabled/*`, `/etc/nginx/conf.d/*.conf`; apache `/etc/apache2/sites-enabled/*`: `{"server": "nginx|apache", "file", "names": [...], "listen": [...], "root", "proxy_pass": [...]}` (regex parse, no includes followed beyond these dirs).
  - `audit_data(days=90) -> dict` — same keys as `sentinel-audit.py main()` (`schema, collected_at, hostname, as_root, users, ssh_keys, sudo, sshd, logins, fail2ban, listeners, firewall, updates, certs, lynis: None, blocklist`) + `compose_files`; certs from `/etc/letsencrypt/live`, `/etc/ssl/certs/ssl-cert-*`… (config key `cert_dirs`, default `["/etc/letsencrypt/live", "/etc/nginx/ssl", "/etc/apache2/ssl"]`) — metadata only, PEM never copied.
  - `build_bundle(kind: str, cfg: dict, out: Path) -> Path` — staging dir in `STATE/tmp`, files: `audit.json`, `host/facts.json` (identity + host_facts + docker_facts + projects), inventory only: `host/etc/os-release`, `host/etc/debian_version`, `host/var/lib/dpkg/status`, `images/<id>/…`, `projects/<name>/<rel lockfile>`; `manifest.json = {"schema": 1, "kind", "server", "identity", "status", "files": [{"path","size","sha256"}]}`; tar.gz with only regular files + dirs, uid/gid 0, mode 0644/0755; raises `BundleTooBig` above `max_upload_mb`.
  - `status(cfg) -> dict` — `{"version", "actions": allowed kinds after local capability checks, "ban": {"method", "active"}, "update_container": "ok" | reason}` (filled by Task 10; here returns configured actions).
  - `upload(cfg, path) -> int` — `urllib.request` POST `{url}/api/probe/v1/upload`, `Authorization: Bearer`, `Content-Type: application/gzip`, verified TLS (`ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))`), 3 tries with 30/120 s backoff, returns the HTTP status, never reads the body.
  - CLI: `sentinel-probe.py [--config /opt/sentinel-probe/config.json] collect [--kind audit|inventory|auto] [--dry-run --out DIR]`, `poll` (Task 10), `uninstall-ban` (Task 10). `auto` = inventory when `STATE/last-inventory` is older than 20 h and local hour in 1–5, else audit.
- Produces: `probe/config.example.json` (keys of `probe_config`, token `"sp_REPLACE"`).

- [ ] **Step 1: Failing tests** (`tests/test_probe.py`, module loaded from `probe/sentinel-probe.py` via `importlib` like `auditmod`):
  - `test_build_is_current`: `subprocess.run([sys.executable, "probe/build.py", "--check"]).returncode == 0`.
  - `test_shared_constants_match_collector`: probe `LOCKFILES`/`PRUNE`/`MAX_DEPTH` == `sentinel-collect.py` values.
  - `test_safe_read_never_follows_symlinks`: `root/proj/link -> /etc/passwd` → None; `root/proj/sub` symlink to dir with `composer.lock` → None; regular file → bytes.
  - `test_walk_projects_skips_symlinks_and_prunes`: fixture tree with `vendor/`, `node_modules/` and a symlinked dir → only real lockfiles, Magento version from fixture composer.lock.
  - `test_bundle_contents_and_manifest`: `build_bundle("inventory", cfg, out)` with fake roots (monkeypatched host paths) → tar members all regular/dir, all under `PREFIXES`, every file listed in manifest with matching sha256; no `*.key`/`privkey*` anywhere.
  - `test_bundle_size_limit`: `max_upload_mb=0` → `BundleTooBig`.
  - `test_vhosts_parse`: nginx fixture with `server_name a.ro b.ro; listen 443 ssl; root /var/www/a; proxy_pass http://127.0.0.1:8080;` and apache fixture `ServerName`/`ServerAlias`/`DocumentRoot`.
  - `test_runs_on_python39` (skip when `docker` is missing):
    ```bash
    docker run --rm -v "$PWD":/src:ro python:3.9-slim sh -c \
      'python /src/probe/sentinel-probe.py --config /src/tests/fixtures/probe/config.json collect --kind inventory --dry-run --out /tmp/b && python -c "import tarfile,glob; t=tarfile.open(glob.glob(\"/tmp/b/*.tar.gz\")[0]); print(len(t.getnames()))"'
    ```
    expected: exit 0, a number > 3.
- [ ] **Step 2:** run → fail. **Step 3:** implement (`build.py`, `probe.py`, markers, `run_out(cmd, timeout=120, keep=1500, user=None)` passing `user=`/`group=`/`extra_groups=` to `subprocess.run` when set), then `python probe/build.py`.
- [ ] **Step 4:** full suite green, including `tests/test_keys.py` and `tests/test_phase45.py` (sentinel-audit.py behaviour unchanged).
- [ ] **Step 5: Commit** — `git add collector/sentinel-audit.py probe tests/test_probe.py tests/fixtures/probe && git commit -m "Probe: single-file Full collector built from the shared audit code"`.

---

### Task 7: Upload endpoint, safe unpack, audit ingest, scan job

**Files:**
- Create: `sentinel/probeapi.py`
- Modify: `sentinel/web.py` (routes), `sentinel/servers.py` (`record_status`)
- Test: `tests/test_probe_api.py` (new)

**Interfaces:**
- Consumes: `servers.by_token` (Task 4), `hostaudit.audit_dir/ingest` (Task 3), bundle format (Task 6).
- Produces constants: `MAX_UPLOAD = 50 << 20`, `MAX_UNPACKED = 300 << 20`, `MAX_FILES = 20_000`, `MIN_INTERVAL = 300` s, `KEEP = 14`.
- Produces `class BundleError(ValueError)`; `unpack(tgz: Path, dest: Path) -> dict` (returns manifest) — rules: `tarfile.open(mode="r:gz")`; every member: `isreg()` or `isdir()` only (symlink/hardlink/device/fifo → error), name normalised has no `..`, not absolute, starts with one of `PREFIXES`; total size ≤ `MAX_UNPACKED`, count ≤ `MAX_FILES`; `extractall(dest, filter="data")`; then `manifest.json` parsed, every extracted file listed with equal size + sha256 and every listed file present; `manifest["server"]` equals the token's server slug. Any failure → `shutil.rmtree(dest)` and `BundleError(reason)`.
- Produces `receive(conn, settings, server, body: Path) -> dict` — rate limit (`last_upload_at` < 5 min ago → `BundleError("too soon")` mapped to 429), store `data/uploads/<slug>/<UTC>.tar.gz`, unpack to `data/probe/<slug>/<UTC>/`, copy `audit.json` to `hostaudit.audit_dir(settings, server)/audit.json` (atomic replace), `hostaudit.ingest(conn, data, settings, server)`, `servers.record_status(conn, server, manifest["identity"], manifest["status"])` (probe_version, probe_sha256, probe_info JSON, last_upload_at, last_error NULL); kind `inventory` → `last_inventory_at` + job file `data/scan-queue/<slug>-<UTC>.json = {"server": slug, "unpacked": "probe/<slug>/<UTC>", "collected_at": …}`; `retain()` keeps the newest 14 uploads and unpacked dirs per server. Returns `{"kind", "files"}`.
- Produces `bearer_server(request, conn) -> Row` (in web.py): missing/unknown/disabled token → `HTTPException(401)` + `audit(conn, None, ip, "probe token refused", path)` at most once per IP per hour (kv `probe_401:<ip>`).
- Produces route `POST /api/probe/v1/upload` (no session, no CSRF): reads the body in chunks into `data/uploads/<slug>/.incoming-<rand>` and aborts with 413 past `MAX_UPLOAD`; `BundleError` → 400, `servers.last_error = reason`, audit row `probe upload rejected`; success → 200 `{"ok": true}`.
- Session middleware/CSRF untouched; `/api/probe/` responses `Cache-Control: no-store` (existing middleware).

- [ ] **Step 1: Failing tests** (`tests/test_probe_api.py`; bundles built in the test with `tarfile`):
  - `test_token_isolation`: meridian token uploading a manifest with `server: birch` → 400, nothing for birch; no token / bad token / disabled server / rotated old token → 401 and one `probe token refused` audit row.
  - `test_bad_bundles_rejected` (parametrized): `../x`, `/etc/passwd`, symlink member, hardlink, char device, file not in manifest, sha256 mismatch, prefix `other/`, 20 001 files, unpacked > 300 MB (sparse header sizes), body > 50 MB → 413/400, `data/probe/<slug>` empty, `ssh_keys`/`events` row counts unchanged, `servers.last_error` set.
  - `test_audit_bundle_ingested`: valid audit bundle → 200, `ssh_keys` rows with `server_id = 2`, `last_upload_at` set, `probe_info` stored, no scan-queue file.
  - `test_inventory_bundle_queues_scan`: → job file with `"unpacked": "probe/meridian/<UTC>"`, `last_inventory_at` set.
  - `test_rate_limit`: second upload within 5 min → 429.
  - `test_retention`: 16 uploads (rate limit monkeypatched) → 14 kept.
- [ ] **Step 2:** fail. **Step 3:** implement. **Step 4:** full suite green.
- [ ] **Step 5: Commit** — `git commit -m "Probe upload API: token per server, safe unpack, audit ingest, scan queue"`.

---

### Task 8: Remote scanner (Trivy on unpacked inventories) and its units

**Files:**
- Modify: `collector/sentinel-collect.py`, `deploy/sentinel-scan.sh`
- Create: `deploy/sentinel-remote-scan.path`, `deploy/sentinel-remote-scan.service`, `deploy/sentinel-remote-scan.sh`
- Test: `tests/test_remote_scan.py` (new; Trivy calls faked)

**Interfaces:**
- Consumes: job files + unpacked dirs (Task 7), `import_run` remote layout (Task 2).
- Produces in `sentinel-collect.py`:
  - `trivy(cache, mounts, args, timeout=1800, network: str | None = None)` — adds `--network none` when `network == "none"`.
  - `remote_meta(unpacked: Path, slug: str, scans: list[dict]) -> dict` — from `host/facts.json`: `schema: 3`, `server: slug`, `collected_at`, `hostname`, `kernel`, `kernel_info`, `listeners`, `ssh_ports`, `os`, `trivy_image`, `containers`, `projects` (`path` = remote path), `vhosts`, `services`, `scans`.
  - `remote_scan(data: Path, job: dict, cache: Path, keep: int = 14) -> Path` — resolves `data / job["unpacked"]` and refuses anything outside `data/probe/<job["server"]>/`; Trivy args `--quiet --format json --scanners vuln --skip-db-update --offline-scan`; mounts `<unpacked>:/scan:ro`, `--network none`; host: `rootfs /scan/host` (kind `host`, name = facts hostname); each `images/<id>`: `rootfs /scan/images/<id>` (kind `image`, name = image name from containers using that id, else id[:19]); each lockfile: `fs /scan/projects/<name>/<rel>` (kind `lockfile`, `project`, `path` = remote path); kernel: OSV `kernel_report` when facts OS is Debian (network from the host, not from Trivy); writes `data/inbox/<slug>/<UTC>/` + `latest` symlink, prunes to `keep`.
  - CLI: `--remote DATA` (process every `DATA/scan-queue/*.json`, oldest first; job deleted after its run; a failing job is renamed `.failed`), `--rescan-remote DATA` (for every `DATA/probe/<slug>/` take the newest dir that has `host/var/lib/dpkg/status` or `images/` and scan it).
- Produces `deploy/sentinel-remote-scan.sh` (as dev): `python3 collector/sentinel-collect.py --remote "$APP/data" --cache "$APP/data/trivy-cache" && docker compose exec -T app python -m sentinel sync`.
- Produces units: `sentinel-remote-scan.path` (`PathExistsGlob=/var/www/utils/sentinel/data/scan-queue/*.json`, `Unit=sentinel-remote-scan.service`), `sentinel-remote-scan.service` (`User=dev`, `Group=redwood`, `Nice=15`, `IOSchedulingClass=idle`, `TimeoutStartSec=1h`, `ExecStart=/var/www/utils/sentinel/deploy/sentinel-remote-scan.sh`).
- Produces `deploy/sentinel-scan.sh`: after the local collect (which downloads the Trivy DB) and before `sync`, `python3 collector/sentinel-collect.py --rescan-remote "$APP/data" --cache "$APP/data/trivy-cache"`.

- [ ] **Step 1: Failing tests**: `test_remote_scan_commands` (fake `run` records argv: every Trivy call has `--network none`, `--skip-db-update`, mount ends `:ro`, no docker socket mount); `test_remote_meta_shape_imports` (run dir from a fixture unpacked inventory + fake Trivy JSON imports with `import_run` into server meridian, projects/areas built); `test_job_outside_probe_dir_refused` (`"unpacked": "../../etc"` → error, no run dir).
- [ ] **Step 2:** fail. **Step 3:** implement. **Step 4:** full suite green.
- [ ] **Step 5: Commit** — `git commit -m "Remote scan: Trivy on probe inventories, offline, read-only; path unit; nightly rescan"`.

---

### Task 9: Remote actions on the Sentinel side (server_id, allowed kinds, poll/result API)

**Files:**
- Modify: `sentinel/actions.py`, `sentinel/hostaudit.py` (remote key requests in results), `sentinel/web.py`, `sentinel/watch.py`, `sentinel/templates/actions.html`, `action.html`, `access.html`
- Test: `tests/test_remote_actions.py` (new)

**Interfaces:**
- Consumes: `servers.probe_info` (Task 7), `bearer_server` (Task 7), `current_server` (Task 5).
- Produces in `actions.py` (new params default to the local server; local flow unchanged):
  - `allowed(server) -> tuple[str, ...]` — local: `KINDS`; remote: kinds in `probe_info["actions"]` ∩ `server["actions"]`.
  - `validate(conn, settings, kind, params, server=None)` — kind not in `allowed(server)` → `ActionError("… is not enabled on <name>")`; containers from `snapshot(conn, server_id)`; protected also `server["address"]` and `66.77.77.30`/`11.22.33.44` as today.
  - `propose(conn, settings, kind, params, by, reason="", server=None) -> str` (stores `server_id`).
  - `approve(…)`: local → `hostaudit.write_request` as today; remote → status `queued`, `decided_at`, nothing written to disk.
  - `pending_for(conn, settings, server) -> list[dict]` — queued actions with `delivered_at IS NULL` and `decided_at` within `settings.action_hours`, plus `key_requests` of that server with status `pending` and `delivered_at IS NULL`; each item `{"id", "kind", "params", "approved_by", "approved_at", "expires_at"}` (`kind` `remove_key` → params `{"user", "fingerprint"}`); sets `delivered_at`.
  - `record_result(conn, server, item_id: str, ok: bool, output: str) -> bool` — only items of that server that were delivered and not finished; `output[:1500]`; status `done`/`failed` (`key_requests` too, plus `ssh_keys.removed_at` is left to the next audit as on local); event + audit row like `hostaudit.sync_requests`.
  - `expire_delivered(conn, minutes: int = 30) -> int` — delivered without result → `failed`, result "no result from the probe within 30 min" (called from `watch.run_once`).
- Produces routes: `GET /api/probe/v1/actions` (Bearer; header `X-Probe-Status` = compact JSON ≤ 4 KB `{"version","actions","ban","update_container"}` → `servers.record_status`, `last_poll_at`; response `{"items": [...]}`), `POST /api/probe/v1/actions/{item_id}/result` (Bearer; JSON `{"ok": bool, "output": str}` ≤ 8 KB; unknown/other server's id → 404).
- UI: actions page lists per server allowed kinds + ban method/active + last poll; propose buttons on remote servers only for `allowed(srv)`; Access "remove" on remote only when `remove_key` allowed.

- [ ] **Step 1: Failing tests**: `test_remote_action_flow` (propose restart on meridian → approve with TOTP → no request file written → `GET /api/probe/v1/actions` with meridian token returns it once, second poll empty → result POST → status `done`, event `server_id = 2`); `test_other_server_cannot_poll_or_answer` (birch token gets nothing, result on meridian id → 404); `test_kind_not_allowed` (probe status without `update_container` → propose refused); `test_delivered_timeout`; `test_remote_key_removal_delivered` (Access remove on meridian → poll item `remove_key`); `test_local_flow_unchanged` (existing `test_actions_need_totp_and_valid_params` still writes the request file).
- [ ] **Step 2:** fail. **Step 3:** implement. **Step 4:** full suite green.
- [ ] **Step 5: Commit** — `git commit -m "Remote actions: per-server allow list, poll and result API"`.

---

### Task 10: Probe actions (poll, re-validation, run as owner, ban methods, compose rule)

**Files:**
- Modify: `collector/sentinel-audit.py` (shared: ban backends, `remove_key(as_owner, guard)`, compose identity), `probe/probe.py`, rebuild `probe/sentinel-probe.py`
- Test: `tests/test_probe_actions.py` (new); `tests/test_phase45.py` agent tests keep passing

**Interfaces:**
- Produces ban backends in `sentinel-audit.py` (each `publish(blocks) -> (ok, detail)`, `active() -> bool`, `trusted() -> list[str]`, `name`):
  - `NginxProxyBan(conf, container, runner)` — today's `Agent.write_conf/publish/active` + `set_real_ip_from` scan moved here unchanged.
  - `NginxBan(deny_file: Path, runner)` — writes `deny <net>;` lines (one per block, header comment) to `/opt/sentinel-probe/state/nginx-deny.conf` atomically, `nginx -t` (rollback to previous text on failure), `nginx -s reload`; `active()` = `nginx -T` output contains `include <deny_file>;`; `trusted()` = `set_real_ip_from` values from `nginx -T`.
  - `FirewallBan(runner, binaries=("iptables", "ip6tables"))` — per family that has blocks or an existing chain: `-w -N SENTINEL-BAN` (rc 1 = exists, fine), `-w -F SENTINEL-BAN`, one `-w -A SENTINEL-BAN -s <net> -j DROP` per block, for `INPUT` and (when `-w -L DOCKER-USER -n` works) `DOCKER-USER`: `-w -C <chain> -j SENTINEL-BAN` else `-w -I <chain> 1 -j SENTINEL-BAN`; nothing else; `active()` = both jumps present; `remove()` = delete the jumps (`-D`), `-F`, `-X` (used by `uninstall-ban`).
  - `NoBan` — `publish` → `(False, "IP blocking is not set up on this server")`.
  - `Agent(state, proxy_conf=…, proxy_container=…, protect=None, runner=run_out, ban=None)` — `ban` default `NginxProxyBan(proxy_conf, proxy_container, runner)` so `sentinel-audit` on redwood-staging behaves exactly as before; `protected(net)` also checks `self.own` (server's own addresses, list) and `ban.trusted()`.
- Produces `remove_key(user, fingerprint, backups, as_owner=False, guard=False) -> (ok, detail)` — `as_owner`: the read/filter/write of `~user/.ssh/authorized_keys*` runs in `as_user(pw, fn)` (fork; child `os.setgroups(os.getgrouplist(name, gid))`, `os.setgid`, `os.setuid`, then the same dir-fd `O_NOFOLLOW` code; no `fchown`; `fchmod` to the old mode; result + original bytes (base64) back over a pipe, 30 s timeout); parent writes the backups (root, 600). `guard`: refuse when the user would keep 0 keys and has no password login (`/etc/shadow` hash empty or starting `!`/`*`, or `sshd -T` `passwordauthentication no`): detail `"refused: last key of <user> and no password login"`.
- Produces `compose_identity(files: list[str], build_files: list[str]) -> tuple[pwd.struct_passwd | None, str]` — `os.lstat` each (symlink → refuse); mode & 0o002 → refuse; group-writable with a group that has members outside root/docker → refuse; owners: all root → root; one non-root owner who is in group `docker` → that user; else refuse with reason. `Agent.update_container` (probe mode) runs `config`, build/pull, `up` via `run_out(…, user=<owner>)` and refuses when `docker compose version` fails (`update_container` reported unavailable: "docker compose v2 missing", birch).
- Produces in `probe/probe.py`:
  - `ITEM_KEYS = {"id", "kind", "params", "approved_by", "approved_at", "expires_at"}`, `PARAM_KEYS = {"remove_key": {"user", "fingerprint"}, "ban_ip": {"ip", "hours"}, "unban_ip": {"ip"}, "restart_container": {"container"}, "update_container": {"container"}}`.
  - `check_item(item, cfg, done_ids: set, now) -> str | None` — reason to refuse: not a dict with exactly `ITEM_KEYS`; id not `RE_REQ_ID`; id in `done_ids` (replay); kind not in `cfg["actions"]` or not available; params keys ≠ `PARAM_KEYS[kind]`; `RE_CONTAINER`, `Agent.network` (≤/24, ≤/48), `hours in BAN_HOURS` (int, not bool), `RE_FP` + user regex; `approved_at` older than 24 h or `expires_at` past; IP protected (`Agent.protected`: private/special, `protected_ips`, own addresses, trusted proxies); fingerprint in `protected_keys`.
  - `poll(cfg) -> int` — prune expired bans (`Agent.prune`), GET actions with `X-Probe-Status`, for each item: `check_item` → run via `Agent` / `remove_key(as_owner=True, guard=True)` → `STATE/done-ids.json` (id + time, keep 90 days) written **before** running (a crash never re-runs) → POST result (refusals too, `ok: false`); log every line to stdout (journal).
  - `status(cfg)` now real: allowed = configured ∩ available (`update_container` only with compose v2; ban kinds only when method ≠ none), ban `{"method", "active"}`.
  - `uninstall-ban` subcommand: `FirewallBan.remove()` or empty deny file + reload.

- [ ] **Step 1: Failing tests** (`tests/test_probe_actions.py`, fake runner records argv):
  - `test_probe_refusals` (parametrized): protected IP `66.77.77.30`, own address, `10.0.0.1`, `/16` range, kind not in config, replayed id, `approved_at` 25 h old, extra key in item, `hours: True`, protected fingerprint → refused, result posted `ok: false`, runner not called.
  - `test_remove_key_as_owner` (skip unless root; runs in CI container as root via `docker run --rm -v "$PWD":/src:ro python:3.9-slim …` documented in the test docstring): file owned by uid 4242 mode 0600 → after removal owner/mode unchanged, backup root-owned 600, other key kept; symlinked `.ssh` → refused.
  - `test_last_key_guard`: one key + shadow `!` → refused; with a second key → removed.
  - `test_firewall_ban_commands`: ban 203.0.113.7 → exact argv sequence (`-N`, `-F`, `-A SENTINEL-BAN -s 203.0.113.7/32 -j DROP`, `-C INPUT`, `-I INPUT 1`, `-C DOCKER-USER`, `-I DOCKER-USER 1`); no other chain/policy touched; unban → chain flushed, jumps stay; `remove()` → `-D` ×2, `-F`, `-X`.
  - `test_nginx_ban_rollback`: `nginx -t` fails → deny file back to old text, no reload.
  - `test_update_ownership_rule`: compose 0777 → refused; owner `marco` in docker group → runs as marco; owner not in docker → refused; root-owned → root; symlinked compose file → refused.
  - `test_nginx_proxy_agent_unchanged`: existing `test_agent_ban_and_unban` / `test_agent_container_actions` pass (run them).
- [ ] **Step 2:** fail. **Step 3:** implement, `python probe/build.py`. **Step 4:** full suite green + `docker run --rm -v "$PWD":/src python:3.9-slim sh -c 'cd /src && pip -q install pytest && python -m pytest -q tests/test_probe.py tests/test_probe_actions.py -p no:cacheprovider -k "not build_is_current and not python39"'` → pass (probe on 3.9, root-only tests run; the two excluded tests need the host toolchain/docker).
- [ ] **Step 5: Commit** — `git commit -m "Probe actions: re-validation, replay guard, run as owner, nginx/firewall bans, compose ownership rule"`.

---

### Task 11: Probe systemd units and installer

**Files:**
- Create: `probe/systemd/sentinel-probe.service`, `probe/systemd/sentinel-probe.timer`, `probe/systemd/sentinel-probe-poll.service`, `probe/systemd/sentinel-probe-poll.timer`, `probe/install.sh`, `probe/README.md`
- Test: `tests/test_probe.py::test_units_and_installer` (static checks)

**Interfaces:**
- `sentinel-probe.service`: `Type=oneshot`, `ExecStart=/opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe.py collect --kind auto`, `Nice=19`, `IOSchedulingClass=idle`, `CPUQuota=25%`, `MemoryMax=256M`, `TimeoutStartSec=30min`, `ProtectSystem=full`, `ProtectHome=read-only`, `ReadWritePaths=/opt/sentinel-probe/state`, `PrivateTmp=yes`, `NoNewPrivileges=yes`.
- `sentinel-probe.timer`: `OnCalendar=hourly`, `RandomizedDelaySec=10min`, `Persistent=true`.
- `sentinel-probe-poll.service`: `ExecStart=… poll`, `TimeoutStartSec=45min` (update_container), `Nice=10`, `ProtectSystem=full`, `PrivateTmp=yes` (no ProtectHome: key removal), `MemoryMax=256M`.
- `sentinel-probe-poll.timer`: `OnBootSec=2min`, `OnUnitInactiveSec=60s`, `AccuracySec=5s`.
- `probe/install.sh` (POSIX sh, run as root on the target, from a dir holding the probe files): args `--python PATH [--systemd-old]`; `install -d -o root -g root -m 0700 /opt/sentinel-probe /opt/sentinel-probe/state`; `install -o root -g root -m 0755 sentinel-probe.py`; `install -m 0600 config.json` (refuses when missing); `ln -sfn PATH /opt/sentinel-probe/python3`; units to `/etc/systemd/system/`; `--systemd-old` (birch, systemd 229) adds drop-ins `memory.conf` with `MemoryLimit=256M` and `ssl.conf` with `Environment=SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` for both services; `systemctl daemon-reload`; **does not enable timers**. Uninstall documented in `probe/README.md`: `systemctl disable --now sentinel-probe.timer sentinel-probe-poll.timer; /opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe.py uninstall-ban; rm -rf /opt/sentinel-probe /etc/systemd/system/sentinel-probe*; rm -f /etc/nginx/conf.d/sentinel-deny.conf && nginx -t && nginx -s reload (meridian); systemctl daemon-reload`.

- [ ] **Step 1: Failing test** `test_units_and_installer`: units parse (`configparser` strict=False) with the values above; `sh -n probe/install.sh` passes; install.sh never contains `enable`.
- [ ] **Step 2:** fail. **Step 3:** write files. **Step 4:** suite green.
- [ ] **Step 5: Commit** — `git commit -m "Probe systemd units and installer"`.

---

### Task 12: Deploy to redwood-staging

Ops task. `dev` steps via `~/.claude/skills/servers/ssh.sh redwood-staging`; **root steps are run by Alix** (no root credentials for redwood-staging here) — hand him the block and wait for his "done".

- [ ] **Step 1: Baseline counts with the old code** (app still old):
```bash
S=~/.claude/skills/servers
$S/ssh.sh redwood-staging 'cd /var/www/utils/sentinel && docker compose exec -T app python -c "
import sqlite3,json; c=sqlite3.connect(\"/data/sentinel.db\"); q=lambda s: c.execute(s).fetchone()[0]
print(json.dumps({\"runs\":q(\"select count(*) from runs\"),\"targets_active\":q(\"select count(*) from targets where active=1\"),\"findings_open\":q(\"select count(*) from v_findings\"),**{f\"p{p}\":q(f\"select count(distinct vuln_id) from v_findings where priority={p}\") for p in (1,2,3,4)},\"ssh_keys\":q(\"select count(*) from ssh_keys\"),\"events\":q(\"select count(*) from events\"),\"cs_alerts\":q(\"select count(*) from cs_alerts\"),\"actions\":q(\"select count(*) from actions\"),\"key_requests\":q(\"select count(*) from key_requests\"),\"ai_notes\":q(\"select count(*) from ai_notes\")}))"' | tee /tmp/sentinel-counts-before.json
```
Expected: one JSON line (keep it).
- [ ] **Step 2: Backup + pull + rebuild** (as dev):
```bash
$S/ssh.sh redwood-staging 'cd /var/www/utils/sentinel && docker compose exec -T app python -c "import sqlite3; s=sqlite3.connect(\"/data/sentinel.db\"); d=sqlite3.connect(\"/data/sentinel.db.bak-predeploy\"); s.backup(d)" && chmod 600 data/sentinel.db.bak-predeploy && git pull --ff-only && mkdir -p data/uploads data/probe data/scan-queue && docker compose up -d --build app && sleep 10 && docker compose ps app'
```
Expected: `git pull` fast-forwards to the plan's last commit; `sentinel` container `Up (healthy)`; `data/sentinel.db.pre-servers-<UTC>` exists (migration backup).
- [ ] **Step 3: Counts after** — `$S/ssh.sh redwood-staging 'cd /var/www/utils/sentinel && docker compose exec -T app python -m sentinel counts'` → identical to `/tmp/sentinel-counts-before.json` (`diff <(jq -S . a) <(jq -S . b)` empty). If not: `docker compose stop app`, restore `data/sentinel.db.bak-predeploy`, check out the previous commit, start, investigate.
- [ ] **Step 4: Upload size on nginx-proxy** (as dev; the vhost dir belongs to dev). A `<host>_location` file is included inside `location /` and does not replace `vhost.d/default` (which holds the Sentinel ban `if`):
```bash
$S/ssh.sh redwood-staging 'cd /var/www/utils/nginxProxy && ls vhost/ && test ! -e vhost/sentinel.preview.example_location && test ! -e vhost/default_location && printf "client_max_body_size 50m;\n" > vhost/sentinel.preview.example_location && docker exec proxy-nginx-proxy nginx -t && docker exec proxy-nginx-proxy nginx -s reload'
```
Expected: `nginx: configuration file … test is successful`. If `default_location` exists, stop and copy its content into the new file first (a per-host `_location` replaces it).
- [ ] **Step 5: Root steps for Alix** (paste this block to him):
```bash
cd /var/www/utils/sentinel
sudo install -o root -g root -m 0755 collector/sentinel-audit.py /usr/local/sbin/sentinel-audit
sudo cp deploy/sentinel-remote-scan.{path,service} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-remote-scan.path
sudo systemctl start sentinel-audit.service && systemctl status sentinel-audit.service --no-pager | tail -3
```
Expected: last line `audit written: … keys …`; `systemctl is-active sentinel-remote-scan.path` → `active`.
- [ ] **Step 6: Smoke** — browser (browser skill) as admin: dashboard/findings/host/access/threats look as before, subjects of the next event mail start `[redwood-staging]`; `curl -s -o /dev/null -w '%{http_code}' -X POST https://sentinel.preview.example/api/probe/v1/upload` → `401`.
- [ ] **Step 7:** nothing to commit (record results in Task 15).

---

### Task 13: Install the probe on meridian

meridian: Debian 12, Python 3.11, systemd 252, Docker (project owners in group `docker`), host nginx with `/etc/nginx/conf.d/*.conf` included in `http`, certs `/etc/letsencrypt/live`, SSH port 38501. Root via `sudo -S` with `SUDO_PASSWORD` on stdin. Helper used below (never echoes the password):
```bash
S=~/.claude/skills/servers
meridian_root() { ( . ~/.config/servers/meridian.sudo.env; printf '%s\n' "$SUDO_PASSWORD" ) | ssh meridian "sudo -S -p '' sh -c '$1'"; }
```

- [ ] **Step 1: Create the server and its config** (on redwood-staging, as dev; config goes to the laptop only, 600):
```bash
$S/ssh.sh redwood-staging 'cd /var/www/utils/sentinel && docker compose exec -T app python -m sentinel server add meridian --name meridian --address 11.22.33.55 --ssh-port 38501 --roots /var/www --ban nginx --actions remove_key,ban_ip,unban_ip,restart_container,update_container' > /tmp/meridian-config.json && chmod 600 /tmp/meridian-config.json && python3 -c 'import json;d=json.load(open("/tmp/meridian-config.json"));print(d["server"], d["token"][:3])'
```
Expected: `meridian sp_`. Add the installer key fingerprint: `ssh-keygen -lf ~/.ssh/id_ecdsa.pub` → put `SHA256:…` into `protected_keys` (edit `/tmp/meridian-config.json` with python json, not by hand).
- [ ] **Step 2: Copy files and install (timers stay off)**:
```bash
ssh meridian 'mkdir -p ~/sentinel-probe-install && chmod 700 ~/sentinel-probe-install'
scp probe/sentinel-probe.py probe/install.sh probe/systemd/* /tmp/meridian-config.json meridian:sentinel-probe-install/
ssh meridian 'mv ~/sentinel-probe-install/meridian-config.json ~/sentinel-probe-install/config.json && sha256sum ~/sentinel-probe-install/sentinel-probe.py'
meridian_root 'cd /home/alix/sentinel-probe-install && sh install.sh --python /usr/bin/python3 && rm -rf /home/alix/sentinel-probe-install'
rm /tmp/meridian-config.json
```
Expected: sha256 equals `sha256sum probe/sentinel-probe.py` locally; installer prints the installed paths; `ls -l /opt/sentinel-probe` (root) shows `config.json` `-rw-------  root root`.
- [ ] **Step 3: Dry run** — `meridian_root '/opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe.py collect --kind inventory --dry-run --out /opt/sentinel-probe/state/dry && ls -l /opt/sentinel-probe/state/dry && tar tzf /opt/sentinel-probe/state/dry/*.tar.gz | sed -n "1,40p"'` → bundle < 50 MB; entries only `manifest.json`, `audit.json`, `host/…`, `images/<id>/…`, `projects/<name>/…`; `tar tzf … | grep -Ei "key|shadow|\.env"` → only `ssh_keys` data inside audit.json, no files. Check `projects` in `host/facts.json` lists the ~25 `/var/www/*` projects with owners.
- [ ] **Step 4: Nginx deny include (one file, root)**:
```bash
meridian_root 'grep -q "include /etc/nginx/conf.d/\*.conf" /etc/nginx/nginx.conf && touch /opt/sentinel-probe/state/nginx-deny.conf && printf "include /opt/sentinel-probe/state/nginx-deny.conf;\n" > /etc/nginx/conf.d/sentinel-deny.conf && nginx -t && nginx -s reload'
```
Expected: `syntax is ok` / `test is successful`. Note in servers-recon.md any vhost with its own `allow`/`deny` (`nginx -T | grep -nE "^\s*(allow|deny)"`): such a block overrides the http-level list.
- [ ] **Step 5: One real run + page** — `meridian_root 'systemctl start sentinel-probe.service; journalctl -u sentinel-probe.service -n 20 --no-pager'` (kind auto → audit) → `upload: 200`. In Sentinel (admin) switch to meridian: Access shows meridian keys/logins, Host shows checks, Servers page shows version 1.0.0, not outdated. Then `meridian_root '/opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe.py collect --kind inventory'` → `upload: 200`; within ~10 min `data/inbox/meridian/latest` exists on redwood-staging and Findings/Areas on meridian are filled (`$S/ssh.sh redwood-staging 'ls /var/www/utils/sentinel/data/inbox/meridian/'`).
- [ ] **Step 6: Enable timers** — `meridian_root 'systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer && systemctl list-timers "sentinel-probe*" --no-pager'` → both listed.
- [ ] **Step 7: Action test** — in Sentinel on meridian: propose ban `203.0.113.7` 24 h → approve with TOTP → within ~2 min status `done`; `meridian_root 'cat /opt/sentinel-probe/state/nginx-deny.conf'` → `deny 203.0.113.7;`; unban → `done`, line gone. Propose ban `66.77.77.30` → refused by Sentinel; restart of a harmless container Alix names (ask; none chosen by us) → `done` within ~2 min.
- [ ] **Step 8:** nothing to commit (Task 15 records it).

---

### Task 14: Install the probe on birch

birch: Ubuntu 16.04, systemd 229, Python 3.5 (untouched), Docker 20.10.7, only `docker-compose` 1.8.0 (so `update_container` is reported unavailable), SSH port 35722, sudo with `SERVER_PASSWORD`. Helper:
`ssh.sh` closes stdin, so the password travels as a 600 file that lives only for one command (never on a command line, never printed):
```bash
birch_root() {
  S=~/.claude/skills/servers
  ( umask 077; . ~/.config/servers/redwood_docker_birch.env; printf '%s\n' "$SERVER_PASSWORD" > /tmp/.bpw )
  $S/scp.sh redwood_docker_birch /tmp/.bpw :.sentinel-sudo-pw; rm -f /tmp/.bpw
  $S/ssh.sh redwood_docker_birch "chmod 600 ~/.sentinel-sudo-pw; sudo -S -p '' sh -c '$1' < ~/.sentinel-sudo-pw; rc=\$?; rm -f ~/.sentinel-sudo-pw; exit \$rc"
}
```
After the task: `$S/ssh.sh redwood_docker_birch 'ls -a ~ | grep -c sentinel-sudo-pw'` → `0`.

- [ ] **Step 1: Firewall backend check (read-only)** — `birch_root 'iptables -V; iptables -S INPUT | head -5; iptables -L DOCKER-USER -n | head -3; ufw status 2>/dev/null | head -1; systemctl --version | head -1'` → expect `iptables v1.6.0` (legacy), `DOCKER-USER` exists, ufw `inactive` or active (we never touch it either way). If iptables is nf_tables-backed while Docker uses legacy (not expected on 16.04) → stop and report.
- [ ] **Step 2: Python 3.12 standalone** — on the laptop: download `SHA256SUMS` and the `cpython-3.12.*+20261123-x86_64-unknown-linux-gnu-install_only.tar.gz` asset of https://github.com/astral-sh/python-build-standalone/releases/tag/20261123; `sha256sum -c` against the SUMS line → `OK`. Copy with `scp.sh` to `~/sentinel-probe-install/`, and on birch check the sha256 again before extracting: `birch_root 'cd /home/birch/sentinel-probe-install && sha256sum cpython-*.tar.gz && install -d -m 0700 /opt/sentinel-probe && tar xzf cpython-*.tar.gz -C /opt/sentinel-probe && chown -R root:root /opt/sentinel-probe/python && /opt/sentinel-probe/python/bin/python3 --version'` → `Python 3.12.x`. TLS check: `birch_root 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt /opt/sentinel-probe/python/bin/python3 -c "import urllib.request;print(urllib.request.urlopen(\"https://sentinel.preview.example/healthz\").status)"'` → `200`.
- [ ] **Step 3: Server + config** — as in Task 13 Step 1 with `server add birch --name birch --address 66.77.77.14 --ssh-port 35722 --ban firewall --actions remove_key,ban_ip,unban_ip,restart_container` (no `--roots`: projects come from compose working dirs), add installer key fingerprint (`~/.ssh/id_rsa.pub` if used, else none — birch login is password) to `protected_keys`.
- [ ] **Step 4: Install** — copy probe files + config like Task 13 Step 2, `sh install.sh --python /opt/sentinel-probe/python/bin/python3 --systemd-old`; check `systemctl cat sentinel-probe.service` shows the `MemoryLimit=256M` and `SSL_CERT_FILE` drop-ins; `systemd-analyze verify` warnings about `MemoryMax` are expected on 229.
- [ ] **Step 5: Dry run, real run, timers** — as Task 13 Steps 3, 5, 6 (paths the same). Expect: containers + images listed, `update_container: "docker compose v2 missing"` in status, projects = compose working dirs; Servers page shows allowed `remove_key, ban_ip, unban_ip, restart_container`, ban `firewall`.
- [ ] **Step 6: Ban test** — ban `203.0.113.7` 24 h → `done`; `birch_root 'iptables -S SENTINEL-BAN; iptables -S INPUT | head -3; iptables -S DOCKER-USER | head -3'` → `-A SENTINEL-BAN -s 203.0.113.7/32 -j DROP`, jumps at position 1 of INPUT and DOCKER-USER; unban → chain empty, jumps stay. Sites on birch still answer (`curl -sI http://66.77.77.14/ | head -1`).
- [ ] **Step 7:** nothing to commit.

---

### Task 15: Docs

**Files:**
- Modify: `docs/servers-recon.md` ("Probe per server": meridian/birch → installed, probe version 1.0.0 + sha256 + date, Python used, ban method, allowed actions, blind spots, nginx vhosts with own allow/deny), `NEXT.md` (multi-server part 1 done: what runs where, root steps done by Alix, open items: parts 2–5), `README.md` (multi-server section: add a server, install/uninstall the probe, upload size on nginx-proxy, remote scan units, `server` + `counts` CLI).

- [ ] **Step 1:** edit the three files with the results of Tasks 12–14.
- [ ] **Step 2:** `.venv/bin/python -m pytest -q` → all pass; `python probe/build.py --check` → exit 0.
- [ ] **Step 3: Commit** — `git add docs/servers-recon.md NEXT.md README.md && git commit -m "Docs: multi-server part 1 installed on meridian and birch"` and push (`git push`) so redwood-staging can pull the docs.

---

## Self-review

- **Spec coverage:** §1 servers table/CLI/page/token → T1, T4; §2 migration + per-server code + global tables → T1–T3 (vuln_meta, vuln_text, `vuln:` notes, key_notes, users, invites, audit untouched); §3 probe files/config/schedules/collection/bundle/upload/limits → T6, T11 (+ actions T10); §4 upload/unpack/limits/rate/scan queue/Trivy offline/nightly rescan/retention → T7, T8, T12; §5 switcher/cookie/mail link/threats remote/action buttons/Servers page/visibility → T4, T5, T9; §6 mail prefix/recipients/expected ports/AI keys → T3, T5; §7 install/uninstall/record → T11, T13–T15; §8 actions → T9, T10, tests T13/T14; success criteria → Review Focus + T12 Step 3 + T13 Step 7.
- **Step scan:** every code task has failing test → fail → implement → pass → commit; ops tasks have commands + expected output.
- **Type consistency:** `server` parameters are `sqlite3.Row | None` (None = local) everywhere; `server_id: int` only in insights/keys/listing helpers; `host_key(server)`; `probe_info` JSON written only by `servers.record_status`.
- **Proportion:** bodies given only for the migration order, bundle validation rules, ban command sequences and the compose ownership rule.
