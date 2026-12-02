# Sentinel multi-server, part 1: servers + Full probe (with actions) on meridian and birch

Status: draft for Alix's approval (2026-11-24). Context and per-server facts: [servers-recon.md](../../servers-recon.md).

## Intent

Sentinel today watches one server (redwood-staging, where it runs). Alix wants it to watch several servers, Redwood's and
clients', from the same place: Sentinel stays on redwood-staging, every other server runs a small **probe** that collects
and pushes data back; Sentinel does the analysis and shows it on the same pages, per server.

The whole effort has four parts, built in this order, each with its own design doc:

1. **This doc:** servers in Sentinel, the **Full** probe (Python, root) on **meridian** and **birch**, upload, central
   scan, a server switcher in the UI, and today's four actions run by the probe.
2. Per-user server access, overview panel for users with several servers, "My projects" page, server name in mails.
3. **Lite** probe (`sh` + `curl`, plain user) on fernhill_staging first, then the other limited servers.
4. AI summary per project with a copyable fix prompt for a local agent.
5. Later (Alix, m00314: "raman ca plan pe viitor"): attack detection on the other servers. It needs something that reads
   the web/SSH logs continuously on each server (a CrowdSec agent, like redwood-staging has) or shipping those logs to
   redwood-staging; both are an install on the monitored server, so not in part 1. Until then the hourly audit still
   shows SSH logins and failed logins per server.

meridian and birch are Redwood's own servers with root, so they test the full pipeline without client restrictions.

## Goals (part 1)

- Sentinel knows several servers; every existing piece of data belongs to one server.
- A probe runs on meridian and birch, pushes its data, and Sentinel shows for each of them what it shows for
  redwood-staging today: vulnerabilities (OS packages, Docker images, project lockfiles), areas/projects, SSH keys and
  logins, host checks, listening ports.
- redwood-staging keeps working exactly as today (its collectors, CrowdSec, actions, history).
- Each server page says which probe variant and version it runs, when it last reported, and what Sentinel cannot see
  there (blind spots).
- **The probe can make changes** (Alix, m00264/m00267): the same actions redwood-staging has today, and only those —
  remove an SSH key, ban / unban an IP, restart a container, update a container — proposed and approved in Sentinel
  exactly as today, then run by the probe on meridian and birch.

## Non-goals (part 1)

- Per-user server access, overview panel, "My projects" (part 2). Until then only admins/owner see the new servers.
- Lite probe and cPanel/AlmaLinux (rpm) servers (part 3).
- AI project summary and fix prompt (part 4). Existing AI texts keep working per server where they apply.
- CrowdSec or any attack detection on the new servers.
- Any action beyond the four kinds above (no package updates, no free commands). Actions on Lite servers (part 3).

## Anti-goals (would be a failure even if it works)

- **Sentinel can make the probe run arbitrary code.** The probe never downloads or executes code, never self-updates,
  and runs only the four action kinds, each as fixed commands with parameters it validates itself. A compromised
  Sentinel can at most request those actions, only on servers whose local config allows them, never against the
  protected IPs and keys of that local config. It cannot get a shell on a monitored server.
- **Sentinel can widen what a probe may do.** Which actions are allowed, which IPs and SSH keys are untouchable and how
  an IP is banned live in the probe's local `config.json`, written by us on the server; nothing from Sentinel changes it.
- **The probe sends secrets.** Never: `.env`, `env.php`, `auth.json`, container environment (except `VIRTUAL_HOST`, as
  today), private keys, file contents other than the whitelist below.
- **The probe hurts production.** Low priority CPU/IO, memory cap, bounded run time.
- **One server can write data of another.** The server identity comes only from its token.
- **System-wide installs on the monitored servers.** Everything lives in `/opt/sentinel-probe` and is removed with one
  `rm -rf` plus the systemd units. Single exception, only where bans are enabled: one `include` line in the web server
  config (section 8), added and removed by the install/uninstall steps.

## Constraints

- **meridian:** Debian 12, Python 3.11, Docker, ~25 projects in `/var/www/*` owned by different Linux users, host nginx
  (~30 sites in `/etc/nginx/sites-enabled`, certificates in `/etc/letsencrypt/live`) plus apache2. The project owners
  (marco, rosa, adrian, colin, daniel) are in the `docker` group, so they are already root-equivalent; Docker
  containers sit behind the host nginx. `/var/www/corporate/docker-compose.yml` is world-writable (mode 777).
  Root via `sudo` (password in `~/.config/servers/meridian.sudo.env`).
- **birch:** Ubuntu 16.04 (EOL), kernel 4.4, glibc 2.23, **Python 3.5** (too old), Docker 20.10.7, root via sudo.
  Mixed web front: host apache2 on port 80, a container on 443 (docker-proxy), other containers on 49153–49156, 6001;
  Redis 6379 and MySQL 3306/33060 on 0.0.0.0; also 8000, 9000. systemd 229 (`MemoryLimit=`, not `MemoryMax=`).
- **redwood-staging:** Sentinel web app in a hardened container (Python 3.13, `read_only`, `cap_drop: ALL`, no Docker
  socket, volume `./data:/data`). Trivy 0.76.2 runs **on the host** as user `dev` (docker group) from
  `deploy/sentinel-scan.sh`. Behind the shared nginx-proxy (`/var/www/utils/nginxProxy`), whose default request body
  limit (1 MB) is too small for uploads.
- Every server reaches `https://sentinel.preview.example` (checked); nothing is exposed on the monitored servers.
- Local AI: one CPU model, one text at a time; adding servers must not flood the queue.

## Approaches considered

**Probe shape** (all three discussed with Alix):
- **A. One probe per capability level, raw data out, analysis in Sentinel** — chosen. Lite (`sh` + `curl`) where we
  are limited, Full (Python ≥ 3.9, root) where we have root. Same bundle format, so Sentinel reads both the same way.
  Per-server differences live in the config, not in the code.
- B. A single Python probe everywhere: breaks on Python 3.5 and servers without Python; harder for a client admin to read.
- C. Trivy on every server: 100 MB+ binary, daily DB download, CPU on production. Alix rejected this kind of install.

**Python on birch** (Python 3.5):
- **Standalone Python 3.12 in `/opt/sentinel-probe/python`** (python-build-standalone, `install_only` build, needs
  glibc ≥ 2.17) — chosen. No `apt`, system Python untouched, the probe runs on the host exactly like on meridian.
- A Python container run by cron: the host audit (`ss`, `sshd -T`, `iptables`, `last`, auth logs) needs host
  namespaces, `/host` path prefixes and extra capabilities → birch-only code; plus Docker 20.10.7 < 20.10.10 breaks
  newer glibc images under the default seccomp profile.
- A shell probe as root: works, but the host audit would have to be rewritten in shell.

**How approved actions reach a probe:**
- **The probe asks Sentinel every minute** ("anything approved for me?") — chosen. Nothing listens on the monitored
  server; an approved action runs within about a minute.
- Sentinel connects to the server (SSH) and runs it: Sentinel would hold root access to every server, so a Sentinel
  compromise is a compromise of all of them.
- Actions only in the hourly run: up to an hour of delay for a ban or a restart.
- Signing each approval with a key Sentinel does not hold (e.g. on the approver's device) was considered: it would also
  stop a compromised Sentinel from requesting actions, but needs a signing device and a crypto library the probe's
  stdlib lacks. Not now; the local allowlist and protected lists limit the damage instead.

**Where vulnerability scanning happens:** centrally. The probe sends package databases and lockfiles; Trivy on
redwood-staging scans them (`trivy rootfs` on a rebuilt mini filesystem, `trivy fs` on lockfiles). No Trivy, no DB, no
scanning CPU on the monitored servers.

## Design

### 1. Servers in Sentinel

- New table `servers`: `id`, `slug` (unique, e.g. `meridian`), `name` (display, e.g. "MERIDIAN"), `address` (IP shown in the
  UI), `variant` (expected: `local` | `full` | `lite`), `token_hash` (sha256 of the token), `note` (admin text),
  `enabled`, `created_at`, `last_upload_at`, `last_inventory_at`, `probe_version`, `probe_sha256`, `last_error`.
- redwood-staging becomes server `id = 1`, slug `redwood-staging`, variant `local`, no token (it does not upload; its
  collectors stay as they are).
- Created by an admin, in the UI (new admin page "Servers") and in the CLI (`python -m sentinel server add …`). Creating
  a server or rotating its token shows the token **once**, together with a ready-to-copy `config.json` for the probe.
- Uploads with an unknown, disabled or rotated token are rejected (401) and written to the `audit` table.

### 2. Every piece of data belongs to a server (migration)

- Add `server_id` (default 1) to: `runs`, `targets` (unique key becomes `(server_id, kind, name)`), `events`,
  `ssh_keys` (key becomes `(server_id, fingerprint, user)`), `cs_alerts`. SQLite needs table rebuilds for the changed
  keys; the migration runs once, in a transaction, after a copy of `sentinel.db` is saved next to it.
- Stays global: `vuln_meta`, `vuln_text`, `ai_notes` for `vuln:` (a CVE is explained the same everywhere),
  `key_notes` (who owns a key is the same on every server), users, invites, audit.
- Per server: AI keys that describe a server get its slug (`host:<slug>:checks`, digests per server). `actions`,
  `key_requests`, `threat:` notes and CrowdSec stay redwood-staging only.
- Code that assumes one server must take a server: `importer.import_run` ("targets not seen any more become inactive"
  only within the run's server), `insights.Snapshot` (latest run **of that server**), `trend`, `hostaudit.ingest/
  checks/keys`, the watcher and the mail digest.

### 3. The Full probe

Files on the server (root-owned, `/opt/sentinel-probe/`): `sentinel-probe.py` (single file, stdlib only, Python ≥ 3.9),
`config.json` (mode 600), optional `python/` (birch), `state/` (cache), two systemd timers.

`config.json`: `server` (slug, informative only), `url`, `token`, `project_roots` (e.g. `["/var/www"]`), `docker`
(true/false), `max_upload_mb`, and for actions (section 8): `actions` (allowed kinds, default none), `protected_ips`,
`protected_keys` (SSH key fingerprints never removed, e.g. ours), `ban` (how this server blocks an IP).

**Runs:**
- **Every minute (action poll):** only when `actions` is not empty; see section 8.
- **Hourly (audit run):** host audit + containers list + listeners. Small; Sentinel ingests it right away.
- **Nightly (inventory run, random delay):** everything in the audit run + OS package DB + project lockfiles + package
  DBs of every image used by a running container.

**What it collects:**
- Identity: probe version, sha256 of its own file, variant `full`, hostname, `/etc/os-release`, `uname`, collected_at.
- Host audit: the functions of `collector/sentinel-audit.py` (users, SSH keys as fingerprints + comment, sudoers,
  sshd config, logins from auth logs/journal, fail2ban, listeners, firewall, pending updates, certificates). Same JSON
  shape as today's `audit.json`, so `hostaudit` can read it. How the code is shared between `sentinel-audit.py` and the
  single-file probe is left to the builder (one source of truth, not a copy that drifts).
- Docker (when enabled): the same container facts as `collector/sentinel-collect.py:containers()` (name, image, status,
  ports, compose project, working dir, networks, `VIRTUAL_HOST` only). Per image (cached by image ID in `state/`, so
  an unchanged image is not copied again): `docker create` (nothing is started) → `docker cp` of
  `/etc/os-release`, `/usr/lib/os-release`, `/var/lib/dpkg/status`, `/var/lib/dpkg/status.d/`, `/lib/apk/db/installed`,
  `/var/lib/rpm/` if present → `docker rm`.
- OS packages: `/etc/os-release`, `/etc/debian_version`, `/var/lib/dpkg/status` (both servers are dpkg; rpm is part 3).
- Kernel: release and version (Sentinel decides what it can do with it; the OSV kernel check exists only for Debian).
- Projects: each directory under the `project_roots` plus the compose working dirs of running containers; per project
  its owner (Linux user, a hint for part 2), lockfiles found with the same rules as `sentinel-collect.py`
  (`LOCKFILES`, `PRUNE`, `MAX_DEPTH`), and the Magento/Mage-OS version from `composer.lock`. The probe runs as root
  inside folders owned by other users: it never follows symlinks (files or directories) and reads regular files only,
  so a `composer.lock` pointing to `/etc/shadow` is skipped.
- Web front (meridian has 30 host nginx sites; today domains come only from containers' `VIRTUAL_HOST`): for each
  enabled nginx/apache vhost only `server_name`/`ServerName`+aliases, `listen` ports, `root`/`DocumentRoot` and
  `proxy_pass` target, so Sentinel can map domains to projects and mark them exposed. Public certificates (`*.pem`
  certificate files under the configured cert dirs, e.g. `/etc/letsencrypt/live`, never private keys) as subject, SANs
  and expiry, like today's `certs()`.
- Host service versions where the binary exists (nginx, apache2, php*, mysqld/mariadbd, redis-server, rabbitmq,
  elasticsearch/opensearch): one line each. Extra information for the project pages; the exact list is the builder's.

**Bundle:** `tar.gz` with `manifest.json` (identity, kind `audit` | `inventory`, file list with sizes and sha256) and the
files under fixed prefixes (`audit.json`, `host/…`, `images/<image-id>/…`, `projects/<name>/…`).

**Send:** HTTPS POST to `https://sentinel.preview.example/api/probe/v1/upload`, `Authorization: Bearer <token>`, TLS
verified (on birch point `SSL_CERT_FILE` to the system bundle). On failure: retry with backoff in the same run, then
give up; the next run tries again. Only the status code of the upload answer is read.

**`--dry-run`:** writes the bundle to a local file and sends nothing, so an admin can see exactly what leaves the
server.

**Limits** (collection runs; actions get their own timeouts, section 8): systemd `Nice=19`, `IOSchedulingClass=idle`, `CPUQuota=25%`, memory limit 256 MB (`MemoryLimit=` on
birch), `TimeoutStartSec=30min`; bundle size limit from config.

### 4. Receiving and scanning on redwood-staging

1. **Upload endpoint in the web app** (`POST /api/probe/v1/upload`, no session, token only): checks the token → server,
   size (≤ 50 MB compressed, nginx-proxy vhost gets a matching `client_max_body_size` for this path), at most one upload
   per server per 5 minutes. Stores it as `data/uploads/<slug>/<UTC>.tar.gz`.
2. **Unpacking happens inside the web container** (hardened, no Docker socket), never on the host as `dev` (who is in
   the docker group, i.e. root-equivalent): only regular files and directories, `tarfile` `filter="data"`, every path
   must be under the allowed prefixes and listed in `manifest.json`, at most 300 MB unpacked and 20 000 files. Anything
   else → the whole upload is rejected and `last_error` is set on the server.
3. **Audit part:** ingested right away (host checks, SSH keys, logins, events, mails) with the server's id.
4. **Inventory part:** the app writes a job file `data/scan-queue/<slug>-<UTC>.json`. A systemd path unit on the host
   starts the scanner as `dev` (an extension of `collector/sentinel-collect.py` or a sibling script), which runs Trivy
   in Docker on the unpacked directory, **mounted read-only, with no network** (`--skip-db-update`, shared DB cache):
   `rootfs` for the host package DB and for each image directory, `fs` for each lockfile. It writes a normal run
   (`meta.json` with `server` set, schema 3) to `data/inbox/<slug>/<UTC>/` and calls `python -m sentinel sync`.
5. **Nightly re-scan:** after the Trivy DB update, the scanner re-scans the latest inventory of every remote server, so
   new CVEs show up even if a probe is down.
6. Keep the last 14 uploads/runs per server, like today.

### 5. UI

- **Server switcher** in the top bar, shown only when the user sees more than one server. The chosen server is kept in a
  cookie; links in mails carry `?server=<slug>`, which also switches.
- All current pages work on the chosen server: overview, map, areas, findings, targets, access (keys/logins), host
  checks, actions. Threats (CrowdSec) on a remote server show "not collected on this server" instead of empty data.
- Action buttons (remove key, ban IP, restart/update container) appear on a remote server only for the kinds its probe
  reported as allowed; the actions page shows per server what is allowed and when the probe last asked for work.
- **Admin page "Servers":** list with name, address, variant, probe version (flagged if it differs from the current
  release), last upload, last inventory (warning when an audit is older than 3 h or an inventory older than 30 h),
  blind spots computed from the variant, the admin note, `last_error`; add server, rotate token, disable.
- **Visibility in part 1:** viewers see only redwood-staging, admins and the owner see all servers (part 2 replaces this
  with per-user access).

### 6. Mail, expected ports and AI

- Every mail subject starts with `[<server name>]`, redwood-staging included.
- In part 1, mails about remote servers go to `SENTINEL_MAIL_TO` and to admins/owner whose notify scope is `*`;
  viewers and per-area scopes get none (those are about redwood-staging areas until part 2).
- **Expected ports become per server** (Servers page; redwood-staging keeps `SENTINEL_EXPECTED_PORTS`). For a new server
  the list starts with 80, 443 and its SSH port, so everything else (birch Redis/MySQL, meridian RabbitMQ and 18xxx) is
  flagged on the first audit; that is intended. An admin adds the ports that are fine.
- The AI planner gets per-server keys for host checks and digests; the queue stays one text at a time. Probe data is
  untrusted and stays inside `<data>` as today.

### 7. Installing on meridian and birch (done by us over SSH, manually)

1. Create the server in Sentinel → token + `config.json`.
2. Copy `sentinel-probe.py`, `config.json`, units; on birch also the standalone Python tarball, checked against its
   published sha256.
3. Run `--dry-run`, look at the bundle, then one real run; check the server page.
4. Enable the timers.
5. Record probe version + date in `servers-recon.md` (until the Servers page exists).
Updating the probe later = the same copy, by hand. Uninstall: disable the timers, `rm -rf /opt/sentinel-probe` and the
unit files.

### 8. Actions run by the probe

Same four kinds, same approval as today (`sentinel/actions.py`: proposed by an admin or the AI, approved by an admin
with a fresh TOTP code, expiring after `SENTINEL_ACTION_HOURS`; key removal as today on the access page). What changes
is only who runs it and how it gets there.

- `actions` gets a `server_id`; `key_requests` too. On redwood-staging nothing changes (request files + root agent).
- **Allowed kinds per server come from the probe**: every upload and poll reports its local `actions` list; Sentinel
  refuses to propose a kind the server does not allow, and the probe refuses it again anyway.
- **Poll:** `GET /api/probe/v1/actions` (Bearer token) returns the approved, not yet delivered, not expired actions of
  that server only. Sentinel marks them `delivered`; the probe reports each result with
  `POST /api/probe/v1/actions/<id>/result` (ok + short output, ≤ 1500 chars as today) → `done` / `failed`.
- **The probe re-checks everything locally**, as the root agent does today: kind in its local allowlist; parameters by
  the same rules (`RE_CONTAINER`, IP range at most /24 or /48, `BAN_HOURS`, `SHA256:` fingerprint format); IP not
  private/special and not in `protected_ips` (plus the server's own addresses); key not in `protected_keys`; action id
  not run before (kept in `state/`); approval not older than the action expiry. The poll answer is parsed as strict
  JSON with a fixed shape; anything else is dropped and reported.
- **Commands:** fixed argument lists, no shell, minimal `PATH`/env, timeouts (as `run_out` today).
  - `remove_key`: same code as today (backup of `authorized_keys`, then removal).
  - `restart_container`, `update_container`: same code as today (`docker restart`; compose pull/build + `up -d
    --no-deps` of that service only). Needs `docker compose` on the server; where it is missing (birch has only
    docker-compose 1.8.0), the probe reports `update_container` as not available instead of trying.
    `update_container` builds from files in project folders as root: it refuses when a compose file or a Dockerfile
    in the build context is writable by anyone other than root or members of the `docker` group (who are already
    root-equivalent), so a compromised `www-data` cannot get root through an approved update. Such files are also
    reported as a host check (meridian: `/var/www/corporate/docker-compose.yml`, mode 777).
  - `ban_ip` / `unban_ip`: method from the local `ban` setting, decided per server at install:
    `nginx-proxy` (redwood-staging style: deny list file + reload of the proxy container), `nginx` (deny list file in
    `/opt/sentinel-probe/`, included once in the host nginx `http` block, `nginx -t` before reload, roll back the file
    if the test fails), or `none`. Like today, the probe reports when the deny list is not actually active. Bans expire
    on the probe itself (it keeps the list with expiry times and prunes them on each poll), so an expiry does not
    depend on Sentinel.
    - **meridian:** `nginx` (all sites go through the host nginx).
    - **birch:** `firewall` (my call; Alix left it to me, m00301, as long as the server keeps working as today). Its
      web front is split (host apache2 on 80, a container on 443, Redis/MySQL published directly), so only the
      firewall covers every port. The probe owns one chain, `SENTINEL-BAN`, with one `DROP` rule per banned IP, and
      one jump to it at the top of `INPUT` and of `DOCKER-USER` (traffic to containers skips `INPUT`). It touches no
      other rule, no policy, no ufw/iptables-persistent file. It re-creates the chain and its rules from its own list
      on every poll, so a reboot or a Docker restart does not lose bans. Undo = remove the two jumps and the chain.
      Checked at install: which iptables backend and whether ufw/other tools manage rules, then a test ban of a
      documentation address (e.g. `203.0.113.7`) and its removal.
- **Files keep their owners** (Alix, m00301): the probe never changes the owner, group or mode of an existing file.
  A file that belongs to a regular user is changed by a child process that runs as that user (privileges dropped
  before the file is opened), so the probe can only do what that user could do, and backups/temp files are theirs
  too. Root-owned files (the nginx `include` line on meridian) keep root and their mode; the edit is atomic, with a copy
  kept in `/opt/sentinel-probe/state/backups/`. `docker compose` for `update_container` runs as the owner of the
  compose file when that user is in the `docker` group, as root only when the files belong to root; otherwise it is
  refused. `restart_container` changes no files. Today's `remove_key` already keeps owner and mode; on remote servers
  it also runs as the key's user.
- **The server keeps working as before:** no package installs, no service restarts other than the reload of nginx after
  a ban (and only after `nginx -t` passes) and the container the action names; firewall changes stay inside
  `SENTINEL-BAN`.
- **Lockout guard:** besides `protected_keys`, `remove_key` refuses to remove the last key of a user who has no
  password login, and the key used by the probe installer (ours) is in `protected_keys` by default.
- Every action and every refusal is logged on the server (journal) and in Sentinel's `audit`.

## Success criteria

- meridian and birch appear in the switcher for admins with their vulnerabilities, areas, keys, logins and host checks;
  viewers see no change.
- redwood-staging pages and counts are the same before and after the migration.
- A token of meridian cannot write data of birch; a malformed or oversized bundle is rejected without touching the DB.
- On the monitored servers a collection run stays under the systemd limits and creates or changes nothing outside
  `/opt/sentinel-probe` and the unit files.
- On meridian, an approved restart runs within about two minutes; a ban of a protected IP, a kind not in the local
  allowlist, or a replayed action id is refused by the probe even when Sentinel sends it.

## Left to the builder

- The exact list of host services and version commands; bundle file layout details; schedule times.
- Timing out actions that were delivered but never answered; run directory naming across servers; inventory retention.
- How the scan queue is picked up (path unit vs. polling) and the migration mechanics.
- Test design (at least: bundle validation with path traversal/symlink/oversize cases, importer per server, migration
  on a copy of the production DB, the probe on Python 3.9).

## Known blind spots after part 1

- Language packages baked into images (e.g. a Node app inside an image) are not scanned on remote servers, only the
  image's OS packages and the project lockfiles on the host. redwood-staging keeps its full image scan.
- No attack detection on remote servers.
- birch: the OS itself is end of life; Sentinel reports it, it does not fix it.
