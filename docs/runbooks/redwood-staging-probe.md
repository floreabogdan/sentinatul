# Runbook: the probe on redwood-staging (shadow week, switch, rollback)

redwood-staging hosts Sentinel itself. Until now its data came from the **old collector**: the root agent
`sentinel-audit` (`sentinel-audit.timer` hourly + `sentinel-audit.path` for approved actions) and the nightly Trivy
collect (`sentinel-scan.timer` → `deploy/sentinel-scan.sh`). This runbook moves it to the **probe**, like every other
server, so it becomes the canary of probe releases (spec `probe-fleet-spec.md` §3, branch `staging-on-probe`).

Order: **0** deploy → **1** install the shadow probe → **2** shadow week → **3** switch → **4** checklist →
(later, branch `collector-removal`) remove the old collector. Rollback is in **5**, at any point after 3.
Probe 2.0 is rolled out with section **8**.

Conventions: run everything as `dev` in `/var/www/utils/sentinel` unless the line starts with `sudo`.
Sentinel's CLI runs inside the app container (`docker compose exec -T app`).
No step prints the probe key: the commands that make one (`server add-shadow`, `use-probe`, `rotate`, `add`) write
the probe config.json into a new file of their own, mode 600 in `data/probe-configs/` (mode 700), and print only that
file's path (`/data/probe-configs/<slug>-<time>.json` in the container =
`/var/www/utils/sentinel/data/probe-configs/…` on the host; the blocks use the absolute host path, so their trap
finds it whatever directory they are in). The blocks copy it into the private temporary directory and delete it on
exit; `install.sh` deletes its own copy. Sentinel deletes any key file there older than 24 h (every watch
round and `sync`; the audit log names the file). (`--stdout`
prints the config instead: not used here.)
Every block that installs or switches something is one subshell `( set -eu ... )`: it stops at the first failing
line, its `umask 077`, `cd` and temporary directory do not leak into your shell, and the directory and the key file
are removed on exit (`trap`). Paste the whole block at once.

## 0. Deploy the branch (nothing changes on the host)

After the branch is merged and deployed (`deploy/deploy.sh`), check:

```sh
docker compose exec -T app python -m sentinel server collector redwood-staging     # → collector
docker compose exec -T app python -m sentinel probe-release list                 # newest active release = the one to install
```

The nightly scan behaves exactly as before while the answer is `collector`.

## 1. Install the shadow probe (`rs-shadow`)

`rs-shadow` is a second server row for the same host: read-only config (no actions, ban `none`, updates
`manual`), no mails, not in the fleet, totals or member lists; only the owner sees its page. Its audit lands in
`data/host/servers/rs-shadow/`, never in the collector's `data/host/audit.json`.

```sh
(
  set -eu
  cd /var/www/utils/sentinel
  umask 077 && SP=$(mktemp -d) && F=
  trap 'rm -rf "$SP"; [ -z "$F" ] || sudo rm -f "$F"' EXIT
  docker compose exec -T app python -m sentinel probe-release bundle > "$SP/install.tar"   # sha256 on stderr
  tar -x -C "$SP" -f "$SP/install.tar"
  CFG=$(docker compose exec -T app python -m sentinel server add-shadow)   # only the key file's path
  F="/var/www/utils/sentinel/data/probe-configs/${CFG##*/}" && sudo test -f "$F"
  sudo cat "$F" > "$SP/config.json"                                        # holds the key: never cat it to the screen
  (cd "$SP" && sudo sh install.sh --python /usr/bin/python3 --collect-now)
  # the update timer and .path too: rs-shadow is the canary until the switch, "Update now" must really install
  sudo systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path
)
```

`install.sh` prints the release key fingerprint: compare it with the one on any server's install screen.
If `add-shadow` refuses ("rs-shadow already exists"), the block stops before installing anything.

Check within the hour: the rs-shadow page (`/admin/servers` → redwood-staging (shadow)) shows uploads; the inventory is
scanned by `sentinel-remote-scan.path` like any other probe's.

## 2. Shadow week

Every day (at least 7 days, every probe upload on time):

```sh
docker compose exec -T app python -m sentinel parity
```

The same table is in the **Parity** section of the redwood-staging page (owner only). Each difference is explained or
fixed before the switch; the automatic rows say "same", "differs" or "waiting". Tolerances: packages ±2 %, Lynis
score ±2, everything else exact (images: OS-package findings only; the libraries inside images wait for probe 1.6).
Tick a data row on the page when its report has been "same" all week (a note is optional, kept in the audit log).

A release published during the week goes to rs-shadow first with "Update now" (owner only); its confirmation there
counts as "confirmed on redwood-staging" for the rest of the fleet.

## 3. Switch redwood-staging to the probe

Before: no approved action of redwood-staging may still wait (the CLI refuses otherwise: wait for the next
`sentinel-audit` run or reject the request in Sentinel).

```sh
(
  set -eu
  cd /var/www/utils/sentinel
  umask 077 && SP=$(mktemp -d) && F=
  trap 'rm -rf "$SP"; [ -z "$F" ] || sudo rm -f "$F"' EXIT
  docker compose exec -T app python -m sentinel probe-release bundle > "$SP/install.tar"
  tar -x -C "$SP" -f "$SP/install.tar"
  CFG=$(docker compose exec -T app python -m sentinel server use-probe redwood-staging)   # new key, slug, actions
  F="/var/www/utils/sentinel/data/probe-configs/${CFG##*/}" && sudo test -f "$F"
  sudo cat "$F" > "$SP/config.json"
  # keep the old agent's bans (no file = no ban ever made)
  if sudo test -f /var/lib/sentinel-audit/blocklist.json; then
    sudo install -m 0600 /var/lib/sentinel-audit/blocklist.json /opt/sentinel-probe/state/blocklist.json
  fi
  (cd "$SP" && sudo sh install.sh --replace-config --python "$(readlink -f /opt/sentinel-probe/python3)")
  # only now, with the probe installed: the old root agent stops (units stay on disk)
  sudo systemctl disable --now sentinel-audit.timer sentinel-audit.path
  sudo systemctl start sentinel-probe-inventory.service
)
```

If `use-probe` refuses (an approved action still waits), nothing happened: wait and run the block again. If a line
after `use-probe` fails, Sentinel already expects the probe but the old agent is still running, and the key went
with the temporary directory and the key file. Either roll back with section 5, or fix the cause, run the block of section 6 (a new
key + `install.sh --replace-config`; a second `use-probe` is refused) and then, by hand, the bans copy and the two
`systemctl` lines above.

What happened: Sentinel now treats redwood-staging like a remote server (`collector=probe`): approved actions go to the
probe's poll, never again to `data/host/requests/` (so the old root agent cannot run them twice), `rs-shadow` is
disabled (kept as the record of the week; the collector-removal branch archives it — archived, not deleted —
together with removing the old collector, Alix batch 10). The blocklist copy matters: the IP bans live in
`/var/www/utils/nginxProxy/conf/sentinel-blocklist.conf`, and the probe rewrites that file from its own
`blocklist.json` on its first ban or unban — without the copy, the old bans would disappear.

From the next night on `sentinel-scan.sh` sees `probe` and runs only: Trivy DB update, `--local-images` (this host's
running images, the bridge until probe 1.6 scans libraries inside images) and the rescan of every probe inventory.

Check within the hour:

```sh
docker compose exec -T app python -m sentinel server collector redwood-staging     # → probe
docker compose exec -T app python -m sentinel parity                             # audit rows now compare the probe
systemctl list-timers --all 'sentinel*'                                          # no sentinel-audit.timer active
```

## 4. Checklist (on the redwood-staging page)

The automatic rows keep reporting. The manual ones are tested on redwood-staging after the switch:

- **act-ban** — pick an attacker's address from "Failed logins" on the redwood-staging host page (it must be a public
  address: private and documentation ranges are refused), ban it for 24 h in Sentinel, check
  `grep <ip> /var/www/utils/nginxProxy/conf/sentinel-blocklist.conf`, then unban it and check it is gone.
- **act-restart / act-update** — a throwaway compose project, e.g. `/var/www/docker/sentinel-probe-test/compose.yml`
  with one service `image: nginx:1.27-alpine`, `docker compose up -d` as dev. Restart it from Sentinel, then update
  it (pull + up). Remove the project afterwards (`docker compose down` and the directory).
- **act-key** — as dev: `ssh-keygen -t ed25519 -N '' -C sentinel-probe-test -f /tmp/sp-test` and append
  `/tmp/sp-test.pub` to `~/.ssh/authorized_keys`; after the next audit upload remove that key from Sentinel; the
  result says where the probe kept the backup. Delete `/tmp/sp-test*`.
- **uploads-7d** — automatic: 7 days of uploads with no gap over 3 h. Only a gap restarts the count; installing a new probe release during the week does not (Alix, batch 10).
- **canary** — automatic: a new release taken with "Update now" on redwood-staging and confirmed there.
- **image-libs** — waits for probe 1.6 (branch `probe-image-libs`); until then the `--local-images` bridge stays.
- **alix** — last, only when everything else is ticked. Green = the old collector may be removed (later branch).

Probe releases and birch: birch runs systemd 229, redwood-staging 252. A release confirmed on redwood-staging proves
nothing about unit options newer than 229: after a release that changes `probe/systemd/*`, check on birch
(read-only) `systemctl --version` and `systemctl status sentinel-probe.service sentinel-probe-poll.service` after
its update.

## 5. Rollback (back to the old collector)

```sh
(
  set -eu
  cd /var/www/utils/sentinel
  docker compose exec -T app python -m sentinel server use-probe redwood-staging --back
  sudo systemctl disable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path
  # the bans made meanwhile (no file = the probe never banned anything)
  if sudo test -f /opt/sentinel-probe/state/blocklist.json; then
    sudo install -m 0600 /opt/sentinel-probe/state/blocklist.json /var/lib/sentinel-audit/blocklist.json
  fi
  sudo systemctl enable --now sentinel-audit.timer sentinel-audit.path
  sudo systemctl start sentinel-audit.service
)
```

`--back` clears the probe key (its uploads are refused from then on), cancels the actions the probe had not
reported yet (check on the host whether one ran) and sends new actions to `data/host/requests/` again. The probe
stays installed in `/opt/sentinel-probe` for the next try; `install.sh --uninstall` removes it (and its ban rules:
copy the blocklist back first, as above). The nightly scan sees `collector` and runs the full local collect again.

After `--back` no canary runs a probe until rs-shadow is back: the canary gate then lets the owner push unconfirmed
releases again (with the tick), and nothing can be confirmed. To go back to the shadow week, enable `rs-shadow`
again (refused while redwood-staging uses the probe) and give it a new key (the switch cleared it):

```sh
(
  set -eu
  cd /var/www/utils/sentinel
  umask 077 && SP=$(mktemp -d) && F=
  trap 'rm -rf "$SP"; [ -z "$F" ] || sudo rm -f "$F"' EXIT
  docker compose exec -T app python -m sentinel server enable rs-shadow
  CFG=$(docker compose exec -T app python -m sentinel server rotate rs-shadow)
  F="/var/www/utils/sentinel/data/probe-configs/${CFG##*/}" && sudo test -f "$F"
  sudo cat "$F" > "$SP/config.json"
  docker compose exec -T app python -m sentinel probe-release bundle > "$SP/install.tar"
  tar -x -C "$SP" -f "$SP/install.tar"
  (cd "$SP" && sudo sh install.sh --replace-config --python "$(readlink -f /opt/sentinel-probe/python3)")
  sudo systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path
)
```

## 6. A new probe key for redwood-staging (after the switch)

`server use-probe` runs once: a second run is refused, because it would replace the key of the installed probe.
To rotate the key (a leak, or a reinstall), as the owner: "Generate new key" on the redwood-staging page (2FA; the
answer shows the key once and the one line to run on this host, `sudo … sentinel-probe.py set-token`, which asks for
the key with echo off; no editor is ever opened on the config, so no copy of the key is left in /var/tmp), or, if
set-token is refused:

```sh
(
  set -eu
  cd /var/www/utils/sentinel
  umask 077 && SP=$(mktemp -d) && F=
  trap 'rm -rf "$SP"; [ -z "$F" ] || sudo rm -f "$F"' EXIT
  docker compose exec -T app python -m sentinel probe-release bundle > "$SP/install.tar"
  tar -x -C "$SP" -f "$SP/install.tar"
  CFG=$(docker compose exec -T app python -m sentinel server rotate redwood-staging)
  F="/var/www/utils/sentinel/data/probe-configs/${CFG##*/}" && sudo test -f "$F"
  sudo cat "$F" > "$SP/config.json"
  (cd "$SP" && sudo sh install.sh --replace-config --python "$(readlink -f /opt/sentinel-probe/python3)")
)
```

The old key stops working at once: uploads are refused until `install.sh --replace-config` has run. The commands
that make a key (`add-shadow`, `use-probe`, `rotate`, `add`) never print it, terminal or not: stdout is only the path
of the 600 key file (unless `--stdout` is given). If a block stops before its end, the trap still deletes the key file;
a file left in `data/probe-configs/` (e.g. a command run by hand) holds a live key until Sentinel deletes it after
24 h: install it or delete it sooner.

## 7. Probe 2.0 format check (plan 01)

2026-11-29, branch `probe2` at 2b694d6, built `probe/sentinel-probe.py` sha256
`c4a6e56371ca6069354d6c1b6aef3489f1d7aea7b73c4a2044daa08142683272` (477225 bytes), copied to
`/tmp/sentinel-probe-2.0-check.pyz`, run as root (`sudo`). Nothing installed, nothing uploaded, no cron/systemd unit
touched; `/tmp` files removed afterwards.

| Host | Interpreter | Install mode | `version --json` | `check-config` | `collect --kind audit --dry-run` | non-ok capabilities |
|---|---|---|---|---|---|---|
| meridian (`elmwood`) | `/opt/sentinel-probe/python3` → `/usr/bin/python3.11`, Python 3.11.2 | root, `/opt/sentinel-probe/config.json`; `current -> releases/7` unchanged after | `{"version": "1.9.0", "seq": null, "features": ["pause", "decommission", "set-token", "rescan", "meta"], "python": "3.11"}` exit 0 | `config ok` exit 0 | `bundle written: /tmp/sp-check/meridian-audit-20261129T045422Z.tar.gz (41237 bytes)` exit 0; lists `capabilities.json`, `meta/probe.json` | `{'lynis': 'missing-tool'}` |
| redwood-staging (`aspen-preview-example`) | `/usr/bin/python3` → `/usr/bin/python3.11`, Python 3.11.2 | **no probe installed** (host still runs the old `sentinel-audit` collector, §3 not done): system Python, throwaway root-owned 0600 config = `probe/config.example.json` with `"server": "redwood-staging"` | same object as meridian, exit 0 | `config ok` exit 0 | `bundle written: /tmp/sp-check/redwood-staging-audit-20261129T045435Z.tar.gz (16734 bytes)` exit 0; lists `capabilities.json`, `meta/probe.json` | `{'lynis': 'missing-tool'}` |
| birch | — | **skipped**: the probe there is decommissioned and the server is being shut down (Alix, 2026-11-29) | — | — | — | — |

No `warning:` lines from `check-config` on either host. The script used is
`.superpowers/sdd/2026-11-27-probe2/sp-check.sh` (the three commands of plan 01 Task 24 plus the `tar` checks).

## 8. Probe 2.0 rollout

One signed release, 2.0.0 (seq 9), and no release in between (design §16, ruling P11). The order is fixed: Sentinel
first (rule 12: a 1.9 probe keeps working against the new Sentinel, but a 2.0 probe must never meet an older one), then
the release, then redwood-staging for 48 hours, then meridian, then birch, then one plain-user account. New config keys come
last, server by server (8.6). `ssh redwood-staging`, `ssh meridian` and `ssh birch` are Alix's host aliases. Every step
below is done by hand.

Before you start: redwood-staging must run the probe (section **3** done), at 1.9.0. On 2026-11-29 it still ran the old
collector and birch's probe was decommissioned (the server is being shut down): finish section 3 first, and skip
birch in 8.4 unless it is back.

### 8.1 Deploy Sentinel first

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`:

```sh
ssh redwood-staging
cd /var/www/utils/sentinel && /var/www/utils/sentinel/deploy/deploy.sh
docker compose exec -T app python -m sentinel probe-release list
docker compose exec -T app env | grep SENTINEL_PROBE_AUTO_UPDATE
```

`probe-release list` still shows seq 8 (1.9.0) as the newest `active` release. The last command prints nothing or
`SENTINEL_PROBE_AUTO_UPDATE=0`: auto-update stays off. Wait 5 minutes, then check on `/admin/servers` that every probe
polled in the last 2 minutes and that its last upload is newer than the deploy. Open `/s/redwood-staging/projects` and
the Overview of one project.

### 8.2 Prepare and sign 2.0.0 (seq 9)

MANUAL (Alix)
On the laptop, in a clean checkout of the merged branch (Docker must be running: `prepare` runs the whole test suite,
the installer test included):

```sh
git pull --ff-only
python3 tools/probe_release.py prepare 2.0.0
python3 tools/probe_release.py sign 2.0.0
git add probe/releases/9 && git commit -m "probe: signed release 2.0.0 (seq 9)" && git push && git push origin probe-v2.0.0
```

`prepare` writes `dist/probe-release-9/` and commits `probe/releases.txt`. `sign` shows the summary, asks you to type
`2.0.0`, then the key passphrase; it writes `probe/releases/9/` and tags `probe-v2.0.0`.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel` (the image carries `probe/releases/9/`; Sentinel imports it
when it starts):

```sh
/var/www/utils/sentinel/deploy/deploy.sh
docker compose exec -T app python -m sentinel probe-release list
```

The list shows `9 2.0.0 ... active`. Nothing is offered to any server yet: an offer needs "Update now".

### 8.3 Canary: redwood-staging, 48 hours

On `/s/redwood-staging/settings/probe`, card Probe updates: pick 2.0.0 (seq 9) and press "Update now" (owner, with the
2FA code). It rolls back by itself if 2.0.0 does not check in within 1 hour.

MANUAL (Alix)
On redwood-staging, within 2 minutes of the update:

```sh
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py status
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py version --json
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json doctor
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json explain
systemctl list-timers 'sentinel-probe*'
journalctl -u sentinel-probe-poll.service --since -1h --no-pager | tail -n 50
```

The updater status shows `"current": 9` and `"last"` with state `swapped`, then `confirmed` once 2.0.0 has polled and
uploaded. `version --json` prints `"version": "2.0.0"`. `doctor` shows no config problem and no missing tool except
the ones the host does not have. Pages: `/s/redwood-staging/settings/probe` (version 2.0.0, mode root, no part with
status `error`), `/s/redwood-staging/projects`, the live strip on the Overview of one project, and
`/s/redwood-staging/timeline` (no `probe_silent`).

The gates (design §17): no rollback, no `probe_silent`, the poll process under 256 MiB, every beat under 25 seconds.
Sentinel keeps the newest 300 beats (about 20 hours), so run the report 20, 40 and 48 hours after the update; each
covers about the last 20 hours and the three together cover the 48.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`, at 20 h, 40 h and 48 h after the update (one command each
time):

```sh
docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 20
docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 40
docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 48
```

Each must end with `canary redwood-staging seq 9: PASS` (exit 0). A `FAIL` or `NOT MEASURED` line stops the rollout:
go to 8.7.

### 8.4 meridian, then birch

meridian: "Update now" on `/s/meridian/settings/probe` (allowed once 2.0.0 was confirmed on redwood-staging more than 24 hours
ago). Then the host commands of 8.3 over `ssh meridian`.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`, 24 hours after the meridian update:

```sh
docker compose exec -T app python -m sentinel canary meridian --seq 9 --hours 24
```

It ends with `canary meridian seq 9: PASS`.

birch last (systemd 229, its own standalone Python, design §19). Skip it while it is decommissioned.

MANUAL (Alix)
On birch, before "Update now":

```sh
ssh birch
sudo /opt/sentinel-probe/python3 -c 'import zipimport, zlib, ssl, sqlite3; print("ok")'
systemctl --version | head -n 1
```

The first prints `ok`, the second `systemd 229`. Then "Update now" on `/s/birch/settings/probe`.

MANUAL (Alix)
On birch, after the update:

```sh
systemctl show sentinel-probe-poll.service -p MemoryLimit
```

It prints `MemoryLimit=268435456` (256 MiB). Then the host commands of 8.3.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`, 24 hours after the birch update:

```sh
docker compose exec -T app python -m sentinel canary birch --seq 9 --hours 24
```

It ends with `canary birch seq 9: PASS`.

### 8.5 A plain-user account

MANUAL (Alix)
On redwood-staging:

```sh
sudo useradd -m -s /bin/bash sp-user
```

In Sentinel: Servers → Add, slug `rs-user`, the plain-user variant. Run the commands of the install screen as that
user (`sudo -iu sp-user`).

MANUAL (Alix)
On redwood-staging, as `sp-user`:

```sh
~/.sentinel-probe/python3 ~/.sentinel-probe/current/sentinel-probe.py --base ~/.sentinel-probe --config ~/.sentinel-probe/config.json check-config --user
crontab -l | grep -c '# sentinel-probe'
```

The first prints `config ok`, the second `2`. `/s/rs-user/settings/probe` shows mode user, the root-only parts with
status `needs-root` or `not run` (never `error`), and no beat, so no `probe_silent`. "Collect now" on `/s/rs-user` is
answered within 5 minutes only when `"reads": ["collect"]` is in its config.json.

Remove it after one day.

MANUAL (Alix)
On redwood-staging, as `sp-user`:

```sh
(
set -eu
sh ~/.sentinel-probe/install.sh --uninstall --user
)
```

MANUAL (Alix)
On redwood-staging, as `dev` (after `exit` from `sp-user`):

```sh
sudo userdel -r sp-user
```

Archive `rs-user` in Sentinel too.

### 8.6 Config per server

The 2.0 keys that only read are on by default when the probe runs as root: `beat`, `sites`, `docs`, `git`, `errors`
and `dict`. Everything that lets Sentinel ask the server for something or act on it is off until it is listed in
config.json. Take one step a day per server, in the order below. Each step is the same:

MANUAL (Alix)
On the client server:

```sh
sudoedit /opt/sentinel-probe/config.json
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json check-config
sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json explain
```

`check-config` prints `config ok`; exit 2 means the probe refuses the file: fix it before the next poll. `explain`
shows the part `on`. `/s/<slug>/settings/probe` lists no config problem.

1. `"protected_containers"` (the database and proxy containers, globs are allowed) and `"error_logs"` when a project
   logs outside its own tree.
2. `"reads": ["collect"]`: "Collect now" is answered.
3. `"reads": ["collect", "tail"]`: the Logs tab. The lines are masked on the server and shown only to people with the
   `logs` permission.
4. `"datastore": {"exec": false, "projects": ["<project>"]}` and `"datastore"` added to `"reads"`: the Data tab. The
   checks use the application's own database account. Set `"exec": true` only where the host has no `mysql` client and
   you accept that the probe runs the database image's own client inside that container.
5. The container kinds in `"actions"` (`"stop_container"`, `"start_container"`, `"stop_project"`, `"start_project"`,
   `"rollback_container"`, `"isolate_container"`, `"reconnect_container"`) and the same boxes ticked on
   `/s/<slug>/settings/actions`: a kind runs only when both list it.
6. `"recipes"` and `"run_recipe"` in `"actions"`, only where Alix wants it. Start from what the probe suggests:

   ```sh
   sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json recipes
   ```

7. `"deploy_commit"` last, only where Alix wants it: git 2.15 or newer, a project directory not owned by root, a clean
   checkout.

What these keys allow:

- A read listed in "reads" lets Sentinel ask this server for the last lines of a container log, a fresh audit or inventory, or the data-store checks, without a 2FA code, to people whose role allows it.
- run_recipe runs a command that the server's admin wrote in config.json; whoever controls Sentinel can start it, so list it in "actions" only if you trust Sentinel with that command.
- deploy_commit fetches a git checkout and moves it forward to a commit chosen in Sentinel, as the owner of the directory, and can run one recipe after it; this is code execution on this server for whoever controls Sentinel.

### 8.7 Rollback

Probe, first hour: automatic. A release that does not poll and upload within 1 hour is swapped back by the updater,
and its seq goes into `state/bad-seq` (that server never takes it again). The updater status command of 8.3 shows it;
Sentinel records `rolled_back` and stops automatic offers of seq 9 on every server.

Probe, after the first hour: stop new offers (or use Admin → Probe releases). Servers already on 9 keep it.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`:

```sh
docker compose exec -T app python -m sentinel probe-release yank 9
```

There is no downgrade: `install.sh` refuses a lower seq (`installed release 9 is newer than 8`). The fix is a new
release, 2.0.1 (seq 10), made through 8.2. To stop a bad probe at once until then, pause the server on its page (owner
or manager, with the 2FA code; the probe then collects, uploads and acts on nothing), or stop its timers on the host.
The probe stays installed and the update timer keeps running; `start` the same three timers again after the fix.

MANUAL (Alix)
On the client server:

```sh
sudo systemctl stop sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-logs.timer
```

Sentinel: the new tables and columns are additive (`CREATE TABLE IF NOT EXISTS`, `_add_column`), so the previous image
runs on the new database. Do not restore the database backup taken before the deploy: the data collected since then
stays. This is only for the time before the second deploy of 8.2: once a probe runs seq 9, rolling Sentinel back means
a 2.0 probe talks to an older Sentinel, which rule 12 forbids; fix forward instead.

MANUAL (Alix)
On redwood-staging, as `dev` in `/var/www/utils/sentinel`:

```sh
docker tag redwood/sentinel:previous redwood/sentinel:local && docker compose up -d --no-build app
git checkout <previous commit>
```

### 8.8 Acceptance: capabilities A–M

The capabilities of design §1, one row each. Alix ticks each row on redwood-staging, meridian and birch after step 4 of
8.6. `<slug>` is the server, `<key>` a project.

| cap | what to look at | page |
|---|---|---|
| A | every project of the server is found, with its type and containers | `/s/<slug>/projects`, `/s/<slug>/discovery` |
| B | the AI project sheet on the Overview | `/s/<slug>/project/<key>` |
| C | the map of containers, networks, volumes and sites | `/s/<slug>/project/<key>/map` |
| D | the live strip (beats) and the state of each container | `/s/<slug>/project/<key>`, `/s/<slug>/project/<key>/containers` |
| E | the last lines of a container log (read `tail`) and the error signatures | `/s/<slug>/project/<key>/logs` |
| F | the actions of the project, proposed and approved with 2FA | `/s/<slug>/project/<key>/actions` |
| G | the configuration facts of the project | `/s/<slug>/project/<key>/config` |
| H | the data-store checks (read `datastore`) | `/s/<slug>/project/<key>/data` |
| I | the project reports, and the weekly mail on Monday at 08:00 Europe/Bucharest | `/s/<slug>/project/<key>/reports` |
| J | the traffic of the project and the threat intel | `/s/<slug>/project/<key>/traffic`, `/admin/intel` |
| K | the project's links (Jira, repository, sites) | `/admin/links`, `/s/<slug>/project/<key>` |
| L | the probe's parts, mode, version, runs and outbox | `/s/<slug>/settings/probe` |
| M | no dead link: `tests/test_links_crawl.py` passes and every name on the pages above is a link | no page |
