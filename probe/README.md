# Sentinel probe

`sentinel-probe.py` runs as root on a monitored server. Hourly it collects a read-only snapshot
(audit; an inventory of the package databases once a night) and uploads it to Sentinel; every
minute it fetches the actions approved in Sentinel, checks them again on the server and runs them.
Stdlib only, Python 3.9+.

Files: `sentinel-probe.py`, `install.sh`, `systemd/` and the `config.json` Sentinel generates
for the server (`python -m sentinel server add NAME` or `server rotate NAME` write it to a 600 file in
Sentinel's `data/probe-configs/` and print its path; it holds the token, never put it on a command line).

Units: `sentinel-probe.service` + `.timer` (hourly collect), `sentinel-probe-poll.service` +
`.timer` (actions, every minute), `sentinel-probe-inventory.service` (one inventory, started by
hand; same limits and sandbox as the hourly collect, no timer).

Since 1.1 every bundle carries `capabilities.json`: per collector `ok`, `empty`, `denied`,
`missing-tool` or `error` with a short reason, so a plain-user run shows its blind spots instead
of empty lists. Values the probe could not read are not invented (`ssh_ports: "unknown"`,
`updates.security: null` without apt). On EL hosts (no dpkg) the inventory carries
`host/rpm-packages.txt` (`rpm -qa`, TSV: name epoch version release arch sourcerpm vendor).

Projects: every subdirectory of each `project_roots` entry (dot-dirs skipped). Run as a plain user (never as
root), a root that holds `public_html` is taken for a cPanel-like home: only `public_html` and the names listed in the
optional config key `project_dirs` (e.g. `["apps"]`) are projects, not `mail/`, `logs/`, `etc/`...

Project roots can be patterns (1.3.0): `*` and `?` inside one path component, e.g. `/home/*/projects` or
`/var/www/*/htdocs`. Rules (the same in Sentinel's form): absolute and normalised (no `//`, `.`, `..`, trailing
`/`), at most 256 characters and 16 entries, no `**`, `[ ]`, `{ }` or `\`, the first component literal (`/*` is
refused), at most two wildcard components, never `/` nor anything under /proc, /sys, /dev, /run, /boot, /tmp or
/var/tmp. A directory listed for a wildcard must belong to root (or the probe's user) and not be group- or
world-writable, else it is refused: `/home/*/projects` works (only /home is listed), `/home/ana/*` is refused
when the probe runs as root (/home/ana belongs to ana). Matches are directories only; a matched symlink is never followed, a literal
component after a wildcard only through a link root owns. Limits: 10000 entries listed per directory, 200 matches per
pattern, 500 roots in total, 10 seconds. `host/facts.json` carries `roots` (per pattern: matched, truncated,
refused dirs and why, problem) and capabilities.json `project_roots`.

Vhosts inside containers (1.3.0): besides sites-enabled/conf.d, the probe reads Bitnami apache
(`/opt/bitnami/apache/conf/httpd.conf` and its Include/IncludeOptional, `conf/vhosts/`, `conf/bitnami/`) and the
official httpd image (`/usr/local/apache2/conf/httpd.conf`, `conf/extra/`), always through the container's own root
without leaving it. Includes into the container's `/proc`, `/sys` or `/dev` are not followed. One container costs at
most 500 files, 2000 opens, 8 MB of text (each file counts at least 4 KB) and 20 seconds (all containers together: 120 seconds); a cut is reported in the
`vhosts` capability. `${VAR}` in DocumentRoot or Include is replaced from a `Define` line when its value is a plain
path, or from the web server process environment only when the name does not look like a secret and the value is an
existing directory inside the container (a password never is one); the environment itself is never written to the
bundle. Containers carry their short id (12 hex) and network addresses so Sentinel can place container vhosts, and
host vhosts that proxy to a container, in projects. Files are opened only after an O_PATH lookup showed a regular file
(never a FIFO, a device or a tty), and config parsing is linear (lines over 4 KB are skipped).

## Probe 2.0 (2.0.0)

Probe 2.0 is one zipapp file with the old name, `sentinel-probe.py`. A 1.9 probe updates itself to it through the
installed updater, as it took every 1.x release: no reinstall. Every new config key is optional and off or safe by
default, so a 1.9 `config.json` keeps working unchanged. `config.json` stays root's (mode 0600), and Sentinel never
writes into it: recipes in particular are typed on the server by an admin, never sent by Sentinel.

### Config keys (2.0)

| key | default | what it allows |
|---|---|---|
| `reads` | `[]` | which reads Sentinel may ask for: any of `"tail"`, `"datastore"`, `"collect"`; a plain user only `"collect"` |
| `beat` | `true` as root, `false` as a plain user | the heartbeat every 4 minutes from the poll timer |
| `sites` | `{"enabled": true, "max": 60, "timeout": 5}` | the site check of the heartbeat |
| `project_depth` | `3` (at most `4`) | how deep under a project root the marker files are looked for |
| `docs` | `true` | README and similar files of each project, cut at 48 KB, secrets masked |
| `git` | `true` | git facts per project (as the directory owner, never as root, never fetches) |
| `errors` | `true` | error signatures from the projects' own logs |
| `error_logs` | `[]` | at most 16 more log files to read errors from |
| `datastore` | `{"exec": false, "projects": []}` | data-store checks for the listed projects (`"projects": "*"` = all); `exec: true` lets the probe run the database image's own `mysql`/`mariadb` client inside that container |
| `recipes` | `[]` | at most 32 named argv lists that the action `run_recipe` may run |
| `protected_containers` | `[]` | container name globs no action may stop, isolate or roll back |
| `dict` | `true` | keep Sentinel's dictionary of attack paths and count hits in the access logs |

### Example: full root install

<!-- example: root -->
```json
{
 "server": "my-server",
 "url": "https://sentinel.example.com",
 "token": "sp_REPLACE_WITH_THE_KEY_FROM_SENTINEL",
 "project_roots": ["/var/www"],
 "docker": true,
 "max_upload_mb": 50,
 "actions": ["restart_container", "update_container", "stop_container", "start_container", "stop_project",
             "start_project", "rollback_container", "isolate_container", "reconnect_container", "run_recipe"],
 "protected_ips": ["66.77.77.30", "11.22.33.44"],
 "protected_keys": [],
 "ban": "none",
 "updates": "manual",
 "indicators": {"enabled": false, "send_samples": false, "magento_db": false, "expected_ports": [22, 80, 443]},
 "logs": [],
 "image_libs": true,
 "image_libs_max_new": 5,
 "backups": [],
 "reads": ["tail", "datastore", "collect"],
 "beat": true,
 "sites": {"enabled": true, "max": 60, "timeout": 5},
 "project_depth": 3,
 "docs": true,
 "git": true,
 "errors": true,
 "error_logs": ["/var/www/shop/var/log/exception.log"],
 "datastore": {"exec": false, "projects": ["shop"]},
 "recipes": [{"name": "cache-flush", "label": "Flush the Magento cache", "project": "shop",
              "argv": ["docker", "exec", "shop-php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}],
 "protected_containers": ["*-db", "nginx-proxy"],
 "dict": true
}
```

`deploy_commit` is left out of `actions` on purpose: add it only on a server where Alix wants Sentinel to deploy.

### Example: plain-user install

<!-- example: user -->
```json
{
 "server": "my-server",
 "url": "https://sentinel.example.com",
 "token": "sp_REPLACE_WITH_THE_KEY_FROM_SENTINEL",
 "project_roots": ["/home/shop/public_html"],
 "docker": false,
 "max_upload_mb": 50,
 "actions": [],
 "protected_ips": [],
 "protected_keys": [],
 "ban": "none",
 "updates": "manual",
 "reads": ["collect"],
 "beat": true,
 "sites": {"enabled": true, "max": 10, "timeout": 5},
 "dict": true
}
```

The crontab of a plain user polls every 5 minutes, so a `collect` read is answered within 5 minutes; actions,
recipes, `tail` and `datastore` need root.

### Commands (2.0)

    P=/opt/sentinel-probe; PY=$P/python3; SP=$P/current/sentinel-probe.py
    $PY $SP version --json                              # {"version": "2.0.0", "seq": 9, "features": [...], "python": "3.x"}
    $PY $SP --config $P/config.json check-config        # "config ok", exit 0; problems one per line, exit 2
    $PY $SP --config ~/.sentinel-probe/config.json check-config --user
    $PY $SP --config $P/config.json explain             # what each part reads and runs, and whether it is on
    $PY $SP --config $P/config.json explain --json
    $PY $SP --config $P/config.json doctor              # config problems, unknown keys, missing tools, run times, outbox, last errors
    $PY $SP --config $P/config.json recipes             # recipes in config.json and suggested ones per project type (JSON)
    $PY $SP --config $P/config.json collect --kind audit --dry-run --out /tmp/sp-check

- `version --json` prints the version, the release seq, the feature words Sentinel reads and the Python version; exit 0.
- `check-config` prints `config ok` and exits 0, or prints the first error and exits 2; warnings (an unknown key, for
  example) are printed but do not fail it.
- `check-config --user` checks the config of a plain-user install, owned by that user instead of root.
- `explain` prints every part of the probe, what it reads and runs, and whether it is on with this config; exit 0.
- `explain --json` prints the same as one JSON document; exit 0.
- `doctor` prints config problems, unknown keys, missing tools, the last run times and sizes and the outbox size;
  exit 0.
- `recipes` prints the recipes of `config.json` and the suggested ones for each project type found, as JSON; exit 0.
- `collect --kind audit --dry-run` builds an audit bundle into the `--out` directory without uploading it; exit 0 when
  the bundle was written. Run it as a plain user too: every part notes `needs-root` instead of failing.

### What the probe reads and runs (explain)

`explain` on the server is the authority; this table is a copy of what it prints at 2.0.0. Collectors run with every
audit and inventory, beat parts every 4 minutes, reads only when Sentinel asks and the key is in `reads`, actions only
when approved in Sentinel and listed in `actions`.

| part | group | what it reads | what it runs (argv prefix) | turned on by |
|---|---|---|---|---|
| `actions-index` | collector | the probe's own action state | nothing | always |
| `configfacts` | collector | config files of each project (inventory, as root only) | nothing | always (root) |
| `datastore.remember` | collector | the data-store facts found in projects | nothing | always |
| `dict-match` | collector | the configured access logs and `state/dict.json` (audit) | nothing | `dict` |
| `discovery` | collector | project roots, compose labels, vhosts, mounts, marker files | nothing | always |
| `discovery.save` | collector | the result of `discovery` | nothing | always |
| `disk` | collector | project and docker disk use (inventory) | `nice -n 19 du -sxk`, `docker system df -v` | always |
| `errors` | collector | the projects' own logs, `error_logs`, container log paths | `docker inspect --format` | `errors` |
| `gitfacts` | collector | `.git` of each project | `git --version`, `git -c core.fsmonitor= -c core.hooksPath=/dev/null` (as the owner) | `git` |
| `probe-self` | collector | the probe's own state | nothing | always |
| `projectfacts` | collector | README and similar files of each project | nothing | `docs` |
| `site-targets` | collector | the vhosts of the server | nothing | always |
| `topology` | collector | containers, networks and volumes | `docker ps -a -q`, `docker network ls -q`, `docker volume ls -q`, `docker inspect` | always |
| `dockerevents` | beat | docker events since the last beat | `docker events` | `beat` |
| `sites` | beat | each site of the server (HTTPS request) | nothing | `beat` and `sites` |
| `stats` | beat | CPU and memory of each container | `docker ps -a`, `docker stats --no-stream`, `docker inspect` | `beat` |
| `collect` | read | what an audit or inventory reads | the collectors above | `reads` has `"collect"` |
| `datastore` | read | the application's database settings | `docker ps`, `docker inspect`, `mysql`, `mariadb`, `docker exec -i -e MYSQL_PWD` (only with `exec`) | `reads` has `"datastore"` |
| `tail` | read | one container log | `docker ps`, `docker inspect`, `docker info`, `docker logs` | `reads` has `"tail"` |
| `stop_container` | action | the container | `docker inspect`, `docker stop --time 30` | `actions` |
| `start_container` | action | the container | `docker inspect`, `docker start` | `actions` |
| `stop_project` | action | the project's containers | `docker inspect`, `docker compose -p` | `actions` |
| `start_project` | action | the project's containers | `docker inspect`, `docker compose -p` | `actions` |
| `rollback_container` | action | the saved rollback image | `docker inspect`, `docker image inspect`, `docker tag`, `docker compose -p` | `actions` |
| `isolate_container` | action | the container's networks | `docker inspect`, `docker network disconnect -f` | `actions` |
| `reconnect_container` | action | the saved network list | `docker network connect` | `actions` |
| `run_recipe` | action | the recipe in `config.json` | the recipe's own argv | `actions` and `recipes` |
| `deploy_commit` | action | the project's git checkout | `git --version`, `git -c core.fsmonitor= -c core.hooksPath=/dev/null` (as the owner) | `actions` |

The 1.x collectors still run inside the zipapp and read what they read in 1.9: the package databases
(`/var/lib/dpkg/status`, `/var/lib/rpm`) with `dpkg-query`, `rpm`, `apt-get` and `needs-restarting`; the docker socket
and compose files with `docker`; the firewall with `iptables`, `ip6tables`, `nft`, `ufw`, `fail2ban-client` and `ip`;
`/proc/net` with `ss`; the SSH server config and the `authorized_keys` files with `sshd` and `ssh-keygen`; the nginx
and Apache config and the Let's Encrypt certificates with `nginx` and `openssl`; the configured `logs` and
`journalctl`; for indicators `/etc/passwd`, the crontabs, `wtmp` and `btmp`, and Magento's `app/etc/env.php` with
`atq`, `crontab`, `last`, `lastb`, `mysql`, `mariadb` and `rpm -V`; lynis when it is installed; and the composer and
npm lock files under the project roots.

### Recipes

A recipe is a named argv list that an admin types into `config.json` on the server; the action `run_recipe` runs it.
Sentinel only names a recipe, it never sends an argv. The rules:

- `name` matches `^[a-z0-9][a-z0-9-]{0,39}$`; `label` is at most 80 characters;
- `project` is `""` (the server) or a project name;
- `argv` is 1 to 32 strings of at most 300 characters each, and `argv[0]` is an absolute path, `docker` or `systemctl`;
- `user` is `root` or an existing account; `timeout` is 10 to 1800 seconds.

A recipe runs in the poll unit's sandbox (`MemoryMax=256M`, `/usr` and `/etc` read-only). `recipes` prints suggestions
for the project types it finds: for `magento2` `cache-flush`, `maintenance-on` and `maintenance-off`; for `laravel`
`cache-clear`, `down` and `up`. `run_recipe` and `deploy_commit` are code execution for whoever controls Sentinel, so
they stay off until they are listed in `actions`.

### Data-store checks

The catalogue of checks and the `tail` read are described in `Reads and data-store checks (2.0)` below. Each check is
one read-only `SELECT` from the catalogue shipped with the probe, run with the application's own database account.

With `"datastore": {"exec": true}` the probe may run the database image's own `mysql` or `mariadb` client inside that
database container, and nothing else inside any container. The password goes in as `MYSQL_PWD` for at most 10 seconds
and is visible to root in `/proc/<pid>/environ` during that time. Without `exec` only a client on the host and a TCP
or socket connection are used. The client runs with `--batch` and without `--raw`, so a tab or a newline inside a value
arrives escaped and never forges a column (plan 05; the design still says `--raw`, the plan wins).

## Plain-user mode (1.4.0)

On a server without root access (oakdale) the probe runs as the site user: `sh install.sh --user` (as that user,
never as root) copies the release into `~/.sentinel-probe` (0700), asks for the probe key with echo off like the
root install (or `--token-stdin`), writes `config.json` (0600, owned by the user) and the marker file `layout`
(`user`), and adds two crontab lines that end in `# sentinel-probe`: `17 * * * *` collect and `*/5 * * * *` poll
plus the updater's tick, each under `nice -n 19 ionice -c3 timeout`. Other crontab lines stay byte for byte;
`sh ~/.sentinel-probe/install.sh --uninstall --user` removes only the marked lines and `~/.sentinel-probe`.
The probe is started with `--base ~/.sentinel-probe`; there it accepts a config only when it belongs to its own user
with mode 0600 in a 0700 directory, and it never acts: no actions, no ban, updates only when offered by hand,
whatever the config says. Signed updates go through the same updater, which writes only under the base, runs the
new release's selftest and starts the first collect itself (no systemd). Collectors only root can read report
`needs-root` (shown as "not available without root" in Sentinel, not as an error). The access logs (1.5) and the
image scan (1.6) will need root too.

## Signs of compromise (indicators, 1.4.0)

Off until switched on per server (Sentinel → server page → Collection; the probe reads the switches from
`config.json` key `indicators`: `enabled`, `send_samples`, `magento_db`, `expected_ports`). When on, every collect
adds `indicators.json` (schema 1, at most 1 MB, findings cut by severity with an `overflow` count): per area a status
(`ok`, `empty`, `denied`, `missing-tool`, `error`, `needs-root`, `off`), a scope (`all` or `own-user`) and the
parts that need root. Areas: `crontab`, `persistence` (dotfiles, `.ssh/authorized_keys` as fingerprints only,
user systemd units, autostart, atq), `system` (`/etc/ld.so.preload`, a second uid 0, systemd units, kernel modules),
`processes` (deleted executable, cwd in /tmp, interpreter one-liners, kernel-thread names, long high CPU),
`network` (`/proc/net/tcp` and `tcp6`: unexpected listeners; outbound to an unusual port is high, outbound to a known
port — 80, 443, 3306, 6379, 9200, 25, 587, 465, 53, 22, 5672 — is a low row for the page, one per remote host and
port per day, at most 50 per run), `webroot`, `tmp`, `logins`
(`last`: new source IPs) and `magento_db`. The home directory comes from the password database, never from `$HOME`;
tools (crontab, last, mysql, ssh-keygen) run by absolute path from the fixed PATH. One run stops after 120 seconds,
20000 files or 500 findings (reason "partial: budget reached, continues next run"); state lives in
`state/indicators/` (`known.json`, `files.json`, `samples-sent.json`; `known.json` and `samples-sent.json` are
written as `*.next` and become the memory only when Sentinel's answer to the upload says `"indicators": "stored"`). At most 2000 critical hashes per run, 1000 of
them kept for the web roots.

Sentinel side: `indicators.json` and `samples/` need a Sentinel that knows them (deploy Sentinel first: an older
receiver refuses the whole bundle with "member path not allowed"). Sentinel keeps only what its own switches allow,
whatever `config.json` says (indicators off: `indicators.json` is ignored; samples off: no sample is kept), keeps at
most 500 findings and raises at most 50 events per bundle (the rest as one summary event), raises one event when a
check turns to `error`, shows users limited to some projects only their projects' rows and the host-wide ones, and
removes samples after 30 days even when the server stopped uploading. A plain-user install refuses to run as root.

Web roots: `os.fwalk` below an fd of the root opened component by component without following symlinks, at most 40
levels deep (deeper is one `deep-directory` finding), a root that cannot be opened costs only itself; `.git`, `node_modules`, `pub/static/_cache` and Magento's
`var/{cache,page_cache,session,view_preprocessed,log,report,composer_home}` are skipped. A new PHP file is medium,
high under upload or writable folders (`pub/media`, `pub/static`, `media`, `uploads`, `var`, `tmp`), except in the
code Magento generates itself (`generated/`, `var/generation`, `var/di`: medium, still hashed and checked; a `vendor/`
or `generated/` subfolder of a public upload folder stays high); 20 or more new PHP files under `vendor/` or generated
code in one run (a deploy or a compile) become one low row instead (a file among them that matches a content rule
keeps its own medium row). Only files that can carry
code are remembered in `files.json` (PHP and similar, `.htaccess`, `.user.ini`, critical files, images in upload
folders); each is hashed once and again only when size, mtime or ctime changed (and weekly); the first 512 KB (64 KB in
upload folders) of new or changed files are matched against the webshell rules (linear regexes only, the deadline is
checked between rules), PHP under `pub/media`, `pub/static`, `pub/errors` and upload folders already at the baseline,
`vendor/` only when it changes after the baseline. `files.json` stays under 48 MB: files past that are checked every
run but never reported as new; an unreadable or oversized `files.json` is an area error (kept as `files.json.bad`; Sentinel raises a high event), and
the next run starts a new baseline. A run the budget stopped leaves a cursor and the next one continues there. The first run is the baseline (findings
marked `baseline`), per web root: a root that could not be opened, or was added later, has its own first run. Critical files (`index.php`, `pub/index.php`, `pub/get.php`, `pub/static.php`, `app/etc/*.php`)
are hash-only and sent in `critical` every run with the crontab, login and system files, so Sentinel diffs them
itself. Samples (`send_samples`): the first 64 KB of text files a high webshell rule flagged, each content once, at
most 20 per bundle (`samples/<sha256>`), only while the file still has the flagged sha256, never from config or key
files by name (`SAMPLE_DENY`), redacted line by line (private key blocks too). Magento database (`magento_db`): `app/etc/env.php` is parsed without PHP,
mysql gets a 0600 option file deleted in `finally` as `--defaults-file` (first argument, so no `/etc/mysql/my.cnf`
and no root's `~/.my.cnf`; HOME is an empty directory and `MYSQL_TEST_LOGIN_FILE=/dev/null`). The database must be
on this machine: a socket under `/run` or `/var/lib/mysql` owned by root or mysql (in directories no group or other
can write), or `localhost`, `127.0.0.1`, `::1` on a port that root or mysql listens on (read from `/proc/net/tcp*`:
any user can listen on a free port and collect the password); other hosts only when listed in `config.json` →
`indicators.db_hosts`; anything else is "database host not local". Then `SET SESSION TRANSACTION READ ONLY` and fixed SELECTs with
`LIMIT 2000`; a `<script src>` from a host outside the shared list in the probe is high, one row per host, and the
server's own allowed hosts (host page → Signs of compromise, owner or manager) are applied by Sentinel when it
ingests, so changing them needs no new config. Neither list holds a host anybody can upload to: the probe's list
has no `storage.googleapis.com`, `cdn.jsdelivr.net` or `unpkg.com` (allow them per server if a shop really uses
them), and Sentinel refuses shared suffixes such as `github.io`, `cloudfront.net` or `co.uk` (a full subdomain of
them is fine). Snippets are at most 200 characters with passwords and tokens masked; a probe running as a plain user
can be faked by that user, which Sentinel says on the page.

## Releases (signed)

A release is `sentinel-probe.py` + `manifest.json` (version, `seq`, sha256, size, changelog...) +
`manifest.sig`, an RSA-3072 PKCS#1 v1.5 SHA-256 signature made with Alix's key. `relsig.py` checks it
(stdlib only); the public key is `release-key.json` in this directory. The private key lives only on
Alix's laptop, `~/.ssh/sentinel/release-key.pem` (directory 0700, file 0600, passphrase), with a copy on
a USB stick; it never goes to Sentinel or to a server.

    python3 tools/probe_release.py keygen          # once: the key pair + probe/release-key.json (commit it)
    python3 tools/probe_release.py fingerprint     # id of probe/release-key.json and of the laptop key
    python3 tools/probe_release.py prepare 1.2.0   # anyone, no key: checks, tests, manifest, releases.txt commit
    python3 tools/probe_release.py sign 1.2.0      # Alix: summary, type the version, passphrase, probe/releases/<seq>/, tag

`prepare` wants a clean tree, `PROBE_VERSION` equal to the version, a version newer than the last line
of `releases.txt` and a `## <version>` section in `CHANGELOG.md` (it drafts one from `git log` the
first time and stops). `sign` rebuilds the probe and stops when it differs from the prepared manifest.
`sign` writes the signed release into `probe/releases/<seq>/` (`manifest.json`, `manifest.sig`,
`sentinel-probe.py`, the exact bytes the probe verifies); commit and push it with the tag. Releases reach
Sentinel only through git: the image carries `probe/releases/`, and Sentinel imports new ones at startup
and on `sync` (or `python -m sentinel probe-release import`), checking each with `relsig.py` and the
committed `release-key.json`. An invalid one is logged, shown on Admin → Probe releases and skipped; a
known seq with other bytes is refused and the stored release kept. There is no upload: the page only lists
releases, yanks one (owner, the version typed again + TOTP) and restores a yanked one (owner + TOTP;
also `python -m sentinel probe-release yank|restore <seq>`). A yank closes the open "Update now" requests
for that release at once; a restore offers it again to every server at once, while earlier canary
confirmations still count and servers that rolled it back stay blocked from it.

## Install (as root, on the server)

From the install screen in Sentinel (Servers → Add, 1.3+): the commands there download the bundle
`https://<sentinel>/probe/install-<seq>.tar` (the newest signed release, sentinel-probe-updater.py,
release-key.json, install.sh, the units; no key), write `config.json` with `"token": ""` and run
`sudo sh install.sh --python /usr/bin/python3 --collect-now`. The key is shown once, in its own box:
install.sh asks for it (`Probe key (not shown): `, echo off) or reads one line with
`--token-stdin`; it must look like `sp_…`, is never printed and goes only into the root 0600 config.
Read it without echo first, never with `echo` or on a command line (it would land in the shell history):

    cd "$SP" && { stty -echo; IFS= read -r K; stty echo; printf '%s\n' "$K" | sudo sh install.sh --python /usr/bin/python3 --collect-now --token-stdin; K=; }
install.sh prints `Signing key fingerprint: <fingerprint>`: it must be the one on the install screen.
It keeps a copy of itself in `/opt/sentinel-probe/install.sh` (0700) for `--uninstall`.

By hand: copy into one directory: the signed release `probe/releases/<seq>/` (`manifest.json`, `manifest.sig`,
`sentinel-probe.py`), `sentinel-probe-updater.py`, `release-key.json`, `install.sh`, the eight units
(flat or in `systemd/`) and `config.json`, then:

    sh install.sh --python /usr/bin/python3                       # meridian (Debian 12, systemd 252)
    sh install.sh --python /opt/sentinel-probe/python/bin/python3 --systemd-old   # birch (systemd 229)

On birch extract the standalone Python as root-owned (`tar --no-same-owner`, or
`chown -R root:root /opt/sentinel-probe/python`): root runs it.

What it does, printing every step:

- checks first (root, Python 3.9+, files present, the release signed by the `release-key.json` next to
  it (`sentinel-probe-updater.py verify`), that key equal to the installed one (else `--new-key`), its
  seq not lower than the installed one, the config valid the way the probe loads it); nothing changes
  when a check fails
- `/opt/sentinel-probe/` (0700 root): `release-key.json` 0644 (the only key the probe and the updater
  trust; written only here, never by an update), `sentinel-probe-updater.py` 0755,
  `releases/<seq>/sentinel-probe.py` 0755, `current -> releases/<seq>`, `config.json` 0600, `python3`
  symlink to `--python`, `state/` (with `release-seq`); a 1.1 install's flat `sentinel-probe.py` is
  removed, and a manual install ends any update on probation
- adds Sentinel's address to `protected_ips` when given as `SENTINEL_IP=<address>` in the environment
  (`sudo SENTINEL_IP=203.0.113.7 sh install.sh ...`); without it the list stays as Sentinel's install screen
  wrote it (set `SENTINEL_PROTECTED_IPS` on the Sentinel side)
- removes `config.json` from the copy directory (the token lives only in `/opt/sentinel-probe/`)
- the units in `/etc/systemd/system/`; with `--systemd-old` the drop-ins `memory.conf`
  (`MemoryLimit=256M`) and `ssl.conf` (`SSL_CERT_FILE`) for every service
- `systemctl daemon-reload`

It collects nothing unless `--collect-now` is given (then it runs
`systemctl start sentinel-probe-inventory.service` and fails loudly when the inventory did not reach
Sentinel). It never switches the timers or the `.path` on.

Running it again is safe: it refreshes the probe and the units and keeps the installed
`config.json` (a new one needs `--replace-config`, e.g. after `server rotate`).

## Dry run, first inventory, then the timers

    /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json collect --dry-run --out /tmp/sentinel-bundle
    systemctl start sentinel-probe-inventory.service && journalctl -u sentinel-probe-inventory.service -n 50
    systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path

## Logs (1.5)

The probe can send web server and ssh logs to Sentinel, where CrowdSec reads them and the alerts
land on this server's Threats page. Off until `config.json` has a `logs` block; Sentinel never
names a path. Find what exists here (prints, changes nothing):

    /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py logs --propose

Copy the block into `config.json` (keep it 0600, root's), then try one run and switch the timer on:

    systemctl start sentinel-probe-logs.service && journalctl -u sentinel-probe-logs.service -n 20
    systemctl enable --now sentinel-probe-logs.timer

Sources: `{"id": "nginx", "type": "nginx|apache2|syslog", "reader": "file", "path": "/var/log/nginx/*access.log"}`,
`"reader": "docker", "container": "nginx-proxy"` or `"reader": "journal", "unit": "ssh.service"`.
Paths only under `/var/log/` and `/var/lib/docker/containers/`. Every minute it reads at most
20 MB / 200,000 lines; the first run starts 24 hours back. Lines are masked (secrets in query
strings, Cookie and Authorization headers) before they leave the server. Waiting batches stay in
`state/logs-spool/` (at most 50 MB, the oldest dropped first). Sentinel sends back the daily budget
of this server; above twice that, the day stops and a gap is reported. A probe updated from 1.4
gets the new units only from `install.sh` (run it again). A plain-user install does not send logs.

## Reads and data-store checks (2.0)

Sentinel can ask the probe for three small reads, each switched on in `config.json` (off by default):

    "reads": ["tail", "datastore", "collect"],
    "datastore": {"exec": false, "projects": ["shop"]}

- `tail`: the last 100 to 1000 lines of one container's log, for the project's Logs tab. Lines are
  cleaned of escape codes and secrets on the server before they are sent.
- `collect`: "Collect now" on the host page asks for a fresh audit or inventory bundle.
- `datastore`: runs checks from the fixed list in `data/datastore_checks.json` against the project's
  MySQL/MariaDB or Redis, with the credentials of the project's own config file. Only the projects
  listed (or `"*"`) are opened. Each MySQL check runs in a read-only session with a time limit; Redis
  gets only read commands. Passwords never leave the server and are never put on a command line.
  Without a `mysql` or `mariadb` client on the host, `"exec": true` lets the probe run the database
  image's own client with `docker exec` (the password passes in the environment for at most 10 s).

While someone watches a Logs tab, Sentinel asks a root probe to poll again every 2 to 30 seconds for
up to 9 minutes. A plain-user probe polls from cron every 5 minutes: it answers `collect` within 5
minutes and refuses `tail` and `datastore`.

## Actions of the 2.0 probe

Next to the 1.x actions (`remove_key`, `ban_ip`, `unban_ip`, `restart_container`, `update_container`), a 2.0
probe runs nine more kinds. Each one needs its name in `actions` in `config.json`, an approved item from
Sentinel, and passes the same checks again on the server before anything runs.

- `stop_container`: `docker stop` of one container. Undo: `start_container`.
- `start_container`: `docker start` of one stopped container. Undo: `stop_container`.
- `stop_project`: `docker compose stop` of every compose project the project's containers belong to, as the
  owner of the compose files. Undo: `start_project`.
- `start_project`: `docker compose start` of the same. Undo: `stop_project`.
- `rollback_container`: tags the image saved before the last `update_container` back to the service's image and
  recreates the service (`docker compose up -d --no-deps`). The probe keeps the last 3 images per container as
  `sentinel-rollback/...` tags (`state/rollback.json`). Undo: `update_container`.
- `isolate_container`: disconnects the container from every network and writes them to `state/isolated.json`.
  Undo: `reconnect_container`.
- `reconnect_container`: connects it back to the recorded networks, with their aliases. Undo: `isolate_container`.
- `run_recipe`: runs one recipe of `config.json` (below). Undo: none.
- `deploy_commit`: fast-forwards the project's git checkout to a commit of `origin` (`git fetch`, then
  `git merge --ff-only`), as the checkout's owner, never as root; refused when the checkout has local changes, is
  on a detached HEAD, or the commit is not on `origin/<branch>`. Then runs the named recipe, if any. Needs git
  2.15 or newer. Undo: deploy the previous commit.

After a start, a rollback, a reconnect, a recipe or a deploy, the probe checks up to 5 sites of the project
again; when a site that answered before does not answer any more, the action is reported as failed (nothing is
reverted).

`run_recipe` and `deploy_commit` run code on this server for whoever controls Sentinel. They stay off until you list them in `actions` in `config.json`.

Recipes are written by you in `config.json`; Sentinel only names them and never sees their commands:

    "recipes": [
      {"name": "cache-flush", "label": "Magento cache flush", "project": "shop",
       "argv": ["docker", "exec", "shop-php", "php", "bin/magento", "cache:flush"],
       "user": "root", "timeout": 120}
    ]

`name` is lower case letters, digits and `-` (at most 40); `argv` is 1 to 32 strings and starts with an
absolute path, `docker` or `systemctl` (no shell); `user` (default `root`) must exist; `timeout` is 10 to 1800
seconds (default 300); `project` (default empty = the host) must match the project the recipe is run for. At
most 32 recipes; a refused row is listed in the probe's config problems and never runs.
`sentinel-probe recipes` prints suggestions for the projects found on this server.

`protected_containers` is a list of glob patterns (`"sentinel-*"`, `"db?"`); a matching container, or a project
holding one, is refused by every 2.0 action:

    "protected_containers": ["sentinel-*", "proxy-*"]

Sentinel sees the recipe names, labels and projects and the protected patterns in `meta/probe.json`.

## Updates

Every poll (1 min) Sentinel may offer a release in the `X-Probe-Release: <seq>; kind=<manual|auto>`
header: "Update now" on the server page (owner + TOTP). Auto-update is built but off
(`SENTINEL_PROBE_AUTO_UPDATE=1` turns it on later: a release 24 h after it was confirmed on the
canary server `SENTINEL_PROBE_CANARY`, redwood-staging; never one rolled back anywhere); while it is
off Sentinel writes `manual` into new configs. `config.json` `updates` decides what this server takes: `off`, `manual` (default)
or `auto`. The probe downloads the three files, checks the signature with `/opt/sentinel-probe/release-key.json`,
the seq (newer than `state/release-seq`, not in `state/bad-seq`), `min_from_seq`, `min_python` and
`needs_reinstall`, and hands it over in `state/update/`. `sentinel-probe-updater.py` (started by
`sentinel-probe-update.path`) checks all of it again, runs `sentinel-probe.py selftest` from the new
release, writes `state/pending.json`, swaps `current` and starts one collect. The new release must poll
and upload within 1 hour, else the updater (every 5 min from `sentinel-probe-update.timer`) swaps back
and never takes that seq again. Only the current and the previous release stay in `releases/`.

`min_from_seq` (default 1): a probe installed before signed releases has no seq (0) and is never
offered an update; it needs one manual reinstall from a signed release. A release with a higher
`min_from_seq` or `needs_reinstall` is installed by hand the same way.

    /opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py status

## New key (set-token, 1.3+)

"Generate new key" on the server page shows the key once; on the server:

    sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py set-token

It asks for the key with echo off, checks it with Sentinel (`/api/probe/v1/hello`) and only then
writes it into `config.json` (0600, atomically); when Sentinel refuses it the old config stays
(`Sentinel did not accept the key`, exit 1). Probes older than 1.3 get a new `config.json` and
`install.sh --replace-config` instead.

## Pause, decommission (1.3+)

The poll (every minute with actions, else once an hour) may carry `X-Probe-Command: pause` or
`decommission`; the body stays `{"items": [...]}` and holds no items then.

- pause (owner or the server's manager, TOTP): the probe writes `state/paused`, collects nothing,
  uploads nothing, runs no actions and polls once an hour; when the command is gone it removes the
  marker and goes on. Sentinel still accepts an upload sent before the probe saw the pause.
- decommission (owner only, TOTP and the server name typed): the probe runs `uninstall-ban`, writes
  `/opt/sentinel-probe/DECOMMISSIONED.txt` with the removal commands, reports
  `POST /api/probe/v1/decommissioned` (ban removed or not), blanks the key in `config.json` and
  disables its timers (`systemctl mask --runtime --now` when disable fails). It deletes no files: the
  rest is `sh /opt/sentinel-probe/install.sh --uninstall`. Every subcommand except `uninstall-ban`
  then prints `decommissioned` and exits 0. Sentinel archives the server (read-only) and mails the
  owner; a probe that never answers can be archived by hand 2 h after the request (or after 7 days
  without contact). A probe that takes no commands (1.2) can be archived at once, with a tick: it
  stays installed with its ban rules until `install.sh --uninstall` runs on the server. Installing again on that host needs the new `config.json` from Sentinel next to
  install.sh: it replaces the old config, removes `DECOMMISSIONED.txt` and unmasks the timers.

## Lynis (optional)

`"lynis": "/opt/lynis"` (the directory or the binary, an absolute path) makes the audit run Lynis as
root, only when every component of that path (not resolved: no symlink anywhere) is root's and not
group/other-writable, and for a directory the whole tree (include/, plugins/, db/; at most 5000 entries)
too; without it the capability report lists "Lynis is not configured".

## nginx ban (meridian)

The probe writes its deny list to `/opt/sentinel-probe/state/nginx-deny.conf`; nginx reads it
through one include file that the installer does not create (done by hand when the nginx ban is
switched on, Task 13):

    echo 'include /opt/sentinel-probe/state/nginx-deny.conf;' > /etc/nginx/conf.d/sentinel-deny.conf
    nginx -t && nginx -s reload

`install.sh --uninstall` removes it again. With `ban: nginx-proxy` (the nginx-proxy container),
`uninstall-ban` empties the geo map under `proxy_conf` and reloads nginx in `proxy_container`; when the
reload fails the previous map is put back.

## Uninstall

    sh install.sh --uninstall                              # or /opt/sentinel-probe/install.sh (1.3+)

(from the copy in `/opt/sentinel-probe/` it re-runs itself from a temporary copy, since it removes that
directory) does the steps below. When `uninstall-ban` fails or cannot run (a damaged install) it prints the
manual commands for the ban rules and stops before removing anything; `--force` goes on anyway.
If `nginx -t` fails without the include, the include is put back and it stops. By hand:

    systemctl disable --now sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path
    /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py uninstall-ban
    rm -rf /opt/sentinel-probe /etc/systemd/system/sentinel-probe*
    rm -f /etc/nginx/conf.d/sentinel-deny.conf && nginx -t && nginx -s reload    # meridian
    systemctl daemon-reload

Ban rules by hand, if `uninstall-ban` cannot run (birch, for `iptables` and `ip6tables`):
`iptables -D INPUT -j SENTINEL-BAN; iptables -D DOCKER-USER -j SENTINEL-BAN; iptables -F SENTINEL-BAN; iptables -X SENTINEL-BAN`.

On birch `rm -rf /opt/sentinel-probe` also removes the standalone Python in
`/opt/sentinel-probe/python`.
