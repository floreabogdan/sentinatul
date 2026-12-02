# Servers recon for the Sentinel probe

Read-only check, 2026-11-24 (`/tmp/recon/recon.sh`: id, OS, Python, tools, Docker, sudo -n, panel, cron/timers,
project dirs, lockfiles, Magento version, HTTPS to sentinel.preview.example, listening ports). Nothing was written
on the servers. Credentials stay in `~/.config/servers/` (never in this repo).

## Result per server

| Name | OS | Python | Docker for us | sudo | Schedule we can use | Projects | Stack | → sentinel |
|---|---|---|---|---|---|---|---|---|
| redwood-staging (central) | Debian 12 | 3.11 | yes (docker group) | yes (Alix) | systemd timer | `/var/www/docker/*` (m2docker) | all in Docker + nginx-proxy | itself |
| meridian | Debian 12 | 3.11 | **no** (socket root:docker, user `alix` not in group) | password needed; **root can be requested** (Alix) | crontab (empty) | `/var/www/*`, ~25 dirs, **owned by different Linux users** (marco, adrian, rosa, …) | Docker present + host nginx (25 vhosts) | 200 |
| tallpine_prod_staging | Ubuntu 24.04 | 3.12 | **no Docker** | password needed | crontab (Magento cron there) | `~/production`, `~/staging` (Magento 2.4.7-p9) | host nginx, PHP, MySQL, ES, Redis | 200 |
| oakdale_prod | Ubuntu 24.04 | 3.12 | **no Docker** | only nginx reload/test | crontab (Magento + ERP jobs) | `~/www` (Magento 2.4.8-p4) | host nginx, PHP 8.3, MariaDB, ES, Redis | 200 |
| juniper_prod | Ubuntu 24.04 | 3.12 | **no Docker** | root | crontab / systemd | `/var/www/juniper` (Mage-OS 3.6.0) | host nginx 1.30, PHP 8.3, MariaDB, ES, Redis, RabbitMQ | 200 |
| redwood_docker_birch (port 35722) | **Ubuntu 16.04** (EOL, kernel 4.4) | **3.5** (too old for f-strings) | Docker present, user not in group | group sudo, `sudo su` with password | crontab (empty) | none in home; everything in Docker (not visible without the group) | Docker | 200 |
| fernhill_prod (port 8888) | AlmaLinux 9.9, **cPanel + CloudLinux + Imunify360** | 3.9 | `docker` is a podman shim, unusable | no | crontab (Magento cron, ecomscan) | `~/public_html` (Mage-OS 3.6.0) | Apache (cPanel), PHP 8.3 (ea-php83), MySQL, ES, Redis | 200 |
| fernhill_staging (port 8888, user `stagingshopfern`) | same host as fernhill_prod | 3.9 | podman shim, unusable | no | crontab | `~/public_html` (Mage-OS 3.6.0) | same as prod | 200 |
| maplewood_prod (44.55.66.77:8888, user `maplewood`) | AlmaLinux 9.9, cPanel (same hoster as fernhill) | 3.9 | podman shim, unusable | no (root key/password not given) | crontab (Magento cron) | `~/public_html` (**Magento 2.2.2**, end of life since 2019) | cPanel Apache, PHP 8.3 cron binary, MySQL, RabbitMQ | 200 |
| tidewater | ? | ? | ? | ? | ? | ? | WHM/cPanel | **timeout**: tidewater.example is behind Cloudflare, need the origin IP (WHM shows it) |
| silverline-* | later (separate VPN) | | | sudo | | | similar to redwood-staging | |

## Display names (Alix, 2026-11-25)

Sentinel shows a server as "display name · alias" (servers-admin branch). The migration sets
`alias` = the current name (empty name → slug) and leaves `name` as it is; Alix sets the display names below
on each server page after the deploy (Admin › Servers › server › Identity). The slug never changes.

| Alias (today's name) | Display name |
|---|---|
| redwood-staging | aspen-preview-example |
| meridian | elmwood |
| birch | Redwood Birch |
| tallpine_prod_staging | tallpine.example |
| juniper_prod | juniper |
| fernhill_prod | shopfernhill.example |
| fernhill_staging | staging.shopfernhill.example |
| maplewood_prod | maplewood.example |
| oakdale_prod | oakdale.example |
| tidewater | tidewater.example |
| silverline-stg (later) | stg-shop.silverline.example |
| silverline-prod (later) | shop.silverline.example |

Only redwood-staging, meridian and birch are in Sentinel today; the others get their display name when they are
added (Add a server: Display name + Alias).

## Probe per server (planned 2026-11-24; meridian and birch installed the same day)

Probe variants (same data format, Sentinel reads them the same way):
**Lite** = `sh` + `curl`, plain user + crontab · **Docker** = Lite + containers/images (needs docker group or sudo) ·
**Full** = Python ≥ 3.9 as root, Lite + Docker + host audit (SSH keys, logins, sudo, sshd, firewall, updates).
"Blind spots" = what Sentinel cannot see on that server at that level; "To go up" = what would unlock the next one.

| Server | Probe | Probe version installed | Blind spots | To go up |
|---|---|---|---|---|
| redwood-staging | own collectors (sentinel-collect + sentinel-audit + CrowdSec) | n/a | none | — |
| fernhill_staging | Lite (**first test**, proposed) | — | SSH keys/logins, firewall, other cPanel accounts, Apache config | root/WHM (not expected: hoster's server) |
| fernhill_prod | Lite | — | same as staging | same |
| maplewood_prod | Lite | — | same as fernhill | root credentials (root accepts password login) |
| tallpine | Lite | — | SSH keys/logins, sshd, firewall, nginx config details | sudo (client server, not expected) |
| oakdale_prod | Lite | — | same; **server compromised**, its data cannot be trusted | sudo |
| tidewater | Lite (probably) | — | not checked yet: need the origin IP | — |
| birch | **Full** as root, with a standalone Python 3.12 in `/opt/sentinel-probe/python` (system Python 3.5 untouched; Docker 20.10.7, glibc 2.23) | **1.0.0**, 2026-11-24 (details below) | no `update_container` (only docker-compose 1.8.0); the OS itself is EOL (Ubuntu 16.04) | Compose v2 for updates |
| meridian | **Full** (root via sudo, verified 2026-11-24; Python 3.11) | **1.0.0**, 2026-11-24 (details below) | `update_container` refused for some projects (see below) | fix compose dir ownership |
| juniper_prod | Full (root, no Docker on the host) | — | none expected | — |
| silverline-* | Full (sudo, like redwood-staging) | — | not checked (separate VPN) | — |

Once Sentinel has servers, this table moves into Sentinel: each server page shows the probe variant and version it
last reported, its blind spots, and an admin note.

### Installed: meridian and birch (2026-11-24)

Both: probe 1.0.0, `sentinel-probe.py` sha256 `1369391dacf79ca9df2bff295bc255182cfe07ba3d596828a6f9077049d90588`,
files in `/opt/sentinel-probe` (root 0700, `config.json` 0600), timers on (collect hourly, poll every minute),
first inventory through `sentinel-probe-inventory.service`.

| | meridian | birch |
|---|---|---|
| Python | `/usr/bin/python3` (3.11) | standalone 3.12.16 in `/opt/sentinel-probe/python` (python-build-standalone 20261123, tarball sha256 `386028a53cceb3be3c1ef8d8828f707d7d3aab67631049f9806e0fb3665a40c8`); system 3.5 untouched |
| systemd | 252 | 229 → `install.sh --systemd-old` (drop-ins `MemoryLimit=256M` + `SSL_CERT_FILE`); "Unknown lvalue MemoryMax/ReadWritePaths" warnings are expected |
| Ban method | `nginx`: `/etc/nginx/conf.d/sentinel-deny.conf` → `include /opt/sentinel-probe/state/nginx-deny.conf` | `firewall`: iptables 1.6.0 (legacy); chain `SENTINEL-BAN` is created only at the first ban, with jumps in `INPUT` + `DOCKER-USER`. fail2ban (`f2b-sshd`) present, ufw inactive |
| Allowed actions | remove_key, ban_ip, unban_ip, restart_container, update_container | remove_key, ban_ip, unban_ip, restart_container |
| Projects | roots `/var/www` (+ compose dirs found under `/home/rosa`, `/home/colin`); 35 projects | no roots; compose working dirs: nginx-proxy `/storage2/laravel/nginx-proxy`, gtm-ss-tracking `/home/john/gtm-ss-tracking`, uvdesk `/home/birch/uvdesk` |
| First inventory | 127 scans, 11620 findings, bundle ~16 MB | 11 scans, 650 findings, bundle ~3.4 MB |

meridian notes:
- 8 nginx `location` blocks have their own `deny all;`. Those locations ignore the http-level deny list; harmless,
  they already deny everyone.
- `update_container` is refused for projects whose compose dir chain is owned by a user outside the `docker` group,
  and for root-owned projects under `/var/www` (e.g. corporate, compose file mode 777).

## What this means for the probe

- **Most servers have no Docker** (tallpine, oakdale, juniper: classic nginx + PHP-FPM + MySQL on the host, two of them
  on the same `*.webhost.example` hosting layout). The probe cannot rely on Docker or on a Trivy container; inventory must
  also cover host services (nginx, PHP, MySQL/MariaDB, Elasticsearch/OpenSearch, Redis, RabbitMQ versions) and
  projects found by path, lockfile, nginx vhost and crontab.
- **Python versions differ: 3.5 (birch, Ubuntu 16.04), 3.9 (fernhill, AlmaLinux), 3.11, 3.12.** `sh` + `curl`
  exist everywhere. A Python probe would have to stay 3.5-compatible; a POSIX shell probe has no such issue.
- **Package managers differ:** dpkg (Debian/Ubuntu) and rpm (AlmaLinux/cPanel); both databases are world-readable.
- **No root on most of them.** Read-only things we can see without root: OS packages (dpkg status is world-readable),
  lockfiles of our projects, `ss -tln` without process names, nginx vhost names, own crontab. Not visible: other users'
  homes, `authorized_keys` of others, sshd -T, firewall, docker without the group.
- **Every server reached reaches HTTPS out to sentinel.preview.example** → push works.
- **Scheduling:** user crontab works on every server checked (cPanel included).
- **Docker visible only with the group/root:** birch and meridian run Docker, but our users cannot read it yet.
- redwood_internal (Arch, Wazuh/Zabbix) was dropped by Alix on 2026-11-24.
- **Ownership hint on meridian:** projects belong to different Linux users; the probe can report the owner of each project
  dir as a hint, the admin still decides in Sentinel.

## Side observations (not acted on)

- Publicly listening: juniper `4369` (Erlang epmd, RabbitMQ), tallpine `33060` (MySQL X) and `4949` (munin),
  oakdale `4949` (munin) and `5666` (NRPE), **birch `6379` (Redis) and `3306`/`33060` (MySQL) on 0.0.0.0**,
  fernhill `3306` on 0.0.0.0 (cPanel, maybe CSF-filtered), maplewood `5672`/`25672`/`4369` (RabbitMQ) and `3306`,
  root on maplewood accepts password login, meridian `15672`/`5672` (RabbitMQ management/AMQP) and many 18xxx ports.
  Could be firewalled upstream; worth checking from outside.
- tallpine and oakdale: `/opt/password.file` world-readable (41 bytes, not opened), phpMyAdmin at `/var/www/html/db`.
