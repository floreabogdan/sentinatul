# Sentinel

Free, self-hosted security view for the Redwood staging server (redwood-staging, 11.22.33.44).
- Phase 1: **which known vulnerabilities (CVE) affect us, and which to fix first.**
- Phase 2: **who can get in** (SSH keys and their last use, logins, sudo) and **host hygiene** (ports, firewall, updates, certificates, Lynis).
- Phase 3: **who is attacking** (CrowdSec on the nginx-proxy access logs and sshd, with Magento scenarios). Detection only, nothing is blocked.

```
host                                           container "sentinel" (behind nginx-proxy)
collector/sentinel-collect.py (04:30, dev)     python -m sentinel serve
  Trivy (docker aquasec/trivy) scans:            login: password (argon2) + TOTP 2FA
   - host Debian packages (dpkg) + kernel (OSV)  pages: overview, map, areas, vulnerabilities,
   - every running image                                inventory, threats, access, host, users, audit
   - every lockfile in /var/www/{docker,utils}  python -m sentinel sync
  -> data/inbox/<UTC time>/*.json                 import -> SQLite, enrich (CISA KEV + EPSS),
                                                  mail new P1/P2 via SMTP2GO
collector/sentinel-audit.py (hourly, root,     watcher thread (every 60 s):
  read-only) -> data/host/audit.json              diff the audit -> events (new key, root login, new port…)
                                                  poll CrowdSec LAPI -> alerts -> events
container "sentinel-crowdsec" (no bouncer)        mail high/medium events (throttled)
  reads journald (sshd) + docker logs of
  proxy-nginx-proxy; LAPI on the internal network
```

## Priority

| | Rule | Meaning |
|---|---|---|
| P1 | in CISA KEV, or CRITICAL and EPSS ≥ 10% | exploited in the wild / very likely; fix now |
| P2 | CRITICAL with a fix, or CRITICAL/HIGH and EPSS ≥ 5%, or CRITICAL/HIGH with a fix and a public exploit (Metasploit, Nuclei, Exploit-DB) | fix this week |
| P3 | other CRITICAL/HIGH | plan |
| P4 | the rest | ignore unless convenient |

KEV: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> · EPSS (probability of exploitation in the next 30 days): <https://www.first.org/epss/>.
Severity alone is a poor guide: a LOW Debian rating can still be in KEV (see the openssh case).

## Local development

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
export SENTINEL_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))') SENTINEL_COOKIE_SECURE=0
.venv/bin/python -m sentinel import data/inbox/<run>   # or copy a run from the server
.venv/bin/python -m sentinel enrich
.venv/bin/python -m sentinel adduser alix --role admin
.venv/bin/python -m sentinel serve                       # http://127.0.0.1:8090, 2FA set up at first login
.venv/bin/python -m pytest -q
```

## Deploy on redwood-staging

```sh
# as dev
git clone <repo> /var/www/utils/sentinel && cd /var/www/utils/sentinel
cp .env.example .env && chmod 600 .env          # fill SENTINEL_SECRET_KEY, SMTP_PASSWORD
mkdir -p data/inbox
docker compose up -d --build
docker compose exec app python -m sentinel adduser alix --role admin

# nightly scan (04:30) as dev, no root at run time
sudo cp deploy/sentinel-scan.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-scan.timer
sudo systemctl start sentinel-scan.service      # first run, ~5 min
```

DNS (Cloudflare, DNS only): `sentinel.preview.example A 11.22.33.44`; SMTP2GO sender domain `sentinel.preview.example` verified.

Mail limits (UTC; 0 = no limit; at a limit, event mails without a critical event wait and the owner is told once a day;
critical event mails are never held):
- `SENTINEL_MAIL_DAY_MAX` (30): event mails and reminders a day before event mails wait. Digests, monthly reports
  and owner notices do not count here.
- `SENTINEL_MAIL_MONTH_MAX` (900): every mail counts. Digests and monthly reports wait at 85% of it (765), so event
  mails keep the last 15%; event mails wait at 100% (SMTP2GO free plan: 1,000 a month).
- The limit is checked once per batch, so a batch that starts just under it can pass it by its recipients minus one.

Outside services (both on by default; set the variable to `off` on a host with no internet access):
- `SENTINEL_PWNED` (on): a new password is checked against the Pwned Passwords list (`api.pwnedpasswords.com`).
  Only the first 5 characters of its SHA-1 are sent. A password found there is refused on the invitation /
  access-reset form; `adduser` and `passwd` print a warning and continue. When the service does not answer within
  3 seconds the password is accepted.
- `SENTINEL_CT` (on): once a day, after 03:00 UTC, Sentinel asks `crt.sh` which certificates exist for every site.
  The first answer for a site is its baseline. Later, a certificate from an issuer never seen for that site raises
  a medium event (`ct_new_issuer`). One request per site, 5 seconds apart; three failures in a row end the round
  and the next day continues after them. The site page shows the list under "Certificates issued".
- `SENTINEL_CLOUDFLARE` (on): the Cloudflare integration (zones, DNS, edge traffic, edge blocks) in the watcher; `off` stops it, the pages stay.
- `SENTINEL_SECRETS_KEY` (no default, at least 32 characters): seals the Cloudflare tokens in the database; generate with `python -c 'import secrets; print(secrets.token_hex(32))'`; keep a copy in the password manager (losing it loses the stored tokens).
- Cloudflare (accounts, edge events, webhooks, blocks at Cloudflare): see `docs/runbooks/cloudflare.md`. Raw Cloudflare
  events are kept 30 days, hourly counts 400 days.

### Updates (pipeline or by hand)

`deploy/deploy.sh` (as dev) = git pull --ff-only → `docker compose build app` (a failed build stops
here, the old app keeps running) → stop app → `data/sentinel.db.pre-deploy-<UTC>` (last 5 kept) →
migration (`python -m sentinel server list`) → up → wait healthy (3 min) → `/login` 200. On failure it
prints the app log and the rollback commands (DB backup, previous commit, image `redwood/sentinel:previous`).
`--no-pull` redeploys the checked-out commit. One deploy at a time (`data/.deploy.lock`).

CI/CD: not included; run the tests with `python -m pytest` and deploy with `deploy/deploy.sh`.
Collector/audit changes still need the root install lines below; `deploy/deploy.sh` only deploys the app.

### Phase 2: host audit (root timer, read-only)

```sh
# as dev
mkdir -p /var/www/utils/sentinel/data/host
# root (Alix): root-owned copy of the script, so the app user cannot change what root runs.
# Repeat the install line after every change of collector/sentinel-audit.py.
sudo install -o root -g root -m 0755 collector/sentinel-audit.py /usr/local/sbin/sentinel-audit
sudo cp deploy/sentinel-audit.{service,timer,path} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-audit.timer sentinel-audit.path
sudo systemctl start sentinel-audit.service     # first audit = baseline, no events mailed
# optional, weekly hardening index on the Host page:
sudo git clone --depth 1 https://github.com/CISOfy/lynis /opt/lynis && sudo chown -R root:root /opt/lynis
```

SSH key notes and removals (Access page): admins write a note per key (whose it is, what it is for;
everyone sees it) and can remove a key. The app only drops a request in `data/host/requests/`;
`sentinel-audit.path` starts the root audit, which removes that key from the user's `authorized_keys`
(backup in `/var/lib/sentinel-audit/key-backups/`) and writes the result to `data/host/results/`.
The app can only take keys away, never add one. Restore: `sudo cp /var/lib/sentinel-audit/key-backups/<file> ~<user>/.ssh/authorized_keys`.

Expected public ports come from `SENTINEL_EXPECTED_PORTS` (default `80,443,52723`); anything else is flagged.

### Phase 3: CrowdSec

```sh
# as dev
docker compose up -d crowdsec
docker compose exec crowdsec cscli machines add sentinel --password '<random>' -f /dev/null
# .env: CROWDSEC_URL=http://sentinel-crowdsec:8080  CROWDSEC_PASSWORD=<random>
docker compose up -d app
```

Custom rules in `crowdsec/` (Magento admin / API-token brute force, secret probing, card testing; whitelist of our
own IPs). Cloudflare-proxied sites log Cloudflare IPs until nginx-proxy trusts `CF-Connecting-IP`
(see NEXT.md); DNS-only sites show the real attacker.

Logs of other servers (probe 1.5, `sentinel-probe.py logs`): the app stores them in `data/remote-logs/<slug>/<type>/`
(30 days, 100 GB at most, gzip archives after a day) and CrowdSec reads them through `crowdsec/acquis.d/remote-*.yaml`.
The parser `crowdsec/parsers/sentinel-server.yaml` tags each event with its server, so an alert lands on the server
its lines came from. Create the folder as dev before the first `up` (`mkdir -p data/remote-logs`), else Docker
creates it owned by root and the app cannot write there. Check one file with
`docker compose exec crowdsec cscli explain --file /remote-logs/<slug>/nginx/<file> --type nginx`.

### Phase 4: local AI (llama.cpp, CPU)

```sh
# as dev: the model (17.7 GB) goes to data/models (already there on redwood-staging)
#   https://huggingface.co/unsloth/Qwen3.6-35B-A3B-GGUF  Qwen3.6-35B-A3B-UD-IQ4_XS.gguf
# .env: COMPOSE_PROFILES=ai  SENTINEL_AI_URL=http://sentinel-llm:8080  (SENTINEL_AI_LANG=Romanian: every AI text except the monthly client report, always English)
# SENTINEL_AI_URL_SMALL    URL of the small model; empty = the small kinds use SENTINEL_AI_URL
# SENTINEL_AI_MODEL_SMALL  gguf file of the small model in data/models; only after the benchmark, docs/ai-models.md
docker compose up -d --build
```

Service `llm` (container `sentinel-llm`) only sits on the internal network: no internet, no published port,
read-only, 7 CPUs / 22 GB max. i5-13500: ~12 tokens/s, one text takes 1–3 minutes, one at a time.

Small model: see docs/ai-models.md for the benchmark and the current choice. Without `SENTINEL_AI_URL_SMALL`
every AI text uses the big model.
It writes: "What it means for us" on a vulnerability, fixes for the open Host checks, a review of an attacking IP
(Threats → click an IP) and a 2–3 sentence summary on top of the digest mail. Texts are written ahead, without a click:
every minute a planner keeps up to 4 texts queued (host checks, attacker IPs of the last 2 days — high, medium,
then low —, then P1 and P2 vulnerabilities) and rewrites a text when its data changed (threats after 6 h, CVEs
after 24 h, host after 1 h). Opening a page whose text is missing puts it first in the queue; the page fills in
by itself. Project summaries and package-update notes are written only when someone clicks; every user who
can see the project or package may click. Users who are not admins may queue at most 5 texts per hour
(`ai.QUOTA_LIMIT`; a text already written or waiting costs nothing). Only IPs with a medium/high alert become a block proposal; for scanners the AI only suggests it. Everything the model reads goes inside `<data>` and is treated as data;
its answer is escaped before it is shown. The model can only *propose* blocking the IP it reviewed.

### Phase 5: actions with approval

Thirteen actions exist: block an IP on every site, unblock it, restart or update a container (also run by the root agent), and with a 2.0 probe: stop, start, roll back, isolate and reconnect a container, stop and start a project, run a recipe from the probe's config.json, deploy a commit.
(An update is `build --pull` or `pull`, then `up -d --no-deps` of that compose service.) An admin (or the AI, for a block)
proposes one; an admin approves it on the action page with a **fresh authenticator code**; the app writes the request
to `data/host/requests`; the root agent (`sentinel-audit`, started by `sentinel-audit.path`) validates it again
and runs it; the result shows on the page and as an event mail. Proposals expire after `SENTINEL_ACTION_HOURS` (24).

IP blocks: `sentinel-audit` writes `nginxProxy/conf/sentinel-blocklist.conf` (an nginx `geo` map, http level, so the
real IP from `realip.conf` is used), runs `nginx -t` (puts the old file back if it fails) and reloads nginx-proxy.
Never blocked: private/special addresses, ranges wider than /24, `--protect` (VPN Redwood, the server) and every
`set_real_ip_from` range (Cloudflare). Expired blocks are dropped by the hourly run. One-time setup so nginx-proxy
uses the map in every server block:

```sh
# root (Alix), after the new sentinel-audit is installed and has run once (creates sentinel-blocklist.conf):
sudo install -o root -g root -m 0755 collector/sentinel-audit.py /usr/local/sbin/sentinel-audit
sudo cp deploy/sentinel-audit.{service,path} /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl start sentinel-audit.service
cp deploy/nginx-proxy-vhost-default /var/www/utils/nginxProxy/vhost/default    # as dev (dir is dev:redwood)
docker restart proxy-nginx-proxy     # docker-gen regenerates default.conf with the include
```

### Intel and traffic (probe 2.0)

- **What it reads:** the `nginx` and `apache2` access logs the probes ship under `remote-logs/`, plus four feeds:
  Sansec research, Sansec malware, URLhaus and ThreatFox.
- **abuse.ch key (optional):** set `SENTINEL_ABUSECH_KEY` (a free key from auth.abuse.ch) in the environment of the
  app. Without it the URLhaus and ThreatFox feeds are skipped and `/admin/intel#feeds` says so. Never put the key in a
  file of this repo.
- **Nightly, after `sync`:** the steps `bodies` (Sansec article texts), `nuclei` (template paths), `match` (articles
  against the inventory), `templates` (fleet path templates), `ai` (article summaries) and `pathlabel` (labels for
  unknown paths).
- **Review loop:** the owner approves patterns and indicators on `/admin/intel`; an approval raises `dict_version`,
  and the probes fetch `/api/probe/v1/dict` on their next poll. An approval also starts a back-scan of the last 30
  days of stored logs, at most 2 GiB read.
- **Quality:** on `/admin/intel/quality` the owner marks 100+ rows of each sample after two review rounds; the
  classifier is built only if the gate opens there.
- **Detection only:** nothing here blocks an address.

### Microsoft Teams alerts

- **Off until you add a link:** the owner adds a Teams link on `/admin/teams` (Admin → System → Teams alerts). The
  link comes from a Teams workflow made from the template "Send webhook alerts to a channel"; every step is in
  `docs/runbooks/teams-notifications.md`.
- **What goes:** new critical and high alerts (or medium too) of the servers and projects the link has, and, if
  ticked, actions that wait for approval (only to a link that has the whole server). The card's button opens
  Sentinel; nothing is approved from Teams.
- **When:** in the watcher round, after the mails. At most 10 cards to one link per round, then one "more" card. A
  `429` or no answer stops that link for the round; after 5 failed posts in a row the owner gets one mail.
- **The link is a secret:** pages show its host and last 4 characters, the audit log names it `#<id> <name>`, and
  adding, changing, testing or deleting it needs a fresh 2FA code.

## Multi-server

Other servers run a probe (`probe/`, as root) that uploads an hourly audit and a nightly inventory to Sentinel and
polls every minute for approved actions. Switch server in the UI; the Servers page shows each probe's version and
allowed actions. Install, dry run and uninstall in detail: [probe/README.md](probe/README.md). Per-server state:
[docs/servers-recon.md](docs/servers-recon.md).

Add a server (as dev on redwood-staging). The probe `config.json` holds the token: `add` and `rotate` write it to a
new file of its own, mode 600 in `data/probe-configs/` (700), and print only that file's path
(`/data/probe-configs/…` in the container = `data/probe-configs/…` on the host). Copy it where the install needs it,
then delete it (Sentinel deletes it after 24 h anyway); never paste it on a command line (`--stdout` prints the config instead, for a pipe you control):

```sh
docker compose exec -T app python -m sentinel server add <slug> --name <name> --address <IP> --ssh-port <port> \
  --variant full --roots /var/www --ban nginx|firewall|nginx-proxy|none \
  --actions remove_key,ban_ip,unban_ip,restart_container,update_container    # → path of the 600 config file
  # 2.0 probe: stop_container,start_container,stop_project,start_project,rollback_container,isolate_container,reconnect_container; run_recipe and deploy_commit only by editing config.json on the server
docker compose exec -T app python -m sentinel server list
docker compose exec -T app python -m sentinel server rotate <slug>     # new token → path of a new config file
docker compose exec -T app python -m sentinel server disable|enable <slug>
docker compose exec -T app python -m sentinel counts                   # row counts of the local server (migration check)
```

Install the probe (root, on the server): copy `probe/sentinel-probe.py`, `probe/install.sh`, `probe/systemd/*` and
the `config.json` into one directory, then:

```sh
sh install.sh --python /usr/bin/python3 [--systemd-old]    # --systemd-old for systemd < 240 (birch)
# dry run, see probe/README.md
systemctl start sentinel-probe-inventory.service             # first inventory
systemctl enable --now sentinel-probe.timer sentinel-probe-poll.timer
```

Uninstall: `sh install.sh --uninstall [--force]` (removes the ban rules first; `--force` goes on if that fails).

On redwood-staging, once:
- Upload size: bundles are up to ~16 MB, so nginx-proxy needs
  `client_max_body_size 50m;` in `/var/www/utils/nginxProxy/vhost/sentinel.preview.example_location`.
- Remote scan units (Trivy offline over each uploaded inventory, as dev; waits for the nightly scan through the
  flock `data/trivy-cache.lock`, `TimeoutStartSec=2h`):
  `sudo cp deploy/sentinel-remote-scan.{path,service} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-remote-scan.path`.

A server may upload once per 5 minutes; a second upload inside that window gets 429.

## Probe 2.0 and the project pages

### What Sentinel shows now

- Projects are found four ways (project roots, docker compose labels, web server vhosts and mounts, marker files);
  what was found and what is left over is on the Discovery page `/s/<slug>/discovery`.
- Each project has one page, `/s/<slug>/project/<key>`, with the tabs Overview, Map, Containers, Logs, Traffic, Fix,
  Vulnerabilities, Config, Data, Git, Actions, History, Sites, People and Reports. A tab shows only to the people
  whose role allows it.
- The bar of the project page shows eight entries: Overview, Map, Containers, Sites, Fix, Vulnerabilities, Config
  and More. Logs opens under Containers, Traffic under Sites and Data under Config, as a second row under the bar;
  Git, Actions, Reports, History and People are under More. No address changed.
- The IP page, the project Overview, a check page and a vulnerability page start with one sentence that says what
  the page concludes, for example "14 CrowdSec alerts, scanner, on 2 public lists, not blocked." or
  "Nothing urgent.".
- The live strip on the Overview tab shows CPU and memory per container, the last docker events and whether each site
  answers, from the heartbeat a 2.0 probe sends every 4 minutes; a silent probe raises an event.
- The Logs tab shows error signatures from the project's logs and, on request, the masked last lines of one container
  (the `tail` read).
- The Config tab compares the project's config facts with a list of rules; the Data tab runs the data-store checks
  (the `datastore` read); the Reports tab holds the monthly project reports; the Traffic tab shows the project's
  sites from the shipped access logs.
- Traffic of the whole server: `/s/<slug>/traffic`.
- Each site has one page, `/s/<slug>/site/<site>`: one sentence that says what matters, then the project, the open
  exposure findings, the certificate, the traffic of the last 7 days, the attacks answered with 2xx and the script
  and form hosts. The old address `/s/<slug>/host/exposure/site/<site>` redirects to it.
- A site that answers `200` for any address: the exposure check asks each site once per run for an address that
  cannot exist (`/<16 random hex>-sentinel-check`, redirects not followed). When the answer is `200` the site gets
  the badge "Answers 200 for any address", its attack hits show as "not counted" and no "attack hit" event is
  raised for it. The flag clears by itself at the first run that gets another status; a failed request changes
  nothing.
- Feeds, attack-path dictionary and the review loop: `/admin/intel`.
- Links between projects, repositories and Jira: `/admin/links`; tokens for the laptop agents: `/admin/tokens`;
  fix orders for the PR agent: `/admin/fix-orders`.
- An AI agent reads Sentinel through `POST /mcp` with a `read` token that its user makes on `/me` ("Tokens for
  your AI agent"); it sees what that user sees and changes nothing. Setup, the eight tools and how to revoke:
  `docs/runbooks/mcp-agent.md`.
- The probe's version, its parts, unknown config keys and the last errors: Server, Settings, Probe
  (`/s/<slug>/settings/probe`).
- Long work shows its real progress on the page `/jobs` (home menu, Jobs): the exposure check, a rescan asked from
  Sentinel and an approved action, each with a bar, its step and its result. Staff of a server see its jobs; any
  other user sees only the jobs he started. Jobs are kept for 14 days.
- While a job you can see is unfinished, every page shows a "Running now" strip on top. One stream,
  `GET /live` (server-sent events), moves the bars and shows a toast for new alerts; when it fails 3 times in a
  row, the page asks `/jobs.json` every 5 seconds instead. Without JavaScript `/jobs` reloads itself every 5
  seconds while a job is unfinished.

### Actions (2.0)

- `stop_container` stops one container (`docker stop`, 30 seconds grace).
- `start_container` starts it again.
- `stop_project` stops every container of a compose project.
- `start_project` starts them again.
- `rollback_container` puts a container back on the image it ran before its last update.
- `isolate_container` disconnects a container from its networks and keeps the list.
- `reconnect_container` connects it again to the networks it had.
- `run_recipe` runs one recipe written in `config.json` on the server.
- `deploy_commit` fetches a git checkout and moves it forward to one commit, as the owner of the directory, and can
  run one recipe after it.

An action runs only when it is listed in `actions` in `config.json` on the server AND enabled for the server in
Sentinel; each one is approved with a 2FA code.

`run_recipe` and `deploy_commit` are code execution for whoever controls Sentinel. They stay off until the server's
admin lists them; Sentinel only names a recipe, the argv lives only in `config.json`.

### Reads (2.0)

A read asks the probe for one thing now: `tail` (the last lines of one container log, masked), `datastore` (the
data-store checks) or `collect` (a fresh audit or inventory). A read needs no 2FA code; it is gated by role (the
`logs` and `datastore` permissions) and by the `reads` list in `config.json` on the server. A read not answered in
120 seconds fails. A plain-user probe answers only `collect`, within 5 minutes.

### Two rules that changed

1. The old rule in `sentinel/remotelogs.py`, "no page shows raw lines", now has one exception: the Logs tab shows
   masked lines of one container to people who hold the `logs` permission on that project. Nothing else shows lines.
2. The old rule "the probe runs nothing inside a container" now has one exception: with
   `"datastore": {"exec": true}` in `config.json` the probe runs the database image's own `mysql` or `mariadb` client
   inside a container, that database container, for the data-store checks. Nothing else runs inside a container.

### New environment variables

| name | read by | default |
|---|---|---|
| `SENTINEL_AI_URL_SMALL` | Sentinel | empty: the small jobs use the big model |
| `SENTINEL_AI_MODEL_SMALL` | Sentinel | empty |
| `SENTINEL_ABUSECH_KEY` | Sentinel, abuse.ch feeds | empty: those feeds are skipped |
| `SENTINEL_JIRA_URL` | Sentinel, Jira links | Redwood's Jira |
| `SENTINEL_API_TOKEN`, `SENTINEL_URL` | Alix's laptop: the agents of `docs/runbooks/monthly-links-agent.md` and `docs/runbooks/fix-orders-agent.md` | none |

### Rolling out 2.0

Follow section 8, "Probe 2.0 rollout", of `docs/runbooks/redwood-staging-probe.md`.

## CLI

`python -m sentinel import [run] [--force] | enrich | digest [--force] | sync [--no-mail] | watch [--no-mail] | adduser NAME [--role admin] | passwd NAME | reset-2fa NAME | users | counts | server add|rotate|enable|disable|list | serve`

## Security notes

- The web app never runs commands on the server. It only writes requests (key removal, the four actions) that
  an admin approved with TOTP; the root agent re-validates every field. Trivy runs on the host.
- App container: read-only root fs, no capabilities, no docker socket, uid 1000.
- Sessions are revocable server-side (logout clears the token); 5 bad passwords lock the account for 15 min; TOTP codes cannot be replayed.
- No nginx basic auth: the gate is password (argon2) + TOTP for every user.
- `POST /mcp` (the AI agent) only reads: eight fixed tools, a `read` token of one user and that user's rights;
  no log line, config value or secret value, nothing that writes.
- Client IP (audit rows, the per-IP probe 401 limit): the app listens on `0.0.0.0:8090` inside the shared docker
  network `nginx-proxy`, so every container on it can call `http://sentinel:8090` directly with any header.
  `sentinel/clientip.py` believes `X-Real-IP` (and `X-Forwarded-Proto`) only when the TCP peer is in
  `SENTINEL_TRUSTED_PROXIES`; any other request gets its TCP peer. `X-Forwarded-For` is never read (nginx-proxy
  only appends to it, so its first value is whatever the client wrote), and uvicorn runs with
  `proxy_headers=False` for the same reason. All proxy headers are stripped before the app sees the request.
  - `SENTINEL_TRUSTED_PROXIES`: comma list of IPs, CIDRs or docker DNS names. Default `proxy-nginx-proxy`
    (the nginx-proxy container's name, which docker DNS resolves inside the `nginx-proxy` network). A name is
    resolved when the first request with `X-Real-IP` arrives, then again after 60 s; after a proxy restart
    with a new IP the new address is picked up within 5 s. A failed lookup keeps the last good answer for one
    more minute, then trusts nothing (logged once a minute as `trusted proxy ...: lookup failed`); every change
    is logged as `trusted proxy proxy-nginx-proxy -> <ip>`. Only private addresses of a name are trusted (a
    public answer is logged as `resolves to public ...; not trusted`). Lookups run in one dedicated thread,
    so a hanging DNS never takes the worker threads; fixed IPs/CIDRs are checked first and never wait for DNS.
    A name instead of a CIDR because docker hands out a new IP on restart, and a CIDR of the shared network
    would trust all 15 other containers. Set but empty = trust no proxy (local development without one).
    A bad entry stops the app at startup, and so does a network wider than /24 (IPv4) or /64 (IPv6) or a
    numeric "name" such as `127.1` or `0x7f000001`.
  - `X-Forwarded-Proto` from the proxy only sets the URL scheme for redirects. nginx-proxy passes the client's
    own value through, so the scheme must never drive a security decision (cookie `Secure` comes from
    `SENTINEL_COOKIE_SECURE`).
- Users only come in by invitation (Admin → Users): a one-time link (sha256-hashed in the DB, valid 72 h) where the
  person chooses a password and pairs 2FA. Admins can change roles, reset access (new link), reset 2FA, delete.
- Host audit: runs as root but only reads; writes one JSON file into `data/host` (atomic, chowned to 1000).
  It never stores private keys or environment values, only public-key fingerprints and comments.
- CrowdSec has the docker socket (read-only mount, still powerful) to read the nginx-proxy logs; it has no
  bouncer and no online API. The app talks to it only over the internal network with its own machine password.

- The local model has no tools and no network; prompt-injection cases are in `tests/test_phase45.py`
  (attacker text in a user agent, a model that names another IP, a made-up action).
