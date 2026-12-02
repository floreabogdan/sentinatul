# Sentinel – status and next steps

Handoff note for the next session (written 2026-11-23). Read this and [README.md](README.md) first.

## Goal (from Alix)

Free (nothing paid) security/prevention system for the Redwood staging server, inspired by the
Wazuh + Hermes-agent setup of a client (AI helpers only read, a human decides):
1. check CVE lists for what affects us — **phase 1, done**; phases 2 (host audit) and 3 (CrowdSec) done, see below;
2. send logs to an AI that flags problems / intruders — **the AI runs on the server, not on the laptop**
   (CPU, slow is OK: 20 cores, ~46 GB RAM free, no GPU);
3. a set of scripts for operations (read-only first, write only with approval).

Also wanted: mail notifications (done), list of SSH keys per user + when each was last used,
real login (done: argon2 + TOTP, roles viewer/admin, invitations; nginx htpasswd removed 2026-11-23). VPN-only access: not now.

## Done

- SMTP2GO: sender domains `sentinel.preview.example` and `packagist.preview.example` verified (5/5 free slots used).
  SMTP user `sentinel.preview.example` (`sentinel` was taken); credentials on the laptop in
  `~/.config/sentinel/smtp.env` → copy into the server `.env`.
  Account shows a billing-problem banner / scheduled downgrade – check that mail keeps working.
- Cloudflare `preview.example` (DNS only): `sentinel` A 11.22.33.44, SMTP2GO CNAMEs for sentinel + packagist,
  `_dmarc.sentinel` TXT `v=DMARC1; p=none; rua=mailto:alix.kent@redwood.test`.
- Code (this repo): collector (Trivy 0.76.2 in docker, host dpkg + running images + lockfiles),
  importer, KEV/EPSS enrichment, P1–P4 priority, web UI, mail digest, CLI, 5 tests, Dockerfile, compose,
  systemd timer. Tested locally (browser login with 2FA, image smoke test, real digest mail sent).
- One manual scan on the server (`~/sentinel-test`, can be deleted): 43 targets, 0 failed, 4m21s →
  14 P1, 74 P2, 1703 P3, 7718 P4.

## Phase 1 deploy

Status 2026-11-23: steps 1–3 done (container up, Let's Encrypt cert, admin `alix` created, 2FA at first login).
Passwords (basic auth + admin) on the laptop in `~/.config/sentinel/web.env`. Remaining: step 4 (Alix, sudo) and 5.

1. As `dev` on redwood-staging (ssh port 52723):
   `git clone git@github.com:redwood/sentinel.git /var/www/utils/sentinel` (GitHub SSH moved to ssh.github.com),
   `cp .env.example .env && chmod 600 .env`, fill `SENTINEL_SECRET_KEY` + SMTP values, `mkdir -p data/inbox`.
2. (dropped) no nginx basic auth any more; access = invitation + password + TOTP.
3. `docker compose up -d --build` (network `nginx-proxy`, Let's Encrypt via acme-companion), then
   `docker compose exec app python -m sentinel adduser alix --role admin`.
4. `sudo cp deploy/sentinel-scan.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload &&
   sudo systemctl enable --now sentinel-scan.timer && sudo systemctl start sentinel-scan.service`.
5. Check https://sentinel.preview.example (basic auth → login → 2FA setup), the digest mail, `rm -rf ~/sentinel-test`.

## Findings to act on (from the first scan)

- CVE-2026-111497 brotli (KEV) in 7 images: vaultwarden, mongo:latest, acme-companion, uni-be, uni-worker,
  text-embeddings-inference, github pipelines runner → pull/rebuild.
- CVE-2026-123158 OpenSSH (KEV, password-auth bypass) on the host: not reachable now
  (`passwordauthentication no`, `allowusers dev`), Debian has no fix yet → apt upgrade when it lands.
- End of life: mysql:5.7, redis:7.2-alpine.

## Phase 2 – host audit (code done 2026-11-23)

- `collector/sentinel-audit.py` (stdlib, root, read-only, hourly timer `deploy/sentinel-audit.{service,timer}`)
  → `data/host/audit.json`: users with shells, every authorized_keys entry (fingerprint, comment, from=/command=),
  last use per key from the sshd journal (90 days), accepted + failed logins, fail2ban, sudoers + sudo/docker groups,
  `sshd -T`, listeners with process, firewall policy, apt pending/security updates, reboot needed, cert expiry
  (nginx-proxy certs), Lynis weekly if `/opt/lynis` exists.
- App: `sentinel/hostaudit.py` turns it into checks and change events (first audit = baseline): new/removed SSH key,
  root login, login from a new IP, new user, new sudo rule, new public port, cert < 14 days, security updates.
  Pages **Access** and **Host**; events mailed (high after 5 min, medium after 15 min batching).
- Not done: docker-bench baseline (needs the docker socket as root; run once by hand if wanted).

## Phase 3 – CrowdSec (code done 2026-11-23)

- Service `crowdsec` in docker-compose.yml (v1.8.2, no bouncer, no online API): sshd from journald, nginx-proxy
  from docker logs; collections linux/sshd/nginx/base-http-scenarios/http-cve + our `crowdsec/` scenarios
  (`redwood/magento-admin-bf`, `magento-api-token-bf`, `magento-probing`, `magento-carding`).
- App: `sentinel/threats.py` polls the LAPI as machine `sentinel` every minute, stores alerts (`cs_alerts`),
  severity by scenario (SSH brute force = low: constant noise, fail2ban bans it), page **Threats**, events for
  high/medium (dedup 6 h).
- **Open:** Cloudflare-proxied sites (pinecrest, …) show Cloudflare IPs in the nginx-proxy log, so per-IP scenarios
  see "one attacker" = Cloudflare. Fix ready: `deploy/nginx-proxy-realip-cloudflare.conf` → copy to
  `/var/www/utils/nginxProxy/conf/realip.conf` (the proxy already includes it, see `realip.conf.sample`), `nginx -t`,
  reload — Alix said yes; **installed 2026-11-23** (pinecrest now logs the real client IP).
- Deployed 2026-11-23: `sentinel-crowdsec` running, machine `sentinel` added, app polls the LAPI every minute
  (`CROWDSEC_*` in the server `.env`). nginx-proxy access lines parse; the 600+ "unparsed" lines are nginx
  notices / docker-gen output, harmless. Host audit timer installed by Alix 2026-11-23 (root audit OK), Lynis in
  `/opt/lynis` (first report at the next hourly run).
- Note: `sshd -T` shows global values only. `99-hardening.conf` has `Match Address 66.77.77.30` →
  PasswordAuthentication yes + PermitRootLogin yes (office IP). The audit now lists Match blocks and flags them.
- Later: a bouncer (nginx or firewall) once the alerts look right for a few weeks = phase 5 territory.

## Phase 4 – AI on the server (code done 2026-11-24)

- llama.cpp server image (pinned digest) with Qwen3.6-35B-A3B UD-IQ4_XS (MoE, 3B active), `-t 6 -c 16384`,
  bench on the i5-13500: pp512 76 tok/s, tg 12 tok/s. Internal network only.
- AI texts on Vulnerability, Host and Threats (per IP); digest summary; auto review of IPs with high alerts (4/h).
- Ideas: weekly "what to fix first" mail; explain a whole area; better model when a GPU appears.

## Phase 5 – actions with approval (code done 2026-11-24)

- ban/unban IP (nginx geo map + vhost.d/default `if`), restart/update container; TOTP approval; root agent
  re-validates; results as events. Needs the one-time nginx-proxy setup (README, phase 5).
- Ideas: CrowdSec bouncer once the alerts look right; "apply apt security updates" action; Magento cache flush.

## Multi-server part 1 (done 2026-11-24)

Plan: `docs/superpowers/plans/2026-11-24-multi-server-part1.md`. Per-server details: `docs/servers-recon.md`.

What runs where:
- redwood-staging: the app (server switcher, Servers page, probe upload/poll API); `sentinel-remote-scan.path` →
  `.service` (as dev) runs Trivy offline over each uploaded inventory; the nightly scan and the remote scan share
  the flock `data/trivy-cache.lock`.
- meridian, birch: probe 1.0.0 as root, `sentinel-probe.timer` (collect hourly) + `sentinel-probe-poll.timer`
  (actions, every minute); first inventory was run by hand with `sentinel-probe-inventory.service`.
- Root steps on redwood-staging done by Alix: new `sentinel-audit` installed, `sentinel-remote-scan.{path,service}`
  installed and enabled.

Open:
- Action tests on meridian and birch need Alix's TOTP: ban a harmless public IP such as `1.2.3.4` (the probe refuses
  `203.0.113.0/24` as non-public), unban it, restart a container Alix names.
- After a few days: delete `data/sentinel.db.pre-servers-20261124T132746Z` and `data/sentinel.db.bak-predeploy`.
- Upload rate limit: two uploads from one server within 5 min → the second gets 429. A first inventory started
  right after an audit upload fails; wait 5 min and start it again.
- Minor, deferred: migration backup made per failed restart; events column order differs on migrated DBs;
  `_vuln_prompt_v1` re-stamp deleted in roles-core (old vuln notes marked legacy, rewritten at refresh priority); remote key removal without TOTP (Alix, 2026-11-24: keep as today).
- UI backlog (drill-downs, project page): `docs/ui-backlog.md`, proposed as part 1b.

Next parts:
2. per-user access, "My projects";
3. Lite probe (sh + curl) for fernhill ×2, maplewood, tallpine, oakdale, tidewater;
4. AI project summary + fix prompt;
5. attack detection on remote servers.

## Continue from here (2026-11-25)
Full handoff: `.superpowers/sdd/2026-11-24-session2/HANDOFF.md` (local, gitignored). In progress: branches roles-core (../sentinel-roles) and probe-updater (../sentinel-updater). Order: roles-core → probe-updater + 1.2.0 signed by Alix → members-ui/servers-admin → shell-nav → fleet-look → part 5 logs → oakdale indicators → client servers.

## Roles per server (roles-core, code done 2026-11-25)

Plan: `docs/superpowers/plans/2026-11-24-roles-core.md`, design: `docs/superpowers/specs/2026-11-24-roles-ui-design.md`.
Each user has a role per server (manager / developer / viewer) plus assigned projects; the owner
(`alix.kent@redwood.test`) sees and manages everything and has no role rows. All checks live in `sentinel/access.py`.

Deploy (as `dev` in `/var/www/utils/sentinel`, after merging `roles-core`):
1. `docker compose stop app`
2. `cp data/sentinel.db data/sentinel.db.pre-roles-$(date -u +%Y%m%dT%H%M%SZ)`
3. `docker compose build app` (the new image; the old one must not open the DB after this point anyway)
4. Check on a copy (the image has no `deploy/`, so mount it):
   `cp data/sentinel.db data/roles-check.db && docker compose run --rm -v "$PWD/deploy:/app/deploy:ro" app python
   deploy/roles-check.py /data/roles-check.db; echo "exit $?"; rm data/roles-check.db`
   It prints who sees what and who gets which mail, before and after, with `gained`/`lost` per user (pass
   `--mail-to` if SENTINEL_MAIL_TO is not in the container env). Exit 1 = someone gains a server they did not
   see before (listed on stderr): stop and look; `--accept-gains` only after deciding it is wanted.
5. `docker compose run --rm app python -m sentinel server list` (opening the DB runs the migration once:
   tables `server_members`, `user_projects`; old vuln AI notes are marked legacy; key notes copied per server)
6. `docker compose up -d`

Effect on deploy day (until Alix changes it):
- alix: no change (owner: every server, every page, every action).
- tavi, daniel, robert, marco: developer on redwood-staging only, no projects. They no longer see meridian and birch,
  cannot ban/unban IPs, remove keys, accept risks, approve actions or open Users/Servers/Status; they see every
  project on redwood-staging (no projects = all), host pages read-only, their own audit rows, AI at 5 requests/hour.
- Mail: redwood-staging unchanged; meridian and birch mail goes only to SENTINEL_MAIL_TO and alix (tavi loses it).
- Pending invites from before (access empty) give viewer on redwood-staging with no projects = an empty dashboard:
  revoke them and invite again with a role.

Commands for Alix (or the Users page → user → Servers):
- `docker compose exec app python -m sentinel member tavi meridian manager` (roles: manager, developer, viewer, none)
- projects: Users → user → Servers → "Projects" on that server.

Rollback: stop, put back the old image (`git checkout <previous commit> && docker compose build app`), start. The old
code ignores the new tables and still reads `users.role`, `user_servers` and `user_scopes`, which the migration
left untouched. Restoring `data/sentinel.db.pre-roles-*` is needed only to lose changes made after deploy.

## Open to-dos (2026-12-01)

- **Developer access to other projects (Alix: "ramane ca si to do").** Today a developer of project alpha sees the
  exposure of every site on his server (`routes.exposure.allowed_sites` gives `host_view` all sites, beta included) and
  may open any project page of his server (`routes.project.hub_for`); the MCP tools follow the same pages. The next6
  plans wanted "never beta for dd", which needs a new access rule (sites and project pages limited to the developer's
  projects). Details: `docs/superpowers/plans/2026-11-30-next6-NOTES.md`, Task 10 and Task 11.
- `collector-removal` (A11, the local collector out, shared audit code in `probe/shared.py`) was dropped unmerged on
  2026-12-01; a bundle of its commits is in `.superpowers/collector-removal.bundle` on Alix's laptop.
