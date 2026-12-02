# Sentinel: what to build next (ideas roadmap)

Written 2026-11-24 for Alix. This is a menu with an order, not an approved design: every item still gets its own
short design before it is built. The probe has its own doc: [2026-11-24-probe-v2.md](2026-11-24-probe-v2.md).

Based on the code as of branch `multi-server` (b6f8fbc, part 1 tasks 1–8 done, 9–15 running), `README.md`, `NEXT.md`,
`docs/servers-recon.md` and Alix's UI backlog (`ui-backlog.md`). Nothing here changes part 1.

Sizes: **S** = up to a day, **M** = 2–4 days, **L** = a week or more.

## 1. The short answer: what I would do first

1. **Fix planner** (§4.1): group findings by the one change that removes them ("rebuild image X = 212 findings, 3 of
   them P1"). Today the lists are per CVE; the work is per image or per package. This is what turns 9 500 findings
   into ten jobs. **M**
2. **Jobs with real progress + live updates** (§7.1): one `jobs` table and one live stream. Every progress bar,
   the "update now" buttons and the action steppers stand on it. **M**
3. **More tools behind the probe** ([tools and data catalogue](2026-11-24-tools-and-data-catalogue.md)): scanners made
   for each kind of project (Magento, Laravel, WordPress, npm) and daily version/advisory feeds. Alix decided: no
   scans from outside; exposure is checked from inside (probe doc §5). **S each**
4. **Cheap data wins** (§5): turn on Trivy's secret and misconfiguration scanners on redwood-staging, exploit-available
   flag, end-of-life dates, Packagist advisories for Magento modules, KEV due-date countdown. Each is **S**.
5. **Accept a risk / acknowledge an event** (§4.1). Without it the lists never get shorter and people stop reading
   them. **M**
6. **Safer, wider actions** (§3): dry-run preview, health check after the action, "confirm or it reverts", then
   security updates (`apt`) and "scan now". **M–L**
7. **AI reads the logs** (§6, job 2): the second goal in `NEXT.md` ("send logs to an AI that flags intruders") is only half
   done: the model sees CrowdSec alerts, not logs. **L**

## 2. Rules every idea must keep

These are already true today and are the reason the system can be trusted:

- Free and self-hosted. A source that needs a free account/key is marked **key**.
- The web app never runs a command on a server. It writes a request; the root agent or the probe checks it again and
  runs **fixed** commands. No free text ever becomes a command.
- Every change on a server is approved by an admin with a fresh authenticator code.
- Sentinel cannot widen what a probe may do; that lives in the probe's local `config.json`.
- The AI has no tools that change anything and no network. It can only *propose* an action from the fixed list.
  What it reads is data inside `<data>`, its answer is escaped.
- Secrets never leave a server (`.env`, `env.php`, `auth.json`, private keys).
- The page works without JavaScript; CSP is `script-src 'self'; style-src 'self'` (no inline scripts or `style=""`).

## 3. New actions

Today: block / unblock an IP, restart a container, update a container, remove an SSH key.

### 3.1 Make every action safer first (do this before adding kinds)

| Idea | What it does | Size |
|---|---|---|
| **Dry-run preview** | Before approval the agent runs the read-only half and shows it: packages `apt` would upgrade, the new image digest, which sites use the container. Approval is for exactly that preview; if it changed, approval is refused. | M |
| **Check after** | Each action has a fixed check: HTTP status of the container's `VIRTUAL_HOST` before and after, `nginx -t`, container health. Result page shows before/after. | S |
| **Confirm or it reverts** | For firewall and `sshd` changes: applied for 5 minutes; if the admin does not press "keep" (from a new session), the agent puts the old state back. Protects against locking ourselves out. | M |
| **Run later** | Approve now, run in a chosen window (e.g. tonight 02:00). | S |
| **Approve several at once** | One authenticator code for a selected list of proposals (ten IP blocks from last night). | S |
| **Two people for dangerous kinds** | Adding an SSH key, reboot, firewall: proposer and approver must be different admins. | S |
| **Runbooks** | A fixed chain: update container → check site → rescan that image → close findings. One approval, each step shown. | M |
| **Live output** | The stepper proposed → approved → delivered → running → done, with the last lines of output (needs §7.1). | S |

### 3.2 New kinds, by risk

**A. Read-only "do it now"** (admin, no authenticator code; they only start a collector that already exists):

| Kind | Notes | Size |
|---|---|---|
| `scan_now` (whole server or one target) | Same request-file path as today; shows progress. | S |
| `audit_now`, `probe_collect_now` | For a probe: answered on its next poll. | S |
| `crowdsec_poll_now` | The "update now" button from the backlog. | S |

**B. Changes that are easy to undo** (authenticator code):

| Kind | Fixed command and guardrails | Size |
|---|---|---|
| `apply_security_updates` | Preview from `apt-get -s`; runs `apt-get install --only-upgrade` on exactly the previewed list; skips held packages; never reboots; reports "reboot needed". (From `NEXT.md`.) | M |
| `upgrade_package` | One package, from the pending-update page. Same code as above with a list of one. | S |
| `update_image_group` | All containers that share one vulnerable image (the brotli KEV case: 7 images). One approval, one result per container. | M |
| `stop_container` / `start_container` | Stop a container that looks compromised. | S |
| `isolate_container` | `docker network disconnect` from every network: it keeps running for investigation but cannot talk. Undo = reconnect the saved list. | M |
| `magento_cache_flush`, `magento_maintenance_on/off` | `docker exec <container> bin/magento …`, only for containers Sentinel identified as Magento, fixed arguments. (From `NEXT.md`.) | S |
| `renew_certificate` | Force acme-companion / `certbot renew --cert-name <known name>`. | S |
| `block_path` (virtual patch) | Deny one URL pattern on one site while a patch is missing (`/.git`, `/.env`, an exploited REST endpoint). The pattern comes from a **catalogue in the repo**, not from a text box. `nginx -t`, rollback. | M |
| `rate_limit_login` | nginx `limit_req` on admin login and `/rest/V1/integration/admin/token` for one site, from a template. | M |
| `rotate_probe_token` | Already a button on the Servers page; make it an audited action. | S |

**C. Dangerous, only with the extra guards from §3.1:**

| Kind | Why it is dangerous / guard | Size |
|---|---|---|
| `close_port` | Firewall rule for an unexpected public port (birch Redis 6379, MySQL 3306). Never 80/443/SSH; own chain like `SENTINEL-BAN`; **confirm or it reverts**. | M |
| `harden_sshd` | One setting from a catalogue (`PasswordAuthentication no`, …) as a drop-in file; `sshd -t`; **confirm or it reverts**. | M |
| `lock_user` / `end_sessions` | `usermod -L` + `loginctl terminate-user` after a suspicious login. Never the last admin user, never the probe installer's user. | M |
| `reboot` | Only when "reboot needed", in a window, two people. | S |
| `add_ssh_key` (backlog) | Today's rule "the app can only take keys away" is a real protection: with this action, whoever breaks into Sentinel gets SSH on the servers. If built: key must be on the admin's profile for 24 h, two people, never root, the key gets an expiry (`expiry-time=` in `authorized_keys`), and the probe's local config must allow it per server. **Alternative I prefer:** Sentinel only shows the one line to paste. | M |

**D. Automatic (no approval per event), opt-in per rule:**

- **Auto-block rules**: an admin approves a *rule* once with a code ("scenario `magento-carding` with ≥ N events →
  block 24 h"). Blocks made by rules expire by themselves, are capped per hour, never touch protected IPs, and are
  listed in the next digest. This is the "bouncer once alerts look right" from `NEXT.md`, kept inside our own action
  code instead of a CrowdSec bouncer. **M**

## 4. New pages and windows

Backlog items Alix already listed (project page, page per pending update, clickable tiles, audit-log filters, user
page) stay as they are in `ui-backlog.md`; below is what is not there yet.

### 4.1 Decide and fix

| Page | What it shows | Why | Size |
|---|---|---|---|
| **Fix planner** ("what to fix this week") | Findings grouped by remedy: rebuild image, upgrade package, bump a lockfile dependency. Per group: findings removed, P1/P2 inside, projects touched, the action button when one exists. | Biggest effect on real work. | M |
| **Inbox** | One list of what needs a decision: new P1, proposals waiting, unacknowledged events, certificates < 14 days, silent probes. Acknowledge, snooze, assign to a person. | One place to look in the morning. | M |
| **Accepted risks** | Accept a CVE (on one target or everywhere) or mute a host check, with a reason and an end date. Shown greyed, counted separately, listed on this page, comes back when it expires. | Lists that only grow are ignored. | M |
| **Timeline** | One time axis per server or project: logins, new keys, updates, scans, alerts, actions, certificate renewals. Filter by kind. | Answers "what happened around 03:00". | M |
| **SLA and progress** | Opened vs closed per week, age of the oldest P1, time-to-fix per priority, KEV due dates (already stored in `vuln_meta.kev_due`). | Shows whether we are winning. | S |

### 4.2 See more

| Page | What it shows | Size |
|---|---|---|
| **Fleet** (all servers) | One card per server: risk score, P1, last report, coverage (what Sentinel can see there), sparkline. Overlaps part 2's overview panel; design them together. | M |
| **Exposure** | From the probe's own local checks (probe doc §5): listening ports (expected / unexpected), TLS state, exposed paths, DNS and mail records, what Shodan already knows about our IPs. | M |
| **End of life** | OS, PHP, MySQL/MariaDB, Redis, Node, Magento/Mage-OS, nginx: version in use, end date, countdown. | S |
| **Software search** | "Where do we run package X, which version?" across all servers, images and lockfiles; export as CycloneDX. Useful the day a new CVE is in the news. | S |
| **Certificates and domains** | Every certificate with a lifetime bar, domain → project → server, DNS health, domain registration end date (RDAP). | S |
| **Compare** | Two servers, or staging vs production of one project: package, PHP, Magento, `sshd` differences. | M |
| **IP dossier** | Grow today's per-IP view: all alerts, paths, user agents, country/network, reputation sources (§5.3), block history. | S |
| **Magento panel** (inside the project page) | Version and security patch level vs latest, modules with advisories, admin URL not default, 2FA module on, mode, cron health. Only non-secret facts (probe doc §4.4). | M |

### 4.3 Run the system

| Page | What it shows | Size |
|---|---|---|
| **Sentinel status** | Last run of each collector, Trivy DB age, KEV/EPSS refresh, AI queue, CrowdSec LAPI, mail delivery, disk used by `data/`, probe heartbeats. Plus an outside "is Sentinel alive" check, because nobody mails us when Sentinel itself is down. | S |
| **Settings** | Expected ports, protected IPs, thresholds, retention, AI on/off: today in `.env`. Every change audited. | M |
| **Notifications** | Per user: channels (mail today; a webhook for ntfy/Telegram/Slack later), quiet hours, digest frequency. | M |
| **Reports** | Monthly page per project or client, printable (print stylesheet → PDF from the browser), with an AI summary in plain language. | M |
| **Add-server wizard** | Steps with live state: token → install command → first heartbeat → first audit → first inventory. | S |

### 4.4 Windows and shortcuts (small, make the app feel finished)

- **Search everything** (Ctrl+K): CVE id, IP, container, project, key fingerprint, user. **S**
- **Side panel** on row click (details without leaving the list); the full page stays as a link. **S**
- **Approval window** with six code boxes and the 30-second ring (§7.4). **S**
- **Help panel**: what P1, KEV, EPSS mean, right where the word is. **S**
- **Wall mode** for a screen in the office (big numbers, auto refresh, no controls); light theme; phone layout. **S each**

## 5. Vulnerability and threat sources

Today: Trivy (vulnerabilities only), CISA KEV, EPSS, OSV for the Debian kernel, CrowdSec without the online API.

### 5.1 Better answer to "which CVE first"

| Source | What it adds | Access | Size |
|---|---|---|---|
| **Exploit exists** flag: Exploit-DB CSV, Metasploit module metadata, nuclei-templates CVE list | "A public exploit exists" is the best cheap signal after KEV. Rule idea: P2 + exploit + reachable from outside → P1. | open files, nightly download | S |
| **CISA Vulnrichment** (SSVC: exploitation none/poc/active, automatable, impact) | A second official opinion per CVE. | GitHub repo | S |
| **VulnCheck KEV** | Wider than CISA's list. | [free community token](https://docs.vulncheck.com/community/vulncheck-kev/schema) **key** | S |
| **ENISA EUVD** | EU database, includes its own exploited list. | [open API, no key](https://euvd.enisa.europa.eu/apidoc) | S |
| **NVD API 2.0** | CVSS vector, CWE, references for the vulnerability page. NVD is often late; use as detail, not as trigger. | open; free key lifts the rate limit | S |
| **Debian Security Tracker JSON**, Ubuntu security notices, AlmaLinux errata | Why there is no fix ("no-dsa", "postponed") and when one lands: the OpenSSH KEV case in `NEXT.md`. Ubuntu ESM state for birch (16.04). | open | M |

### 5.2 Find what Trivy does not

| Source | What it adds | Access | Size |
|---|---|---|---|
| **Trivy secret + misconfig scanners** | Keys and passwords committed in project folders, bad Dockerfiles. Only on redwood-staging; from a probe only "file + rule name", never the value. | already installed (`--scanners vuln` today) | S |
| **Packagist security advisories** | Composer packages, including Magento modules (Amasty, Hyvä, …), from `composer.lock`. The same data as `composer audit`. | [open API](https://packagist.org/apidoc) | S |
| **OSV.dev batch query** | Second opinion for lockfiles and distro packages; lets a server be scanned without a package database copy (probe doc §4.5). | open | M |
| **GitHub Advisory Database** | Reviewed advisories for npm/composer with better fix ranges. | open REST, rate-limited | S |
| **endoflife.date** | End-of-life dates for the End of life page. | open API | S |
| **Adobe security bulletins + Mage-OS releases** | "A Magento security patch is out and project X is one behind." | web page / GitHub releases | S |
| **Registry digest check** | "A newer image exists for this tag" = the fix is one pull away. | registry API | S |
| **docker-bench-security**, **ssh-audit**, **testssl.sh** | Docker daemon baseline (open item in `NEXT.md`), SSH crypto grade, TLS grade. | free tools | S each |
| **YARA rules for webshells** (php-malware-finder) on web roots | Finds a planted file; the usual Magento breach. Heavy on CPU: weekly, low priority. | free | M |
| Grype as second scanner | Only if we catch Trivy missing things. | free | — |

### 5.3 Know the attacker (Threats page)

| Source | What it adds | Access | Size |
|---|---|---|---|
| **Offline block lists**: Spamhaus DROP, FireHOL level 1, Tor exits, abuse.ch (Feodo, ThreatFox), blocklist.de | Downloaded nightly and matched locally: no lookups leave the server. Label on every IP. | open | S |
| **Good bots**: Google/Bing published ranges | Never propose blocking a real crawler. | open JSON | S |
| **AbuseIPDB**, **GreyNoise community**, **CrowdSec CTI** | Reputation per IP for the dossier and for the AI review. Only IPs that already have a medium/high alert are looked up. | free tiers, **key**, daily limits | S |
| **Shodan InternetDB** | What an IP exposes, without scanning it. Also works on **our own** IPs: a free third-party view of our servers. | open, no key | S |
| CrowdSec community blocklist | Needs the online API (we send our signals). A decision for Alix, not a technical one. | free | S |

### 5.4 Things around the servers

- **Certificate Transparency** (crt.sh): a certificate was issued for one of our domains and it was not us. **S**
- **Pwned Passwords** (range API, only 5 characters of a hash leave): refuse a known-leaked password when a user sets
  one in Sentinel. **S**
- **DNS and mail records**: SPF, DKIM, DMARC, CAA, CNAMEs pointing to nothing (takeover risk). **S**
- **News that touches our stack**: DNSC (the Romanian CERT), CERT-EU, Sansec research; matched against the inventory,
  summarised by the AI (§6, job 9). **M**

Check each address, limit and licence again when building; I verified only the three linked ones today.

## 6. What the local AI can do

("Agentul local": I read it as the model on the server, llama.cpp + Qwen. For the root agent see §3; for a coding
agent on the laptop see job 12 below.)

Its limits decide the design: about 12 tokens/s, one text at a time, 16k context, no tools. So: **code does the
counting and the filtering, the model only writes the conclusion.**

| # | Job | How it stays cheap and safe | Size |
|---|---|---|---|
| 1 | **Weekly "fix first" mail** | Input is the fix planner's groups (already ranked by code). | S |
| 2 | **Night log review** | Code reduces yesterday's access/auth/Magento logs to numbers: new user agents, POSTs to unusual paths, 4xx/5xx jumps, new admin logins, new error signatures. The model reads that plus a few sample lines and writes "three things worth a look". | L |
| 3 | **Incident story** | Code links events close in time (new key + login from a new IP + sudo). The model writes what probably happened and how serious it is. | M |
| 4 | **Pending-update page** (backlog) | Package description + changelog fetched by the collector; the model explains what it does and which projects use it. | M |
| 5 | **"What changed this week" per server** | Diff of two audits, written as text. | S |
| 6 | **Can it be reached?** | For each P1/P2 code collects: is the service running, is the port public, is the container behind a public domain. The model writes "probably not reachable because…" and may *suggest* accepting the risk; a human accepts. | M |
| 7 | **Fix prompt for a coding agent** (part 4) | Add the exact commands as text (`composer require x:^1.2.3`, base image tag). | S |
| 8 | **Ask Sentinel** | The model does not write SQL. It picks one of ~20 fixed read-only queries and its parameters (checked by code), then answers from the rows, with links. It is slow (1–3 min): the answer arrives as a notification. | L |
| 9 | **News vs our inventory** | Code matches product names; the model writes two sentences per hit. | M |
| 10 | **Monthly client report** | Plain language, per project, in the client's language. | S |
| 11 | **Sort events: noise or not** | Examples come from what admins acknowledged or dismissed before (needs §4.1 Inbox). | M |
| 12 | **Sentinel as a read-only MCP server / API token** | A coding agent on the laptop asks "what is open on project X" itself, instead of a pasted prompt. Read-only token, per user, audited. | M |
| 13 | **Investigator** (later) | For one high alert the model may call up to N fixed read-only lookups (alerts of this IP, logins from it, events on that server) and then writes a report. Still no write tool except "propose an action from the list". | L |
| 14 | **Draft a CrowdSec scenario** | From a repeated attack pattern; shown as text for a human to review and commit. Never installed by the app. | M |

Make the model itself more useful:

- **Forced answer shape**: llama.cpp can restrict output to a JSON schema; use it where code reads the answer
  (the `choice` of an IP review). Fewer parse failures, harder to inject. **S**
- **Two lanes**: a page visit or a question always goes before planner work (partly there); show the position. **S**
- **Group before writing**: 200 kernel CVEs need one text per group, not 200 texts. **S**
- **A small fast model for sorting jobs** (#11), the big one for texts. Test on the same CPU first. **M**
- **Test set**: twenty saved inputs with expected properties (language, length, valid choice, injection ignored), run
  on every prompt or model change. The injection cases in `tests/test_phase45.py` are the start. **S**
- **Stream the text** while it is written (§7.1): the user sees it is alive. **S**

## 7. Progress bars and animations

Rule: a bar must show something real. A bar that moves on a timer teaches people not to trust it.

### 7.1 What makes real progress possible (do first)

- **`jobs` table**: id, kind, server, state, step, done/total, message, started, finished. Host scripts cannot call
  the app, so they write `data/host/progress/<id>.json` after each step (same file pattern as requests/results);
  the watcher copies it into `jobs`. The scan already knows "target 17 of 43". **M**
- **One live stream** (`/live`, server-sent events) carrying job updates, new events and AI text; today's 4-second
  polling stays as fallback. nginx-proxy needs buffering off for this path. **M**

### 7.2 Bars with real data

| Where | Bar | Size |
|---|---|---|
| Night scan / scan now | targets done of total, current target, time left from the last run's duration | S |
| Remote server | steps: uploaded → unpacked → scanning (n of m) → imported | S |
| Action | steps: proposed → approved → delivered → running → done, with output lines | S |
| AI text | position in the queue, then the text appearing as it is written | S |
| Add-server wizard | waiting for heartbeat → audit → inventory, each turns green by itself | S |
| Security updates | package n of m | S |

### 7.3 Bars that show time or state (no job needed)

- KEV due date: time used between "added" and "due". Certificate lifetime. Block, proposal, invitation: time left. **S**
- Per project: "12 of 74 P2 fixed this week". Per P1: age against the target. **S**
- Per server: **coverage** (how much Sentinel sees there, from the probe's capability report). **S**
- Gauges for risk score and the Lynis index; a dot per probe that pulses while reports arrive on time. **S**

Use `<progress>` and `<meter>` (styled in CSS) or SVG attributes, as `svg.bar` does today: the CSP forbids `style=""`.

### 7.4 Animations worth having

| Animation | Where | How |
|---|---|---|
| Page change without a flash | everywhere | CSS cross-document view transitions (`@view-transition`), no JavaScript; browsers without it just load the page. |
| Numbers count up when they change | KPI tiles | few lines of JS, only when the value differs from the last visit |
| Lines and bars draw in once | sparklines, trend, "by layer" | CSS on SVG (`stroke-dashoffset`, `transform`) |
| New row slides in and glows once | events, alerts, inbox (from the live stream) | CSS class added by JS |
| Placeholder shimmer while loading | side panel, AI box (exists as `.aiwait`) | CSS |
| Small notice in a corner | "scan finished", "action done", "AI text ready" | one `toast` element |
| Six code boxes + 30-second ring | approval window | SVG ring; says when the code is about to change |
| Pulse on a server or site under attack; line from the attacker's country to the server | infrastructure map | SVG; only for alerts of the last minutes |
| Check mark drawn on success | action result | SVG |

Limits: animate only `opacity` and `transform`; nothing loops forever except "live" dots; everything is off under
`prefers-reduced-motion` (as `.aiwait` already does); stop when the tab is hidden; no library.

## 8. Under the hood (needed by the above)

- **CI on GitHub**: tests, `probe/build.py --check`, the probe on several distros (probe doc §4.9). **S**
- **Backup of `sentinel.db`** off the server and a restore test; retention rules per table as servers multiply. **S**
- **Read-only API tokens** per user (for §6 job 12 and for scripts). **S**
- **Events get state** (new / acknowledged / snoozed, by whom): needed by Inbox, by AI job 11, by quieter mails. **S**

## 9. Order

| Wave | Content | Depends on |
|---|---|---|
| 0 (running) | Part 1, tasks 9–15 | — |
| 1: quick wins | §5 S-items (Trivy scanners, exploit flag, end of life, Packagist, KEV countdown, offline block lists, Pwned Passwords), status page, view transitions, time bars (§7.3), backlog drill-downs | nothing |
| 2: decide and fix | Fix planner, accepted risks, inbox + event state, project page, weekly AI mail | wave 1 data |
| 3: live and safe | jobs + live stream + real bars, action safety (§3.1), `scan_now`, `apply_security_updates`, `update_image_group` | — |
| 4: more servers | Probe v2 on the limited servers, project scanners from the catalogue, Exposure and Fleet pages, part 2 (access per user) | probe doc |
| 5: detection | Log review by AI, attack detection on remote servers, auto-block rules, timeline, incident story | wave 4 |
| 6: comfort | Ask Sentinel, MCP/API, reports, compare, wall mode | — |

## 10. What I would not do

- A CrowdSec bouncer next to our own block code: two systems editing the same deny list.
- Free-text commands, "run this script" actions, or an AI that executes anything.
- Paid feeds, or sending our inventory to a cloud scanner.
- A JavaScript framework or a chart library: the pages are small and server-rendered, and the CSP stays strict.
- A second vulnerability scanner before Trivy is shown to miss something.
