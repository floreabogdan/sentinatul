# Probe managed from the UI + part 5 (attack detection on the other servers)

Status: draft for Alix's approval (2026-11-24). Based on Alix's decisions m01479/m01483 (updates from the UI with a
changelog per version and an auto-update toggle per server; releases signed only on Alix's laptop; automatic
rollback; install command shown once plus "Generate new key"; redwood-staging moves onto the probe; logs kept 30 days
raw and 1 year as alerts/events, collected without asking the client; oakdale gets the probe in observe-only mode).
Context: [part 1 spec](2026-11-24-multi-server-probe-design.md), [servers-recon.md](../../servers-recon.md),
[probe v2 ideas](../../ideas/2026-11-24-probe-v2.md), [probe v2 test results](../../ideas/2026-11-24-probe-v2-test-results.md).

## 1. What changes compared to part 1

Part 1 had this anti-goal: "the probe never downloads or executes code, never self-updates". It is replaced by:

> The probe runs only code **signed with Alix's offline release key**. Sentinel stores and hands out releases, but it
> cannot make one. Two things change only through a manual reinstall: the updater and the public key it trusts.

A Sentinel break-in can therefore still only: offer a release Alix signed (a newer one, never an older one, see §3.4),
request the existing action kinds, and read the data. It cannot run its own code on a monitored server.

Everything else from part 1 stays. The local `config.json` still decides what the probe may do, and it now also
decides whether the probe may update itself (`updates`: `off` / `manual` / `auto`, §4.4). Secrets never leave the server, and the probe keeps
low CPU/IO and bounded run time.

## 2. Goals and non-goals

Goals
- Probe releases with a version, a sequence number and a changelog. The UI shows the changelog of every version.
- Per-server probe page:
  - installed version, available versions and the changelog of each;
  - "Update now" to a chosen version (TOTP; the probe takes it on its next poll) and an auto-update toggle (TOTP to turn on);
  - history of updates and rollbacks;
  - "Generate new key" (TOTP), and the install instructions shown once.
- A broken update rolls back by itself when the new version does not check in within 1 hour.
- redwood-staging runs the probe like every other server; the old `collector/sentinel-collect.py` +
  `collector/sentinel-audit.py` path is retired.
- Probe 1.1 (branch `probe-1.1`) deployed on meridian and birch.
- Part 5: attack detection on meridian, birch, redwood-staging, then the client servers, with no new software on them.
- oakdale: plain-user probe, observe-only, with signs of compromise.

Non-goals
- Updating the standalone Python, the systemd units or the updater from the UI (manual reinstall).
- A CrowdSec bouncer, or automatic bans. Bans stay "proposed → TOTP-approved → probe `ban_ip`".
- Cleaning oakdale (separate plan later).

## 3. Signed releases

### 3.1 Algorithm: RSA-3072, PKCS#1 v1.5, SHA-256, verified in pure Python

The probe uses Python stdlib only, which has no Ed25519/ECDSA verify. Options checked:

| Option | birch (Ubuntu 16.04) | Others | Verdict |
|---|---|---|---|
| `openssl` CLI (`dgst -verify`) | OpenSSL 1.0.2: RSA/ECDSA yes, Ed25519 no | usually present, not guaranteed on minimal/cPanel user PATH | extra dependency, CLI output parsing; usable only as a second check in `install.sh` |
| `ssh-keygen -Y verify` (SSH signing key) | OpenSSH 7.2, needs ≥ 8.1 → **no** | Debian 12 9.2, Ubuntu 24.04 9.6, AlmaLinux 9 8.7 → yes | fails on birch; out |
| Pure-Python Ed25519 (RFC 8032 code) | yes | yes | ~100 lines of curve arithmetic in our trust anchor; correct but harder to review |
| **Pure-Python RSA verify** | yes | yes | **chosen**: one `pow(s, 65537, n)` and a byte comparison, ~25 lines, fast |

How verification works, all of it:
1. `em = pow(int.from_bytes(sig), e, n).to_bytes(k)`.
2. Build the expected encoding: `00 01 FF…FF 00 || DigestInfo(SHA-256) || sha256(manifest)`.
3. `hmac.compare_digest(em, expected)`.

The probe builds the whole expected encoding and compares it; it never parses the padding. That avoids the known
forgery bugs of lax PKCS#1 parsers. The key is 3072 bits with `e` = 65537.

Signing on the laptop uses the stock OpenSSL CLI: `openssl dgst -sha256 -sign release-key.pem`, with a passphrase on the
key. Tests check the pure-Python verifier against signatures OpenSSL made, and also check that it refuses tampered and
truncated ones.

The probe keeps the public key as `release-key.json` (`{"alg": "rsa-pkcs1v15-sha256", "n": "<hex>", "e": 65537,
"id": "<sha256 of n>"}`), written by `install.sh` (root 0644, or 0600 in a plain-user install). The probe file itself
does not hold the key, so a release cannot carry its own new key.

### 3.2 Release contents

```
probe-release-<seq>/
  sentinel-probe.py        # built by probe/build.py, single file (as today)
  manifest.json            # signed
  manifest.sig
```

`manifest.json`:
```json
{"format": 1, "version": "1.2.0", "seq": 7, "sha256": "<of sentinel-probe.py>", "size": 81234,
 "min_python": "3.9", "min_from_seq": 5, "needs_reinstall": false,
 "released_at": "2026-12-01T10:00:00Z", "changelog": "- …\n- …"}
```

- `seq` is a strictly increasing integer, one per release, and is the field all ordering uses. `version` is for people
  to read.
- `min_from_seq`: older probes must reinstall instead. Sentinel does not offer the update; the probe refuses it if
  offered.
- `needs_reinstall: true` is for releases that change units, the updater or the install layout. The UI shows the
  reinstall command and never auto-applies these.
- The changelog sits **inside the signed manifest**, so the text the UI shows is exactly what Alix signed. In the repo it
  lives in `probe/CHANGELOG.md`.

### 3.3 Making a release (Alix's laptop)

The signing key lives only on Alix's machine (`/home/alix`, his laptop), never on Sentinel. It is stored at
`~/.ssh/sentinel/release-key.pem` (directory 0700, file 0600) and encrypted with a passphrase (`openssl genpkey
-algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc`). The public half sits next to it as
`~/.ssh/sentinel/release-key.pub.pem` and, as `release-key.json`, in the repo (`probe/release-key.json`).

**Only Alix signs** (decided). There are two steps. The person writing the code prepares the release; only Alix signs it.

1. **Prepare** (the controller/agent, no key needed): `tools/probe-release.sh prepare <version>`.
   - Refuses to run on a dirty tree. Runs the tests, builds `probe/sentinel-probe.py`, and takes the next `seq` from
     `probe/releases.txt`.
   - Writes the changelog for this version into `probe/CHANGELOG.md`, from `git log probe-v<previous>..HEAD -- probe/`,
     and turns it into plain sentences.
   - Writes the unsigned `manifest.json`.
2. **Sign** (Alix): `tools/probe-release.sh sign <version>`.
   - Rebuilds the probe from the tagged tree and refuses to go on if its sha256 differs from the manifest. That way the
     command never signs a file Alix has not seen described.
   - Prints a summary: version, seq, sha256, size, `min_from_seq`, `needs_reinstall`, the full changelog, and the
     commits included (`git log --oneline`).
   - Asks **"Sign probe 1.2.0 (seq 7)? Type the version to confirm:"**. Anything else aborts and nothing is written.
   - Only then asks for the key passphrase, signs, and verifies the signature twice: once with OpenSSL, once with the
     probe's own verifier.
   - Tags the commit `probe-v1.2.0` and writes `probe-release-7.tar`.

Alix uploads the tar on the Sentinel page "Probe releases" (superuser + TOTP), or with `python -m sentinel
probe-release add file.tar`. Sentinel verifies the signature too, using the same public key from its settings, and
rejects anything unsigned or with a lower `seq`. It stores the release in a `probe_releases` table (seq, version,
sha256, manifest, sig, file, changelog, uploaded_at, yanked). "Yank" hides a release from new offers.

> **Changed 2026-11-24 (Alix):** no upload. The signed release is committed in `probe/releases/<seq>/` and Sentinel imports it from the deployed code at startup and on sync, with the same signature check. See the plan's change note.

**Key backup:** Alix copies the encrypted `.pem` to a USB stick himself, kept away from the laptop. The passphrase goes
in a password manager, not next to the stick. Without the key, no new release can be made. The fix is a new key pair
and a manual reinstall on every server (the trust anchor changes), so the backup matters.

The public key's fingerprint is printed by `tools/probe-release.sh fingerprint` and stored in Sentinel's settings.

### 3.4 Replay and downgrade

- The probe keeps `state/release-seq` (highest accepted seq) and refuses any manifest whose `seq` is lower or equal.
  Sentinel therefore cannot replay an old signed release, for example one with a known bug.
- Going back to old code on purpose means Alix signs a new release with a higher `seq` that contains the old code.
- An automatic rollback (§4.3) is local: the previous copy was already verified. It also adds the failed seq to
  `state/bad-seq`, so the probe does not try it again.

## 4. Update flow

### 4.1 Install layout (new from probe 1.2; one manual reinstall on meridian/birch)

```
/opt/sentinel-probe/                    (root plain user: ~/.sentinel-probe/)
  release-key.json                      trust anchor, changed only by install.sh
  sentinel-probe-updater.py             trust anchor (~250 lines: verify, swap, watchdog), changed only by install.sh
  releases/<seq>/sentinel-probe.py      current + previous kept, older deleted
  current -> releases/<seq>             symlink swapped atomically (rename of a temp link)
  config.json  python3  state/
```

Units run `/opt/sentinel-probe/current/sentinel-probe.py`. By design the poll and collect code only drops a
downloaded candidate into `state/update/`; the updater checks it again with the installed key. The units do
**not** enforce that: they run as root with `ProtectSystem=full` (systemd 229 on birch has no `strict`), which
leaves `/opt`, `/var`, `/srv`, `/run` and `/home` writable, and root with the Docker socket can do anything
anyway. The signature check is the boundary, not the sandbox: a probe process taken over at runtime is already
root on that server (review M1).

The new `sentinel-probe-update.service` (root, `ReadWritePaths=/opt/sentinel-probe`) runs the **updater**. A `.path`
unit starts it when `state/update/ready` appears, and a 5-minute timer starts it for the watchdog. The updater checks
the signature again itself, because it does not trust what the poll service wrote.

Plain-user installs have no systemd. There, the cron line runs `sentinel-probe-updater.py tick` before each probe run.

### 4.2 Steps

1. **Offer.** On a poll, Sentinel picks the target for this server: an open "Update now" request (kind `manual`), or
   with auto-update the newest release that passed the canary rule (kind `auto`, §4.4). If the target is newer than
   what the probe reports, Sentinel adds the header `X-Probe-Release: <seq>; kind=<manual|auto>`. A header, because 1.x
   probes reject any extra key in the JSON body.
2. **Download.** A probe ≥ 1.2 whose local `updates` allows that kind (`auto` takes both, `manual` only `manual`) fetches
   `GET /api/probe/v1/releases/<seq>/{manifest.json,manifest.sig,sentinel-probe.py}`: token auth, 2 MB cap, https only.
3. **Check.** The probe verifies the signature, then checks:
   - `seq` higher than `release-seq` and not in `bad-seq`;
   - `min_from_seq`;
   - `min_python` against the running interpreter;
   - the file's sha256 and size.

   It then writes the three files plus `ready` into `state/update/`.
4. **Swap.** The updater verifies again, copies to `releases/<seq>/` (0755, root), runs
   `current/sentinel-probe.py selftest`, swaps `current`, writes `state/release-seq` and
   `state/pending.json = {seq, previous, deadline: now+N}`, and starts one `collect --kind audit`.
5. **Confirm.** The new probe writes `state/confirmed-<seq>` after both a successful poll (HTTP 200) and a successful
   upload. Sentinel sees the new version through `X-Probe-Status` and the bundle identity.
6. **Report.** Every step (offered, downloaded, refused + reason, swapped, confirmed, rolled back) goes back in the
   poll status. Sentinel writes them to `probe_updates` and to the server timeline.

`selftest` checks, in this order:
- the file imports;
- `config.json` loads;
- the state dir is writable;
- a dry-run bundle can be built with a small budget;
- Sentinel answers `GET /api/probe/v1/hello`.

### 4.3 Automatic rollback

N = **1 hour** (decided; poll runs every minute and the forced audit upload runs right after the swap, so a healthy
release confirms within minutes; the hour leaves room for a slow first upload and short network outages).

The updater puts `current` back to `previous` in two cases:
- `selftest` fails;
- the watchdog finds `pending.json` past its deadline and no `confirmed-<seq>`.

In both cases it then adds the seq to `bad-seq` and logs the reason. The old version reports `rolled_back: <seq>`, and
Sentinel mails the superuser and turns auto-update off for that server until someone acts.

The watchdog is the updater, not the new code, so a release that cannot start at all still rolls back.

### 4.4 Who may update, and how fast

| Control | Where | Default |
|---|---|---|
| `updates` | probe local `config.json` (the server's own policy; Sentinel cannot change it) | `auto` on Redwood servers (redwood-staging, meridian, birch); `manual` on client servers (= Alix's "`allow_update: false` by default": no automatic update, only "Update now"); `off` refuses everything |
| "Update now" (to X) | server probe page, superuser or server manager, **TOTP**. Stores a one-shot request (`probe_update_requests`); the probe picks it up on its **next poll** (≤ 1 min) and updates. Accepted by `manual` and `auto` probes; refused by `off` (the UI then shows "this server's config forbids updates") | — |
| Auto-update toggle | server probe page, superuser, **TOTP** to turn on | off |
| Canary | auto-update offers a release only after it has been confirmed on the canary server (`SENTINEL_PROBE_CANARY`, default redwood-staging) and has run 24 h there; a release rolled back on any server is never offered automatically. **Alix, 2026-11-25:** auto-update stays off for now (`SENTINEL_PROBE_AUTO_UPDATE`, default off: no toggle on the page, the route answers 404, configs get `manual`); updates go by "Update now" | — |
| `needs_reinstall` releases | never offered; the UI shows the reinstall command | — |

`manual` vs `auto` is policy, not security: a broken-into Sentinel can label any offer `manual`. What it still cannot do
is offer code Alix did not sign, or an older seq. A request that the probe refused (`off`, `bad-seq`, check failed) is
closed with the reason, and the button shows it.

### 4.5 UI

**Probe releases** (superuser) lists every release with its seq, version, date, changelog, the number of servers on it
and the number of rollbacks. It also has the upload and yank buttons.

**Server → Probe** shows:
- what is installed (version, seq, sha256, Python, install kind root/user, capability report from 1.1, blind spots);
- the target version (dropdown of non-yanked releases, newer than installed, with the changelog shown under each);
- the "Update now" button (TOTP; shows "waiting for the next poll" until the probe takes it, then its result) and the
  auto-update toggle;
- the local `updates` policy the probe reports (`off` / `manual` / `auto`);
- the history from `probe_updates`;
- the "Generate new key" button.

The UI says plainly: "the probe accepts only releases signed by Alix's key; Sentinel cannot change the code".

## 5. Install command and "Generate new key"

The token is never stored in plaintext. Today Sentinel keeps only `sha256(token)`, and that stays.

**At server creation** (superuser only), a one-time page shows:
- the token, the install command for the chosen kind (root/systemd, root/old systemd, plain user/cron) and the
  release-key fingerprint;
- a note: "this page will not show the token again".

The command:
```
curl -fsS https://sentinel.preview.example/probe/install-<seq>.tar -o /tmp/sp.tar && tar -xf /tmp/sp.tar -C /tmp/sp \
  && sh /tmp/sp/install.sh --server <slug> [--user|--systemd-old|--python …]
```

`install.sh` asks for the token on stdin with echo off, so the token never ends up in shell history or `ps`. It also
verifies the release signature: with its bundled updater, plus `openssl` when that exists.

The first install trusts what Sentinel serves. That is why the page shows the release-key fingerprint, which Alix
compares with the one on his laptop (`tools/probe-release.sh fingerprint`). Alix attends every first install anyway.

**"Generate new key"** (superuser or server manager, TOTP):
1. It calls the existing `servers.rotate()`, so the old token stops at once. That is the right behaviour when a token
   leaks, and harmless for a reinstall.
2. It shows the new token once, with two commands:
   - `sentinel-probe.py set-token`: asks on stdin, rewrites `config.json` 0600 atomically, runs `selftest`;
   - for a probe that is gone, the full install command above.
3. It writes the audit row "server token rotated".

The server shows "waiting for the probe with the new key" until the first poll arrives.

### 5.1 Server names (decided with the roles answers)

- **Display name** = the server's real hostname or its main domain (e.g. `oakdale.example`). This is what mails, logs, pages
  and the Fleet show, everywhere an IP is shown today.
- **Alias** = Alix's reference name (`oakdale_prod`, `redwood_docker_birch`), shown small next to the display name and
  searchable. New column `servers.alias`.
- **Slug** is fixed at creation (URLs, `data/inbox/<slug>`, token binding, log paths) and never renamed.
- The probe already reports what the UI needs to **suggest** a display name, no probe change:
  - `identity().hostname` (`socket.gethostname()`, `probe/probe.py:143`) in every bundle's `meta.json`, stored as
    `runs.hostname` and in `servers.probe_info`;
  - the `server_name`s of the web vhosts (vhosts collector) and the certificate names (cert dirs);
  - the address the probe connects from (`servers.address`).
  The edit form offers these as choices ("suggested: host2.tallpine.example, tallpine.example"); a human picks one.

## 6. Rollout order for the probe itself

1. **Probe 1.1** (`probe-1.1`, a1b7d1f, reviewed, 428 tests):
   1. Merge, then deploy Sentinel **first**, because the 1.0 receiver rejects `capabilities.json`.
   2. Reinstall on meridian, compare its project list with 1.0 (35 projects), then birch.
   3. Check the capability report on the Servers page.
2. **Probe 1.2 = first updatable version** (layout of §4.1). Reinstall manually on meridian and birch, once.
3. **redwood-staging moves onto the probe** (§7).
4. From then on, every new version goes through the UI: redwood-staging (canary) → meridian → birch → clients.

## 7. redwood-staging: from the old collectors to the probe

Today redwood-staging uses:
- `collector/sentinel-collect.py`, run by `deploy/sentinel-scan.sh` (Trivy on the host, `data/inbox/`);
- `collector/sentinel-audit.py` as root, hourly, with the request-file actions (`data/host/requests` → `results`) and
  the nginx-proxy geo-map ban;
- CrowdSec in the `sentinel-crowdsec` container.

Steps:
1. **Parity check.** Check what the probe lacks compared with `sentinel-audit.py`: lynis, cert dirs, fail2ban, the
   `proxy_container` option. It already has the `nginx-proxy` ban method. Add whatever is missing to the probe before
   switching.
2. **Shadow week.** Install the probe as root with `actions: []` and `ban: none`, reporting to a temporary server
   `rs-shadow`. Compare packages, images, projects, keys, checks and findings counts with server 1 for a few days.
   Differences are bugs.
3. **Switch.**
   - Give server 1 a token (today `by_token` excludes `LOCAL_SERVER`; allow it).
   - Set the probe config: `actions` = the current kinds, `ban: nginx-proxy`.
   - Disable `sentinel-audit.timer` and the request-file path, keep the Trivy scan path (the remote scanner already
     handles bundles), and delete `rs-shadow`.
   - `is_local` stays: it now means "Sentinel runs here" (CrowdSec, the `host:checks` AI key), not "data comes from the
     old collector".
4. **Fallback until the probe is clearly as good** (decided: no fixed date). The old units stay installed but
   disabled. They and the request-file code are removed in a cleanup branch only when every item of this checklist is
   ticked on the server page (Alix ticks the last one):
   - [ ] packages, kernel, running images and lockfiles: same targets and findings counts as the last old run (± items
     explained in the shadow report);
   - [ ] host checks: every check id of `hostaudit.checks()` present with the same status;
   - [ ] SSH keys, logins, cert dirs, lynis, fail2ban, firewall, open ports: present in the probe bundle;
   - [ ] all 4 action kinds + key removal ran once through the probe on redwood-staging (ban of a test IP via
     `nginx-proxy`, unban, restart of a test container, update_container dry case, key removal of a test key);
   - [ ] 7 consecutive days with every hourly upload on time and no probe error;
   - [ ] Alix confirms.

## 8. Part 5: attack detection on the other servers

### 8.1 What can be read where

| Server | Root | Web access logs | SSH/auth | Container logs |
|---|---|---|---|---|
| redwood-staging | yes | nginx-proxy (docker) | journald | yes |
| meridian | yes | host nginx `/var/log/nginx/*` | auth.log/journald | yes |
| birch | yes | apache2 `/var/log/apache2/*` + nginx-proxy container | auth.log | yes |
| juniper | yes | nginx | auth.log | — |
| fernhill ×2, maplewood (cPanel) | no | per-domain logs in `~/access-logs/` (cPanel domlogs) — **to confirm** | **no** (`/var/log/secure` is root 0600); `last` from wtmp shows successful logins only | — |
| oakdale, tallpine | no | `/var/log/nginx` is `root:adm 0640` → only if the user is in `adm`, or the site writes logs in the home — **to confirm** | **no**; wtmp only | — |

A CrowdSec agent could not read those logs either: on the plain-user servers it is not installable at all (no root),
and it would see nothing more. That decides most of the comparison.

### 8.2 Options

| | A. Probe ships log slices, central CrowdSec | B. CrowdSec agent per server → central LAPI | C. Hybrid |
|---|---|---|---|
| Install on client | none (probe already there) | CrowdSec package + hub + agent registration (`cscli lapi register`, `cscli machines validate`); root needed | B only where root and real-time matter |
| Plain-user servers | works for whatever logs the user can read | **not possible** | A there |
| Detection delay | ship interval: 1 min when there are new lines (with the poll) → 1–3 min | seconds | — |
| Inbound exposure on Sentinel | none new (same HTTPS push) | LAPI port 8080 open to the internet + TLS; a rogue machine "can push arbitrary alerts" (CrowdSec docs) | some |
| Footprint on client | small Python read + gzip each minute | a resident Go daemon + parsers + hub updates on every server | — |
| Bandwidth | busy Magento shop ~0.2–1 M lines/day ≈ 50–250 MB raw ≈ 5–25 MB/day gzip | alerts only (tiny) | — |
| Storage on Sentinel | 30 days raw per server (≈ 150–750 MB gzip for a busy shop) | none | — |
| AI night log review / timeline | same slices feed it | needs logs anyway | — |
| Upgrades | one central CrowdSec (already running v1.8.2) | N copies to keep current | — |

Delay does not matter here. Every ban is proposed and approved by a human with TOTP, so 1–3 minutes changes nothing.

### 8.3 Recommendation: A now; C only if a future server needs it

Ship logs with the probe and run one central CrowdSec on redwood-staging. This is CrowdSec's own "Log Centralization"
pattern (docs.crowdsec.net/u/user_guides/log_centralization), with our HTTPS push instead of plain syslog. An agent
per server (B) would be added for one server only if both are true:
- it has root and very high traffic (over the daily cap in §8.4);
- Alix later wants automatic bans within seconds.

Today no server meets both.

### 8.4 Design of A

**Probe side** (new collector `logs`, runs with every poll):
- Sources come from the local config (`logs: [{"type": "nginx", "path": "/var/log/nginx/*access*.log"}, …]`). The
  install proposes them from what it finds, and Alix confirms. Types: `nginx`, `apache2`, `syslog` (auth.log, secure,
  `journalctl -u ssh*/sshd -o short-iso` output), `docker` (a container's `*-json.log` unwrapped to plain lines,
  root only).
- **Offsets:** per file `(inode, offset)` in `state/logs.json`. On rotation (inode changed) the probe first finishes the
  rotated `.1` file, then starts the new one. The first run starts at the end of the file, minus the last 24 h at most.
- **Budgets:**
  - per run: 20 MB raw / 200 k lines;
  - per day: 100 MB gzip per server (default, settable per server; Alix 2026-11-24);
  - spool for failed sends: 50 MB.
  - Sentinel side: **100 GB total** for `data/remote-logs` on redwood-staging (decided). The nightly job deletes the
    oldest archives first when the total passes 100 GB, even before 30 days, and says so on the status page and in the
    digest ("logs of <server> kept only N days").

  Over budget, the probe skips ahead and reports a **gap** (shown on the server page), never a hang.
- **Line hygiene** before sending:
  - at most 8 KB per line, control characters replaced, nothing but full lines;
  - `Cookie:` / `Authorization:` fields dropped if a custom log format contains them;
  - values of query parameters named `password|pass|token|key|secret|code` masked.

  The rest of the query string stays (decided): CrowdSec's SQLi/XSS/path-traversal scenarios need it.
- `POST /api/probe/v1/logs`: gzip NDJSON `{source_id, type, file, lines: [...]}`, at most 10 MB per request, 1 request
  per minute per server. Separate from the bundle upload and its 5-minute limit.

**Sentinel side:**
- Appends the lines to `data/remote-logs/<slug>/<type>/<source_id>-<YYYY-MM-DD>.log` (app user, 0640). A nightly job
  gzips files older than today into `archive/`, which CrowdSec does not read, and deletes raw archives after
  **30 days**.
- The `sentinel-crowdsec` container mounts `data/remote-logs` read-only. One acquisition file per type:
  ```yaml
  filenames: [/remote-logs/*/nginx/*.log]
  labels: {type: nginx}
  use_time_machine: true      # take the time from the log line, not the read time (shipped logs arrive late)
  ```
  Context file `contexts/sentinel.yaml` adds `log_file: [evt.Line.Src]` (the server comes from the path). Check with
  `cscli explain` that `evt.Line.Src` carries the path.
- The existing `crowdsecurity/*` collections and `crowdsec/scenarios/*` apply as they are, and redwood-staging's own
  sources stay unchanged.
- `cs_alerts` gets `server_id`, derived from the alert's `log_file` path (`/remote-logs/<slug>/…`, local otherwise). An
  unknown slug is dropped.
- These become per-server: Threats, the IP dossier, the timeline, mails (`[meridian] SQL injection attempt …`). The
  "CrowdSec is local only" rule in `web.py`, `timeline.py` and `ipdossier.py` goes.
- A block proposal targets the server the alert came from. When one IP hits several servers, there is a single
  proposal "ban on meridian, birch" with one TOTP approval, and the existing probe `ban_ip` runs on each server.
- **Retention:** raw logs 30 days. `cs_alerts` and `events` 1 year, then a nightly purge (new).
- **Trust:** a compromised server (oakdale) can send made-up lines. The only effect is false alerts about IPs on **its
  own** server page. Proposals for it still need TOTP, and protected IPs stay protected.

**Privacy:** access logs hold client visitors' IPs and URLs (personal data under GDPR). Alix decided: collect without
asking the client. The safeguards stay:
- 30-day raw retention;
- logs visible only to the superuser and that server's manager;
- no request bodies or cookies;
- masked secret parameters.

No contract/DPA change is needed: Alix decided log monitoring is not part of the maintenance contracts.

## 9. Compromised host as plain user (oakdale)

The install is plain user `oakdale` with a cron line, `actions: []`, `ban: none` and `updates: manual`. There is no root
there: `sudo -n` allows only nginx reload/restart/`-t`, which the probe never uses. A new `indicators` collector runs
hourly. By default it sends metadata, the matched pattern, a snippet of at most 200 characters and a sha256, and never
runs project code (no `bin/magento`, no PHP).

Two per-server switches in the local `config.json`, **off by default, on for oakdale** (decided):
- `indicators.send_samples: true` — for a file flagged as a likely webshell, send its first **64 KB** (once per
  sha256) so it can be analysed on Sentinel. Stored 0600 under `data/samples/<slug>/<sha256>`, shown as text only
  (never served as a file with a PHP/HTML type), 30-day retention.
- `indicators.magento_db: true` — read the Magento DB **read-only** for injected scripts: the probe reads `app/etc/env.php`
  as text (a strict parser for the `'db' => ['connection' => ['default' => [...]]]` array; it never includes or runs
  the PHP), connects with the `mysql` client using a temporary 0600 option file (password never on the command line,
  file deleted after), and runs only fixed `SELECT`s on `core_config_data` (`design/head/includes`,
  `design/footer/absolute_footer`, `*/head/*script*`), `cms_block.content` and `cms_page.content`, looking for
  `<script` with external hosts, `eval(`, `atob(`, `String.fromCharCode` and known skimmer domains. It sends the path/
  identifier, the matched pattern and a 200-character snippet; the credentials never leave the server. A session
  `SET SESSION TRANSACTION READ ONLY` is issued first; a statement other than SELECT is a bug and the code has no other.

| Area | What the probe looks at | Why |
|---|---|---|
| Crontab | `crontab -l` of its user, diffed against the last run. Flags `base64`, `curl\|wget … \| sh`, `/dev/tcp`, `nc`/`socat`, `nohup`, `@reboot`, hidden paths, `/tmp`/`/dev/shm` | the known reverse-shell cron |
| Other persistence | `~/.bashrc`, `~/.profile`, `~/.ssh/authorized_keys`, `~/.config/systemd/user/`, `~/.local/bin`, `atq`: diff and hash | survives a cron clean-up |
| Processes | `/proc/*/cmdline` of all users (readable unless `hidepid`). For its own user also `exe`/`cwd`: deleted binaries, cwd in `/tmp`/`/dev/shm`, interpreters with one-liners, names that imitate kernel threads, long CPU use (miners) | shells and miners running as `oakdale` |
| Network | `ss -tn` established/listening; process names for own processes only. Outbound to unusual ports, listeners not in `expected_ports` | reverse shells, C2 |
| Web root (`~/www`) | PHP files new or changed since last run (mtime/ctime, sha256 baseline, excluding `var/`, `generated/`, cache). PHP inside `pub/media`, `pub/static`, upload dirs. Patterns `eval(base64_decode`, `gzinflate`, `str_rot13`, `assert($_`, `$_(POST\|GET\|REQUEST\|COOKIE)[…](`, `preg_replace` with `/e`, `create_function`, very long base64 lines. `.htaccess` / `.user.ini` with `auto_prepend_file`. Changed `index.php`, `pub/index.php`, `app/etc/*.php` (hash only, never content) | webshells, loaders, skimmer injectors |
| Temp dirs | executables or scripts owned by the user in `/tmp`, `/var/tmp`, `/dev/shm` | dropped tools |
| Logins | `last` (wtmp, readable), unknown source IPs | who logs in as `oakdale` |
| Logs (§8) | whatever access logs the user can read | the attacks themselves |

The findings appear as an "Indicators" section on the server and project pages, each item with an **acknowledge**
button. The data is marked "this server is compromised, the probe's data can be faked". The attacker runs as the same
user and can read the token, change the probe or remove its cron line. Sentinel alerts when the heartbeat stops or the
probe file's sha256 changes without a release.

Patterns start from `docs/ideas/research/sansec-shield-rules.md` and stay a list in the probe, updated by signed
releases.

## 10. Build order (branches)

| # | Branch | Contents | Depends on |
|---|---|---|---|
| 1 | `probe-1.1` (exists) | merge → deploy Sentinel → reinstall meridian, birch; project list check | — |
| 2 | `probe-signing` | `tools/probe-release.sh`, pure-Python RSA verify + tests against OpenSSL signatures, `probe_releases` table, upload/yank page + CLI, changelog view, release key setting | 1 |
| 3 | `probe-updater` | install layout §4.1, `sentinel-probe-updater.py`, update unit/path/timer, `X-Probe-Release`, download endpoints, `selftest`, `probe_updates`, server probe page (manual update with TOTP, auto-update toggle, canary rule), rollback mail. Probe 1.2 reinstalled on meridian/birch | 2 |
| 4 | `probe-install-keys` | one-time install page, `install.sh` token prompt + signature check, plain-user/cron install (`~/.sentinel-probe`, tagged cron line, uninstall), "Generate new key" + `set-token` | 3 |
| 5 | `staging-on-probe` | parity items, shadow server, switch server 1 to a token, retire `sentinel-audit` timer and request-file path (removal only when the §7 checklist is complete) | 3 |
| 6 | `logs-part5` | probe `logs` collector, `/api/probe/v1/logs`, storage + retention jobs, CrowdSec acquisition + context, `cs_alerts.server_id`, per-server Threats/dossier/timeline/mails, multi-server block proposal, 1-year purge. Rollout: meridian → birch → redwood-staging | 3 (5 for redwood-staging) |
| 7 | `probe-indicators` | oakdale collector §9 + Indicators section + acknowledge | 4 |
| 8 | client rollout | oakdale first (observe-only, plain user), then fernhill_staging, fernhill_prod, maplewood, tallpine, juniper; tidewater once the origin IP is known. Each one needs Alix's OK | 4, 6, 7 |

Branches 2 → 3 must stay in order. Branches 4, 5 and 6 can run in parallel after 3.

## 11. Decisions (Alix, 2026-11-24)

1. Only Alix signs. Key in `~/.ssh/sentinel/` (dir 0700, file 0600, passphrase); Alix copies it to a USB stick himself.
2. Auto-update keeps the 24 h canary rule (canary = redwood-staging; auto-update itself is off for now, Alix 2026-11-25); client servers default to no automatic update (`updates:
   manual`); every server has an "Update now" button (TOTP) taken by the probe on its next poll.
3. Rollback window: 1 hour.
4. Query strings kept, secret-looking parameters masked. Log disk budget on redwood-staging: 100 GB total.
5. oakdale: 64 KB webshell samples and read-only Magento DB checks — both per-server switches, off by default, on for oakdale.
6. No contract/DPA line (not part of maintenance).
7. The old collector on redwood-staging goes only when the probe clearly does everything it does: the §7 checklist, no
   fixed date.
8. Server display name = real hostname or main domain; Alix's names become an alias; slug fixed (§5.1).

## 12. Open questions

1. Daily log cap: 100 MB gzip per server default (decided by Alix). Flagged oakdale samples kept 30 days (decided).
