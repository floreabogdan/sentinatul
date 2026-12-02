# Sentinel audit: mail noise, UI and the local AI (2026-11-27)

Read-only audit. Sources: the mails in Alix's inbox (23–27 Nov), read-only queries on the production
database (2026-11-27 about 08:10 UTC), and the code at this commit. Nothing was changed on any server.
Items marked *unverified* were read in code but not confirmed at runtime.

Two implementation plans come out of it:

- [2026-11-27-false-alarms.md](../superpowers/plans/2026-11-27-false-alarms.md): stop the wrong events at the source.
- [2026-11-27-mail-policy.md](../superpowers/plans/2026-11-27-mail-policy.md): fewer mails for the true ones, and triage from the mail.

The UI and AI findings (sections 4 and 5) are a ranked backlog, not yet a plan.

## 1. Verdict

Most of the mail is wrong or repeated, not too sensitive. Five causes produce almost all of it, and each
has a small fix at the source. Mail policy comes second: once the false events are gone, the remaining
ones should be mailed once, grouped, with a link that lets the reader close them.

Nobody has ever triaged or muted anything: the `triage` and `mutes` tables have 0 rows. The reminder mail
asks for a triage state but links to a page where the control is a small chip, so the request cannot be
followed from the mail.

## 2. Mail: what was sent and why

### 2.1 Numbers

SMTP2GO free plan: 1,000 mails a month and 200 a day
([SMTP2GO support](https://support.smtp2go.com/hc/en-gb/articles/223087947-Free-Plan)). Sending stops at
the monthly cap.

| Measure (production) | Value |
|---|---|
| Event-mail batches per day (server × round) | 24 Nov: 5, 25 Nov: 10, 26 Nov: 18, 27 Nov by 08:10 UTC: 31 |
| Batches in 7 days, per server | meridian 23, redwood-staging 18, birch 16, juniper 3 |
| Recipients per server | redwood-staging 5, juniper/oakdale/fernhill/maplewood 3, meridian and birch 1 (28 pairs in total) |
| Reminder mails, first morning (27 Nov) | 40 (Alix 18, Nicu 7, Robert 6, Tavi 6, Marco 3) |
| Events inside those reminders | agent_scan 40, vuln_escalated 24, malicious_package 19, root_login 7, exposure_found 7, port_opened 5 |
| Triage rows / mutes | 0 / 0 |

Estimate: about 240 mails in the last 7 days (event batches × recipients as an upper bound, plus reminders
and daily digests). That is the whole monthly allowance in a month, and the daily count doubled three days
in a row. The estimate is rough because event mails and digests are written nowhere: only reminders and
approval mails reach `mail_log`.

### 2.2 Causes

| # | Mail seen | Cause | Real? | Fix |
|---|---|---|---|---|
| 1 | "Malicious package compat-data 7.29.7 …" (critical, 10 events, 19 reminder lines) | The probe drops the npm scope for image scans ([imagelibs.py:206](../../probe/imagelibs.py#L206)), so `@babel/compat-data` is matched against a malware package called `compat-data`. `fs 0.0.1-security` is npm's own placeholder. The same lost scope makes Trivy look up CVEs under the wrong npm name for libraries found in images. | No | false-alarms task 1 (server, works with the current probe) and task 8 (probe) |
| 2 | "CVE-2025-54236 on juniper (P1): CISA saw it exploited" (3 servers, several times) | Mage-OS 3.6.0 and 4.0.0 are checked as Magento 2.4.9. The advisory lists `2.4.9` as a single version with no range; the code already calls this "probable" ([magentoadv.py:301](../../sentinel/magentoadv.py#L301)) but still raises P1, a high event, a reminder and a digest line. | No on juniper, pinecrest, mageb2b, oakdale. **Yes on elmwood**: demo 2.4.8-p1, search_v2 2.4.7-p3, demoold 2.3.3. | false-alarms task 2 |
| 3 | "Automated scan in progress from 172.71.131.170" (23 high events, 40 reminder lines) | All 23 addresses are Cloudflare edges. nginx on elmwood logs Cloudflare's address because `real_ip` is not configured there; Sentinel has no CDN list ([agentscan.py:169](../../sentinel/agentscan.py#L169)). | No | false-alarms task 3, server checklist 3.1 |
| 4 | "Old TLS versions accepted", "No HTTPS on this site … not on every address" (91 medium events, one mail with 39) | The exposure check tests Cloudflare's edge addresses and reports the zone setting as a site fault; one unreachable address counts as "no HTTPS" ([exposure.py:522](../../sentinel/exposure.py#L522)). | Partly (zone setting) | false-alarms task 4, server checklist 3.1 |
| 5 | "New public listener udp/53998" on Birch, every 4 hours (13 high events) | A root-owned UDP client socket on a random high port. The check is a set difference against the previous audit and ignores the process name it already has ([hostaudit.py:603](../../sentinel/hostaudit.py#L603)). | No | false-alarms task 5 |
| 6 | "Container unopim-unopim-q-1 is restarting" hourly (13 events) | The event fires every time the restart counter grows ([health.py:243](../../sentinel/health.py#L243)), not once when the loop starts. | Yes, but one mail is enough | false-alarms task 6, server checklist 3.1 |
| 7 | "Root logged in over SSH from 66.77.77.30 (Redwood VPN)" (6 high events) | Severity is the constant "high" ([hostaudit.py:575](../../sentinel/hostaudit.py#L575)). The login method, the key's owner and the trusted network are collected and not used. These were key logins, not passwords (juniper: key `alix@Alix`). | True, not urgent | false-alarms task 7 |
| 8 | "Still not looked at: …" 30 minutes after every high event | By design ([nudges.py:163](../../sentinel/nudges.py#L163)); it doubles every false alarm above. | — | mail-policy task 3 (reminders only for critical events) |
| 9 | The same CVE as three event mails, three reminders and three digests | One event per server ([escalate.py:155](../../sentinel/escalate.py#L155)); one mail per server and recipient ([mailer.py:517](../../sentinel/mailer.py#L517)). | — | Not planned yet: the measured cases were false matches (cause 2). Measure again from the mail ledger (mail-policy task 1) after both plans are live. |

### 2.3 The two Magento modules

- The GitHub repo is the Composer package `redwood/module-disable-custom-option-file-upload` 2.0.0
  (module `Redwood_DisableCustomOptionFileUpload`). It rejects dangerous extensions and PHP/ASP tags in
  custom-option file uploads.
- **It is not installed on juniper**: it is neither in `composer.lock` nor in `app/etc/config.php`. juniper has
  only `redwood/module-core`, and no Aquive or Sansec package in `vendor/`.
- juniper does not need it for this CVE: Mage-OS 3.6.0 is past the fixed releases. The alert was wrong
  because of the version match, not because a mitigation was ignored.
- Sentinel has no automatic notion of "this CVE is mitigated by an installed module", and the plans do
  not add one. What exists covers the need: "Accept risk" on the CVE page, with a reason ("mitigated by
  package X") and an expiry date; an accepted finding leaves the digest and raises no event. A table of
  CVE → mitigating package would have to be kept by hand and would hide a finding with no person behind
  the decision. I did not verify that the Redwood module covers CVE-2025-54236 (it filters custom-option
  file uploads, which is one of the known attack paths, not the session flaw itself), and the name of the
  session module is still open.

## 3. What to install or configure

Position kept from the roadmap: no second heavy agent (Wazuh, Falco, osquery) and no CrowdSec bouncer.
Everything below is configuration or a small probe change.

### 3.1 On the servers (a person does these; each needs Alix's OK)

| Server | Change | Removes |
|---|---|---|
| elmwood (meridian) | Install [nginx-proxy-realip-cloudflare.conf](../../deploy/nginx-proxy-realip-cloudflare.conf) in the proxy (`set_real_ip_from` + `real_ip_header CF-Connecting-IP`), as done on redwood-staging on 23 Nov | Cause 3 at the source; CrowdSec and Sentinel then see the visitor |
| Cloudflare zones | Minimum TLS version 1.2; "Always Use HTTPS" on | Most of cause 4 |
| elmwood | `unopim-unopim-q-1`: fix the crash, or cap the policy with `restart: on-failure:5` | Cause 6 |
| elmwood | Patch Magento: demo → 2.4.8-p3, search_v2 → 2.4.7-p8; demoold 2.3.3 has no fix (retire it or keep it off the internet) | The real CVE-2025-54236 findings |
| all with root SSH | `PermitRootLogin prohibit-password`, `PasswordAuthentication no` (the checks exist already) | Password root logins |
| Birch | Find the owner of the changing UDP socket: `sudo ss -ulnp` twice, a few hours apart | Confirms cause 5 |

### 3.2 In Sentinel

| Change | Plan |
|---|---|
| CDN address list (Cloudflare `ips-v4`, `ips-v6`) used by agent scans and the exposure check | false-alarms tasks 3, 4 |
| One medium event per server per 30 days, "Access log shows Cloudflare addresses, not visitors", instead of a scan event per address | false-alarms task 3 |
| "Probable" version matches stay visible but never raise a high event | false-alarms task 2 |
| Exposure: findings that belong to the CDN are low; one event per check for many sites | false-alarms task 4 |
| Listeners: process name in the title, a changing UDP client port waits one audit; container restarts once a day; root logins graded by network, method and key owner | false-alarms tasks 5–7 |
| Every event, digest, reminder and report mail written to `mail_log`; a daily and a monthly limit for the instance; a "Mail" card on `/admin/status` | mail-policy tasks 1, 2 |
| Medium events at most one mail a day per server; reminders only for critical events | mail-policy task 3 |
| Triage link per event in mails, right labels and buttons, link to the mail settings; the triage queue lists untouched events and sets a status on many at once | mail-policy tasks 4, 5 |
| One mail per person for all servers; one event for a CVE on several servers; mute with a condition | not planned, see "Not in this plan" in mail-policy |
| `servers.role` (staging / production / client) | backlog 5.4, item 4 |

### 3.3 In the probe

| Change | Plan |
|---|---|
| Keep the npm scope in the component name (probe 1.9.0; Alix signs the release) | false-alarms task 8 |
| Upload `ip_local_port_range` (key `ephemeral`) | false-alarms task 8 |
| Upload pid and systemd unit per listener | backlog; the process name is already uploaded and is enough for now |
| Upload the proxy's `set_real_ip_from` ranges (already parsed at [sentinel-audit.py:751](../../collector/sentinel-audit.py#L751)) | backlog; Cloudflare's published list covers today's cases |
| Keep sshd `loglevel` in the uploaded settings | backlog (small) |
| Upload the Magento module map from `app/etc/config.php` (today only the 2FA flag) | backlog; needed only for mitigations by module rather than by package |

## 4. UI audit

No dead route, lost server slug or missing anchor was found. The problems are generic link targets,
triage that is hard to reach, and names and counts that disagree.

### 4.1 Links that do not lead where they should

| # | Problem | Where |
|---|---|---|
| 1 | Access events (`root_login`, `login_new_ip`, `ssh_key_added`, `user_added`, `sudo_added`) all link to the whole `/access` page. Routes for the object exist: `/ip/<ip>` and `/access/key?fp=`. | [hostaudit.py:546](../../sentinel/hostaudit.py#L546), [:575](../../sentinel/hostaudit.py#L575) |
| 2 | Nothing links to an event's triage page. The reminder links to the timeline even for one event. | [nudges.py:188](../../sentinel/nudges.py#L188) |
| 3 | Two refs return 404 for non-managers: `/settings#logs` and `/settings/general`. | [remotelogs.py:82](../../sentinel/remotelogs.py#L82), [dnsbl.py:130](../../sentinel/dnsbl.py#L130) |
| 4 | Three feeds print the raw ref without the slug helper, so they open the session's server, which may be another one. | [_m2.html:127](../../sentinel/templates/_m2.html#L127), [threats.html:204](../../sentinel/templates/threats.html#L204), [dashboard.html:133](../../sentinel/templates/dashboard.html#L133) |
| 5 | Event mail buttons are always "Open threats" and "Server access", whatever the event. | [events.html:30](../../sentinel/templates/mail/events.html#L30) |
| 6 | A mail about proposals on several servers links to the first server's Actions page. | [nudges.py:104](../../sentinel/nudges.py#L104) |
| 7 | The muted list links to the unfiltered timeline; the timeline has no kind filter. | [routes/triage.py:213](../../sentinel/routes/triage.py#L213) |
| 8 | The triage page does not link to the object it is about. | [triage.html:22](../../sentinel/templates/triage.html#L22) |
| 9 | Breadcrumb "Fleet" links to `/`, which is Today. | [nav.py:110](../../sentinel/nav.py#L110) |
| 10 | Maintenance events have no ref, so their mail link is the server home. | [maintenance.py:62](../../sentinel/maintenance.py#L62) |
| 11 | Back links probably lose filters: `Referrer-Policy: no-referrer` means the back helper never gets a referer. *Unverified in a browser.* | [web.py:248](../../sentinel/web.py#L248), [nav.py:80](../../sentinel/nav.py#L80) |

### 4.2 Triage and mute are hard to find

- From the mail to a triage state: open the link, go to Activity, find the row by eye, click the chip,
  choose, save. Four clicks or more plus a search.
- The chip exists only on the timeline. Today, the server dashboard, the Access feed and the Threats
  "Events" tab have none.
- `/triage` has no menu entry, and it lists only objects that already have a triage row, so new events
  never appear in the "queue" ([routes/triage.py:71](../../sentinel/routes/triage.py#L71)).
- Today's "Waiting for you" takes only `source='intel'` events ([today.py:116](../../sentinel/today.py#L116)).
  A root login or a new sudo user shows only among the 7 latest events.
- No count of untriaged events anywhere; no bulk action; no grouping (twenty restarts are twenty rows).
- Mute is per event kind per server ([mutes.py:21](../../sentinel/mutes.py#L21)). "Root login from the
  office" cannot be muted without muting every root login.
- The reminder says "nobody opened or triaged", but opening the event does not stop it; only a triage
  state does.

### 4.3 Conflicts

| Kind | Conflict |
|---|---|
| Names | Activity (menu, h1) vs Timeline (title, tab, mail button). Hardening vs Host vs Server. Compromise vs "Signs of compromise". Event vs alert: the events mail is titled "Security alert", while "alert" in triage means a CrowdSec alert. "My mail alerts" and "Notification settings" open the same page. Projects are "areas" in the digest. "Accepted & muted" lists only mutes. |
| Six "handled" states that do not sync | triage status, mute, accepted risk, exposure accept, indicator verdict, inbox snooze/done. Marking a Today item done leaves the event "New", and the reminder still goes out. |
| Counts | Threats badge: high alerts of 24 h, ignoring triage and mutes; the page uses 7 days. Vulnerabilities badge: all P1; Today's "N more P1" excludes KEV. Hardening badge counts `bad`; its tab counts `bad + warn`. |
| Severity | Critical and high share a colour on the web and differ in mail. Low is blue on the web, navy in mail. Critical events get no colour on Today. The mail subject counts critical as "high". P1–P4 and critical/high/medium sit side by side with no legend. |
| Time | Feeds print the time with no zone; other pages say UTC; only the login-IP mail uses Bucharest time. |
| Tables | Pagination on four pages only, sorting on one. `/triage` is cut at 500 and `/urgent` at 300 with no pager. Revoking an accepted risk or a mute has no confirmation. |
| No menu entry | `/triage`, `/accepted`, `/fixed`, `/report`, `/views`, `/host/exposure`. |

### 4.4 Mail templates

- Event mail: no event id, no triage link, no "why it matters / what to do". The intro always says
  "attacks detected by CrowdSec", and the source label defaults to "CrowdSec" for exposure, indicators,
  dnsbl, logs and actions ([events.html:8](../../sentinel/templates/mail/events.html#L8), [:22](../../sentinel/templates/mail/events.html#L22)).
- Subjects do not thread: no `References` or `List-Id`, and the digest subject changes every day.
- Prefixes vary: `[sentinel]`, `[Sentinel]`, `[<server>]`.
- Footer: no link to `/me#mail`, no `List-Unsubscribe`.
- Digest: lacks the fixed version or the upgrade command, and the age of each CVE.
- The login-IP mail hard-codes "until Alix resets it"; the invite mail prints the link twice.

### 4.5 Missing

| Missing | Note |
|---|---|
| Mail log page | The table exists; nothing shows it (mail-policy task 2 adds the last 15 mails and the counts to `/admin/status`) |
| Editor for trusted networks and named IPs | Only the `SENTINEL_TRUSTED_NETS` variable |
| Event filters by kind, severity, text | `/timeline` filters by type, days and triage only |
| Search over events, audit rows and SSH keys | The palette covers pages, servers, projects, CVEs, packages, IPs, people |
| Export (CSV/JSON) | None anywhere |
| Notification preferences per event kind, quiet hours | Four kinds per server today |
| Bulk triage, grouping, a "seen" state | See 4.2 |

### 4.6 Ranked UI backlog

| # | Fix | Size | Covered by |
|---|---|---|---|
| 1 | Per-event triage link in event and reminder mails | S | mail-policy tasks 3, 4 |
| 2 | Triage chip in every event feed; `u()` for every ref | S | open |
| 3 | Access events link to the object (`/ip/<ip>`, `/access/key?fp=`) | S | false-alarms task 7 |
| 4 | `/triage` as a real queue with "New" events; menu entry with the untriaged count | M | queue: mail-policy task 5; menu entry: open |
| 5 | Mute with a condition | M | open (the VPN case is solved at the source, false-alarms task 7) |
| 6 | Bulk triage and grouping by kind on the timeline | M | bulk on the queue: mail-policy task 5; grouping: open |
| 7 | All high and critical events in Today's queue; colour for critical | S | open |
| 8 | Event mail: right source label and intro, buttons by kind, preferences link in the footer | S | mail-policy task 4 |
| 9 | One name per thing (Activity, Hardening, event/alert), one severity palette, "UTC" on every time, the Fleet breadcrumb | M | open |
| 10 | Done on Today sets the triage state (one "handled" state instead of six) | M | open |

## 5. The local AI

### 5.1 What it is

Qwen 35B (IQ4_XS) on llama.cpp, CPU only, 16k context, about 12 tokens a second: one text takes 1–3
minutes, one at a time. One call path, single shot, no tools ([ai.py:452](../../sentinel/ai.py#L452)).
Eleven registered uses (CVE note, host checks, threat, project, update, action, monthly report, safety,
ports, today, mitigation) go through a queue with a cache, a budget and a history. The digest summary
does not: it runs inside the scan job, once per recipient (about 50 s each), with no log
([mailer.py:257](../../sentinel/mailer.py#L257)).

### 5.2 Why the texts are poor

The model writes badly because it is not told what it needs, not because it is small.

| It does not know | Effect seen |
|---|---|
| The server's name and role. The digest prompt is the mail body; the slug appears only inside URLs. | "isolate or patch the aspen-preview-example service" |
| Staging, production or client. The system prompt says staging; two other prompts say production. | Production-grade alarm for a staging box |
| How sure the match is. `findings.status` holds "probable: …" but neither the digest nor the CVE prompt selects it. | "P1, patch now" for the Mage-OS false match |
| Who can patch it (own build, vendor image, OS, hoster). | "prioritize patching" for a third-party GitHub runner image |
| The exact fix, which Sentinel already computes ([fixplan.py:133](../../sentinel/fixplan.py#L133)). | Generic advice |
| Which IPs are trusted, whether a deploy or maintenance window is running. | Alarm for the VPN |
| Tone rules and a glossary. | Alarmist verbs, invented terms |

Language: production runs with `SENTINEL_AI_LANG` unset, so English. The instruction is one soft sentence
with no check on the output, the cache key ignores the language, and the monthly report is forced to
English, so a text in the other language can still come out or stay cached.

Nothing checks an answer except a JSON schema where one is used: no grounding check (a CVE named in the
answer must be in the input), no banned phrases, no feedback button, no stored prompt.

### 5.3 Your four questions

| Question | Answer | Why |
|---|---|---|
| Give it access to something (tools, queries)? | No | No agent loop, 1–3 minutes per call, and a small quantised model plans poorly. Give it the facts in the prompt instead. The one exception worth having later: an "Ask Sentinel" box where it picks one of about 20 fixed read-only queries. |
| Send it the project structure or source files? | No | A 1,200-line file is about 15k tokens: it fills the whole context and takes over 3 minutes to read. It also does not help: the model needs to know the server, not the code. |
| A short project brief and examples? | Yes, the best value | About 400 tokens of brief (what Sentinel is, tone rules, glossary, "a server is not a service") plus 2–3 examples per use, including a calm "nothing urgent" and a "probable match, verify first". |
| Write or review texts with Claude? | Yes, outside the runtime | See 5.5. |

### 5.4 Ranked AI backlog

| # | Change | Size |
|---|---|---|
| 1 | Probable matches stay out of the digest's urgent list (done by false-alarms task 2: they are P3 at most); where one still shows, print "probable match, verify before acting" | S |
| 2 | Facts header in every prompt: server name, role, counts, what repeats from yesterday; strip URLs from the model input | S |
| 3 | `sentinel/ai_brief.md` plus 2–3 examples per use; fix the two prompts that say "production" | S |
| 4 | `servers.role` and a per-target "patched by" (own build, vendor image, OS, hoster) | M |
| 5 | Digest summary as a registered use: once per server and scope, logged, switchable, not inside the scan job | S |
| 6 | Language in the cache key; a stop-word language check with one retry | S |
| 7 | `sentinel/aicheck.py`: grounding (every CVE and package in the answer is in the input), banned phrases, length | S |
| 8 | Digest AI returns JSON (`what_changed`, `why_it_matters`, `confidence`); the first action comes from `fixplan.top_line`, not from the model | M |
| 9 | Store the prompt in the history; a "useful / wrong" button; show the rate on `/admin/status` | M |
| 10 | Golden set: 20 synthetic inputs, validators only, runs in the pipeline without the model | M |

### 5.5 Where Claude is worth using

Fixed texts should be written once by a strong model and reviewed by a person, not generated at
runtime by a weak one.

Without any server data:

- the brief, the glossary, the system prompts, the examples, the banned-phrase list;
- the golden set of synthetic inputs and expected properties;
- the mail copy (event, reminder, digest frame);
- the fixed "what it means / what to do" texts that are missing today: one per event kind
  (`root_login`, `agent_scan`, `vuln_escalated`, `dnsbl_listed`, `ssh_key_compromised`, `intel_*`,
  `probe_file_changed`, `exposure_header_drift`, `yara`), one per host check, one per threat scenario, a
  title for each indicator rule (today the raw id, such as `js-card-exfil`), and the meaning of P1–P4 in
  the mail footer. About 60 short texts.

With server data, which needs your decision because findings would leave the server: a monthly review
of the logged AI answers, to find what the local model got wrong and turn each miss into a new example
or check.

The local model keeps the part only it can do: the per-case text about this server's data, which must
not leave the server.
