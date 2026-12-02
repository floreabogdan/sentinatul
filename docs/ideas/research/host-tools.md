# Host tools Sentinel could add (research, 2026-11-24)

Question: "what other tools could I introduce in the platform to get more information?"
Rules used: runs locally on the server only, free, low CPU/IO, JSON (or easy to parse) output.

How to read this file:
- To stay near 320 lines, each block has 5 lines. The requested fields are merged: line 2 = free + maintained, line 3 = user/root + footprint + old OS notes, line 4 = command + output shape, line 5 = gotchas + source.
- Release dates were read from each project's GitHub release feed (or the site named) on 2026-11-24.
- **NOT CONFIRMED** = I could not confirm it from a primary source today. "from memory" = common knowledge I did not re-read today; test before relying on it.
- I installed and ran nothing. No footprint number here was measured by me. Where a block gives no size/RAM/time, it is NOT CONFIRMED.

## 1. Malware / webshell / rootkit

### Linux Malware Detect (maldet / LMD)
- What it finds: PHP shells, JS injectors, base64 backdoors in web files. About 14,800 MD5, 2,050 HEX and 780 YARA signatures. Can also call ClamAV and YARA / YARA-X.
- Free / maintained: GPLv2, "without restrictions on usage". v2.0.1, 2026-04-29.
- User or root / footprint / old OS: root install (`/usr/local/maldetect`, cron.daily). Users can scan only after root sets `scan_user_access=1` and runs `maldet --mkpubpaths`. README: 10k files in 28 s with the v2 engine (1,217 s in v1.6.6). Knobs: `scan_cpunice=19`, `scan_ionice=6`, `scan_cpulimit`, `scan_max_filesize`. Tested list has AlmaLinux 8-10, Debian 10-12, Ubuntu 20.04-24.04; Ubuntu 16.04 is not listed ("any Linux with bash and GNU utilities"). cPanel paths are auto-detected.
- Command / output: `maldet -r /home/USER/public_html 2` (files changed in 2 days), then `maldet --format json -e SCANID` or `maldet --json-report list`. Shape: `schema_version`, `scanner`, `host`, `reports[]` with per hit: signature, file path, hit type, owner, permissions, quarantine status. Exit code 0 clean / 1 error / 2 hits.
- Gotchas / source: keep quarantine off so Sentinel only reports. On Imunify360 servers it duplicates Imunify. https://github.com/rfxn/linux-malware-detect
### ClamAV
- What it finds: general malware (weak on PHP webshells without extra signatures). Extra free signature sets (SaneSecurity, etc.): NOT CONFIRMED today.
- Free / maintained: GPLv2 (from memory). 1.5.5, 2026-11-18.
- User or root / footprint / old OS: `clamscan` works as a plain user on files it can read. Docs: "Minimum recommended RAM ... 3 GiB+" and 5 GiB free disk; `clamd` can crash on database reload when memory is low. `clamscan` loads the whole database on every start (slow, same RAM for the run). Official .deb needs glibc 2.27+, .rpm needs glibc 2.28+, so they do NOT run on Ubuntu 16.04 (glibc 2.23); only the old distro package is left there.
- Command / output: `nice -n19 ionice -c3 clamscan -r -i --no-summary PATH` and parse lines `path: Signature FOUND`. `--gen-json` only describes file metadata; a JSON result list is NOT CONFIRMED.
- Gotchas / source: too much RAM for small VPS and for LVE-limited cPanel users. https://docs.clamav.net/Introduction.html
### YARA-X (`yr`) + free rules (YARA Forge, signature-base, php-malware-finder)
- What it finds: webshells, hack tools, known malware, by rules you choose. This is the most flexible building block for the probe.
- Free / maintained: YARA-X v1.24.0, 2026-11-20 (licence file "The YARA-X Authors", BSD-style, exact type NOT CONFIRMED); classic YARA v4.6.0, 2026-10-27. YARA Forge builds weekly rule packs core / extended / full from 45+ vetted repos (20261122). signature-base: Detection Rule License 1.1 since 2021-08-13 (use and even sell allowed, keep attribution; a rule can carry its own licence), last commit 2026-11-22. php-malware-finder: LGPLv3, last release 2018, last commit 2023-05-06 = stale.
- User or root / footprint / old OS: plain user is fine (reads files only). Single binary; whether the prebuilt binary runs on glibc 2.23 (Ubuntu 16.04) and inside CageFS is NOT CONFIRMED. Rule pack zips are a few MB (exact size per tier NOT CONFIRMED).
- Command / output: `yr compile -o rules.yarc RULES_DIR` once (centrally), then `yr scan --compiled-rules --output-format ndjson --recursive --cpu-limit 30 --threads 1 --skip-larger 2097152 --timeout 600 rules.yarc /home/USER/public_html`. One line per file: `{"path": "...", "rules": [{"identifier": "..."}]}`; add `--print-meta --print-tags` for more.
- Gotchas / source: plain-text rule files contain webshell strings, so Imunify/ClamAV may flag the rule files themselves (NOT CONFIRMED) - ship compiled `.yarc`. Old rules may need `--relaxed-re-syntax`. Use `--no-mmap` if files change during the scan. https://virustotal.github.io/yara-x/docs/cli/commands/ , https://github.com/YARAHQ/yara-forge , https://github.com/Neo23x0/signature-base
### Loki-RS and THOR Lite
- What it finds: file (and, with privileges, process) scan with YARA + IOC lists, with a score per hit.
- Free / maintained: Loki-RS GPLv3, 2.13.1, 2026-09-27, README says "Status: Beta", side project. The old Python Loki is stale (v0.51.0, 2023-05-18). THOR Lite: free but closed source, needs a signup for a licence file; terms for commercial / agency use are **NOT CONFIRMED** (no EULA text found).
- User or root / footprint / old OS: Loki-RS docs use sudo; file-only scan as plain user NOT CONFIRMED.
- Command / output: `./loki --no-tui --no-procs --folder PATH --jsonl out.jsonl --no-html --cpu-limit 60 --threads 1`. JSONL; levels alert 80 / warning 60 / notice 40.
- Gotchas / source: both mostly wrap the same public rules you can run with `yr` directly. https://github.com/Neo23x0/Loki-RS , https://www.nextron-systems.com/thor-lite/
### rkhunter, chkrootkit, unhide
- What it finds: known rootkit files, hidden processes/ports, changed system binaries.
- Free / maintained: rkhunter - last files on SourceForge 2018-02-24 = dead. chkrootkit - README shows version 0.60 dated "10/11/2026" (0.59 dated "10/11/2025"), alive. unhide - v20240510, last commit 2025-08-12.
- User or root / footprint / old OS: all need root to be useful. Small (chkrootkit tarball 353 KB). In distro repos of Debian/Ubuntu (from memory); AlmaLinux needs EPEL (NOT CONFIRMED).
- Command / output: `chkrootkit -q` (quiet, prints only findings; flag from memory). No JSON in any of the three; text parse only.
- Gotchas / source: known for false positives; Lynis already covers part of this. https://www.chkrootkit.org/README , https://sourceforge.net/projects/rkhunter/ , https://github.com/YJesus/Unhide
### ImunifyAV (free) / Imunify360 CLI
- What it finds: the malware list Imunify already has. On the cPanel servers this is the cheapest signal: no new scanner, just read the results.
- Free / maintained: ImunifyAV scanning is free (cleanup is paid ImunifyAV+). Imunify360 is already paid for on those servers. A stand-alone (no panel) version exists.
- User or root / footprint / old OS: several commands say "Only root can run this command"; whether a plain cPanel user can run the CLI at all is **NOT CONFIRMED**. OS list includes Ubuntu 16.04, 18.04-24.04, Debian 10-13, AlmaLinux/Rocky 8-9.
- Command / output: `imunify360-agent malware malicious list --user USER --limit 500 --json` (default limit is 50), `imunify360-agent malware user list --json`; same with `imunify-antivirus`. Fields seen in the text view: FILE, HASH, TYPE (signature name), STATUS, MALICIOUS, SCAN_TYPE, CREATED, CLEANED_AT, USERNAME.
- Gotchas / source: on user-only servers you need root (or the hoster) to export this by cron. https://docs.imunify360.com/command_line_interface/ , https://docs.imunify360.com/imunifyav/cli/
### Monarx and Wordfence CLI (both: skip)
- What it finds: PHP webshell / malware detection.
- Free / maintained: Monarx is a commercial agent sold through hosting partners; a free tier is NOT CONFIRMED. Wordfence CLI v5.0.6 (2026-09-14): its README says the free version "will reach end-of-life on October 14th, 2026. Existing Free licenses will cease to be valid on that date" and no new free or premium licences are issued.
- User or root / footprint / old OS: not researched further.
- Command / output: none recommended.
- Gotchas / source: Wordfence CLI code is GPLv3 but useless without the signature licence. https://github.com/wordfence/wordfence-cli , https://www.monarx.com/partnerships

## 2. File integrity

### AIDE
- What it finds: every added / removed / changed file against a stored baseline.
- Free / maintained: GPLv2 (from memory). v0.19.5, 2026-10-22.
- User or root / footprint / old OS: meant for root (system paths, database in /var/lib/aide). A user-level run with own config and database is possible in principle (NOT CONFIRMED). Full-disk hashing is IO heavy: limit the paths, run with `ionice`. JSON needs AIDE 0.18+; Ubuntu 16.04 and probably Debian 12 ship older versions (NOT CONFIRMED).
- Command / output: in aide.conf `report_format=json` (or `ndjson`), then `aide --check`. Report lists added, removed, changed entries with the changed attributes.
- Gotchas / source: every package update changes the baseline; needs a "re-baseline after apt/dnf" step or it becomes noise. https://github.com/aide/aide (doc/aide.conf.5)
### Package file verification: `debsums`, `dpkg --verify`, `rpm -Va`
- What it finds: files from OS packages that no longer match the package checksum (a trojaned `sshd`, an edited system script).
- Free / maintained: part of the OS.
- User or root / footprint / old OS: works as plain user for readable files; `debsums --ignore-permissions` treats permission errors as warnings for non-root. Reads every packaged file, so run weekly with `nice`/`ionice`. `dpkg --verify` needs dpkg 1.17.2+ (fine on 16.04). On cPanel/CageFS a user sees a virtual file system, so the result there has little value (NOT CONFIRMED).
- Command / output: `debsums -c` (changed files) or `debsums -ca` (also config files); `dpkg --verify --verify-format rpm`; `rpm -Va`. One line per failed path, with flag letters such as `5` = digest differs (rpm flag meaning from memory).
- Gotchas / source: no JSON; config files changed on purpose must be filtered. https://manpages.debian.org/bookworm/debsums/debsums.1.en.html , https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html
### Git status of deployed code
- What it finds: files changed or added on the server outside a deploy = very strong hack signal for sites deployed from git.
- Free / maintained: git itself.
- User or root / footprint / old OS: plain user, must be the repo owner (new git versions refuse repos owned by another user - from memory). Cheap. Works with the old git on Ubuntu 16.04.
- Command / output: `git -C DIR status --porcelain` and `git -C DIR diff --stat`; also `git -C DIR rev-parse HEAD` and `git -C DIR log -1 --format=%cI`. Shape: 2-letter state + path per line.
- Gotchas / source: needs a per-site ignore list (uploads, cache, generated files) or it is noisy. https://git-scm.com/docs/git-status
### WP-CLI checksums (WordPress sites)
- What it finds: WordPress core and plugin files that differ from the official WordPress.org checksums.
- Free / maintained: MIT (from memory). Version 2.12.0 (date in the feed 2025-05-07, NOT CONFIRMED as release date).
- User or root / footprint / old OS: plain user (the site owner). Single PHP phar. Makes outbound calls to WordPress.org for the checksums (not scanning).
- Command / output: `wp core verify-checksums` and `wp plugin verify-checksums --all --strict --format=json`. Shape: plugin name, file, message.
- Gotchas / source: premium plugins and themes have no public checksums. https://developer.wordpress.org/cli/commands/plugin/verify-checksums/

## 3. Hardening / compliance

### OpenSCAP + SCAP Security Guide (ComplianceAsCode)
- What it finds: CIS / STIG / ANSSI style compliance, hundreds of pass/fail rules.
- Free / maintained: LGPL (from memory). openscap 1.4.6, 2026-10-22; content v0.1.82, 2026-09-01.
- User or root / footprint / old OS: root for meaningful results. Content exists for almalinux9, debian11-13, ubuntu2204/2404/2604, rhel8-10. There is **no ubuntu1604 content**. Run time and RAM NOT CONFIRMED (minutes, CPU heavy from memory).
- Command / output: `oscap xccdf eval --profile PROFILE_ID --results results.xml --results-arf arf.xml --report report.html /usr/share/xml/scap/ssg/content/ssg-almalinux9-ds.xml`. XML: rule id, result (pass/fail/notapplicable), severity, score.
- Gotchas / source: XML only, a parser is needed. On cPanel servers many CIS rules fail by design. Overlaps Lynis. https://github.com/OpenSCAP/openscap/blob/main/docs/manual/manual.adoc , https://github.com/ComplianceAsCode/content
### `systemd-analyze security`
- What it finds: sandboxing score ("exposure") per systemd service.
- Free / maintained: part of systemd.
- User or root / footprint / old OS: runs as plain user for system units (from memory). JSON needs systemd 250+: fine on Debian 12, Ubuntu 24.04, AlmaLinux 9 (versions from memory); not on Ubuntu 16.04.
- Command / output: `systemd-analyze security --json=short --no-pager`. Array of units with name, exposure value and a rating word.
- Gotchas / source: almost every default service scores "UNSAFE"; only useful for your own services. https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html
### kernel-hardening-checker + sysctl baseline
- What it finds: kernel config, boot command line and sysctl values compared to hardening recommendations.
- Free / maintained: GPL-3.0. v0.6.17.1, 2025-11-01; last commit 2026-09-19.
- User or root / footprint / old OS: plain user works, but the tool warns that root-only sysctl values are missing. Pure Python, seconds. Python version needed on 16.04 NOT CONFIRMED.
- Command / output: `kernel-hardening-checker -a -m json` (or `-c /boot/config-$(uname -r) -l /proc/cmdline -s sysctl.txt -m json`). Per check: option name, type, desired value, decision source, reason, result OK/FAIL.
- Gotchas / source: on a hoster kernel (CloudLinux) you cannot fix most findings. A 20-key `sysctl -a` baseline in the custom audit gives 80% of the value. https://github.com/a13xp0p0v/kernel-hardening-checker
- Also (MAC status, was a separate idea): `getenforce` / `sestatus` work as plain user, `aa-status` needs root, fallback `cat /sys/module/apparmor/parameters/enabled` (all from memory, NOT CONFIRMED today). cPanel servers normally run SELinux disabled or permissive - report it as a fact, not an alert.
### Lynis extras
- What it finds: you already run it as root. Extra: a non-root mode for the user-only servers.
- Free / maintained: GPLv3. 3.1.7, 2026-06-25.
- User or root / footprint / old OS: `--pentest` = "Run a non-privileged scan ... Some of the tests will be skipped if they require root permissions". Shell only, so it runs on Ubuntu 16.04. Inside CageFS results describe the cage, not the server.
- Command / output: `lynis audit system --pentest --cronjob --quiet`. Report is a key=value file (`lynis-report.dat`; path for non-root runs NOT CONFIRMED): `hardening_index`, `warning[]`, `suggestion[]`, test ids.
- Gotchas / source: community plugins are few; most plugins belong to the paid Lynis Enterprise (from memory). https://github.com/CISOfy/lynis

## 4. Patch state

### needrestart
- What it finds: services still running old libraries after an update, and a pending kernel reboot.
- Free / maintained: GPLv2 (from memory). v3.11.1, 2026-11-17.
- User or root / footprint / old OS: root to see all processes; as a user it sees only its own. Perl, seconds. In Debian/Ubuntu repos (16.04 has an old version); EPEL for AlmaLinux NOT CONFIRMED.
- Command / output: `needrestart -b` (batch mode never restarts anything). Lines: `NEEDRESTART-KCUR`, `NEEDRESTART-KEXP`, `NEEDRESTART-KSTA` (1 none, 2 ABI-compatible upgrade pending, 3 version upgrade pending), `NEEDRESTART-SVC: unit`, `NEEDRESTART-CONT`, `NEEDRESTART-SESS`.
- Gotchas / source: `checkrestart` (debian-goodies) is the older tool for the same job; not needed if this runs. https://github.com/liske/needrestart/blob/master/README.batch.md
### apt / unattended-upgrades / dnf state
- What it finds: pending updates, whether automatic security updates are on and when they last ran.
- Free / maintained: part of the OS.
- User or root / footprint / old OS: reading is possible as plain user: `apt list --upgradable`, `apt-config dump | grep -i Unattended`, files `/var/lib/apt/periodic/*` and `/var/log/unattended-upgrades/` (log readable by group adm - from memory). `dnf updateinfo --list --security` as plain user and a JSON flag are both NOT CONFIRMED.
- Command / output: above; text only. On cPanel servers also read `/etc/cpupdate.conf` (UPDATES=, RPMUP= ; from memory).
- Gotchas / source: `apt list` prints a "no stable CLI" warning; parse `apt-get -s upgrade` instead. https://dnf.readthedocs.io/en/latest/command_ref.html
- Also debsecan (Debian only): `debsecan --suite bookworm --only-fixed --format packages`; plain user; downloads Debian vulnerability data on each run; no JSON; Trivy already covers it. https://manpages.debian.org/bookworm/debsecan/debsecan.1.en.html
### Ubuntu Pro / ESM, livepatch, KernelCare, kpatch
- What it finds: is the EOL Ubuntu 16.04 server covered by ESM; which live patches are applied.
- Free / maintained: the Pro page seen today says "free for personal use on up to 5 physical machines", enterprises get a 30-day trial - check if an agency fits. KernelCare is commercial (30-day trial). kpatch GPLv2.
- User or root / footprint / old OS: `pro status` reads as plain user (from memory); `ubuntu-advantage-tools` is published for Xenial. `kcarectl --info` needs root (NOT CONFIRMED). CloudLinux servers often already have KernelCare.
- Command / output: `pro status --format json` (choices tabular / json / yaml); `pro api u.pro.security.status.reboot_required.v1`, `pro api u.pro.packages.updates.v1`, `pro api u.pro.status.is_attached.v1` (always JSON). `kcarectl --info`, `kcarectl --uname`, `kpatch list`. A JSON flag for `canonical-livepatch status` is NOT CONFIRMED.
- Gotchas / source: a 16.04 server that is not attached to Pro gets no security updates at all - this one field is worth a red banner. https://documentation.ubuntu.com/pro-client/en/latest/references/api/ , https://docs.tuxcare.com/live-patching-services/
### linux-exploit-suggester
- What it finds: public kernel exploits that match the running kernel version.
- Free / maintained: licence NOT CONFIRMED. Repo moved to The-Z-Labs; v1.2, 2026-02-19 (the one before was 2020); last commit 2026-11-17.
- User or root / footprint / old OS: plain user, one bash script, seconds. Best value on the kernel 4.4 servers.
- Command / output: `./linux-exploit-suggester.sh --checksec` or `--uname "$(uname -a)"` (can run centrally from the uploaded uname). Text only.
- Gotchas / source: the script is full of exploit names and URLs, so AV / Imunify may flag the file (NOT CONFIRMED). Run it centrally on the uploaded kernel string instead. https://github.com/The-Z-Labs/linux-exploit-suggester

## 5. Privilege-escalation surface

### LinPEAS and lse.sh
- What it finds: everything an attacker checks after getting a shell: SUID files, writable paths, credentials in files, kernel exploits.
- Free / maintained: PEASS-ng: GPL, daily builds (2026-11-23). lse.sh: GPLv3, 4.14nw 2023-12-23, last commit 2026-05-03.
- User or root / footprint / old OS: made for plain users. Heavy `find` over the whole disk = minutes and a lot of IO.
- Command / output: `linpeas.sh -o SECTION_LIST` ; `lse.sh -l 1 -i -c`. Coloured text for humans; no JSON from the script itself.
- Gotchas / source: **the LinPEAS README has an "AV bypass" section** - security products do detect it as a hack tool. On Imunify360 servers it can trigger an alert or get the account flagged by the hoster. Do not ship it. https://github.com/peass-ng/PEASS-ng , https://github.com/diego-treitos/linux-smart-enumeration
### Small custom privesc checks (recommended instead)
- What it finds: SUID/SGID files outside a known list, world-writable directories without sticky bit, files with capabilities, cron files / systemd units / PATH directories writable by a non-root user.
- Free / maintained: your own script.
- User or root / footprint / old OS: plain user sees its own view (enough inside CageFS); root sees all. Use `-xdev`, skip /proc /sys /home, run weekly with `nice -n19 ionice -c3`.
- Command / output: `find / -xdev -perm /6000 -type f` ; `find / -xdev -type d -perm -0002 ! -perm -1000` ; `getcap -r / 2>/dev/null` ; `find /etc/cron* /etc/systemd/system -writable` ; `sudo -n -l`. Upload path + mode + owner and diff against the last run.
- Gotchas / source: the value is in the diff ("new SUID file since yesterday"), not in the raw list. Standard find/getcap man pages (not re-read today).

## 6. Crypto / service config (local only)

### ssh-audit
- What it finds: weak SSH key exchange, ciphers, MACs, host key types, known SSH CVEs; policy check.
- Free / maintained: MIT. v3.9.0, 2026-07-04.
- User or root / footprint / old OS: plain user. Pure Python, 1-2 seconds. README: "supports Python 3.10 - 3.14", so it does **not** run on Ubuntu 16.04's system Python. Workaround: the custom audit already uploads `sshd -T`; judge the algorithm lists centrally.
- Command / output: `ssh-audit -j -p PORT 127.0.0.1`. JSON: banner, kex, key, enc, mac lists, `cves`, `recommendations`.
- Gotchas / source: one TCP connection to sshd without login; fail2ban/CrowdSec normally ignore 127.0.0.1 (check the ignore list). https://github.com/jtesta/ssh-audit
### testssl.sh (and sslyze)
- What it finds: TLS protocol versions, weak ciphers, certificate chain problems, known TLS flaws, HSTS and other headers.
- Free / maintained: testssl.sh GPLv2, v3.2.5, 2026-11-04. sslyze AGPLv3, 6.3.1, 2026-03-29.
- User or root / footprint / old OS: plain user. Bash + openssl; works with old system openssl but tests less with openssl 1.0.2 (it normally ships its own binaries - NOT CONFIRMED for 3.2.5). A full run is minutes and hundreds of handshakes per host; time NOT CONFIRMED. sslyze needs modern Python: no on 16.04.
- Command / output: `testssl.sh --ip 127.0.0.1 --jsonfile out.json --severity MEDIUM --warnings batch --quiet https://site.example` (the host name gives SNI, `--ip` keeps it local). Flat JSON list: `id`, `severity`, `finding`, `ip`, `port`, `cve`. sslyze JSON flag NOT CONFIRMED.
- Gotchas / source: it also sends HTTP requests with user agent "TLS tester from ..."; ModSecurity / Imunify may log it, and many handshakes from one IP can look like an attack. Run at most weekly, one host at a time. https://github.com/testssl/testssl.sh
### gixy forks (nginx config analysis)
- What it finds: nginx config mistakes: alias path traversal, SSRF, host header spoofing, missing headers after `add_header`, bad regex.
- Free / maintained: original yandex/gixy is dead (last release 2024-01-06). gixy-ng (dvershinin/gixy): MPL-2.0, v0.2.64, 2026-11-23. gixy-next (MegaManSec): v0.13.0, 2026-11-16, licence NOT CONFIRMED.
- User or root / footprint / old OS: needs read access to the nginx config (often root, or run it centrally on an uploaded `nginx -T` dump). gixy-ng says Python 3.6-3.13 = not on Ubuntu 16.04 (Python 3.5, from memory).
- Command / output: `gixy -f json /etc/nginx/nginx.conf`. Array with `plugin`, `severity`, `summary`, `description`, `reason`, `config`, `file`, `line`.
- Gotchas / source: two competing forks; pick one and pin the version. Best design: probe uploads `nginx -T`, Sentinel runs gixy centrally. https://github.com/dvershinin/gixy , https://github.com/MegaManSec/gixy-next
### Web server config dumps (`nginx -T`, `apachectl -S` / `-M`)
- What it finds: every vhost, listen address, loaded module, TLS setting, `autoindex`, `server_tokens`.
- Free / maintained: part of the web server.
- User or root / footprint / old OS: usually root (reads private key paths and all includes). Not available to cPanel users; use UAPI there (section 10).
- Command / output: `nginx -T 2>/dev/null` ; `apachectl -S` ; `apachectl -M`. Plain text; parse centrally.
- Gotchas / source: the dump can contain secrets (basic-auth file paths, upstream tokens) - redact before upload. Standard commands, not re-read today.
### MySQLTuner
- What it finds: MySQL/MariaDB users without password, anonymous users, wildcard hosts, weak auth plugins, TLS state, plus many performance hints.
- Free / maintained: GPL-3.0. v2.9.4, 2026-11-16.
- User or root / footprint / old OS: needs a DB account with broad read rights (root or debian-sys-maint); a cPanel user's DB login sees almost nothing. Single Perl script, seconds to a minute.
- Command / output: `perl mysqltuner.pl --agent-json --host 127.0.0.1 --user U --pass P`. Findings with impact score 1-10, risk level, SQL fix, rollback; health score split Performance 40 / Security 30 / Resilience 30.
- Gotchas / source: password on the command line is visible in `ps`; use `--defaults-file` (flag from memory). 90% of the output is tuning, keep only the security part. https://github.com/major/MySQLTuner-perl
### Redis, PHP-FPM, `php -i` (custom checks)
- What it finds: Redis without password or bound to all interfaces; PHP settings such as `display_errors`, `expose_php`, `allow_url_include`, `disable_functions`, `open_basedir`; FPM pools running as root or sharing one user.
- Free / maintained: your own script.
- User or root / footprint / old OS: `php -i` and `redis-cli` work as plain user. FPM pool files need root. Instant.
- Command / output: `redis-cli -h 127.0.0.1 CONFIG GET requirepass`, `... CONFIG GET protected-mode`, `... CONFIG GET bind`; `php -i | grep -E '^(display_errors|expose_php|allow_url_(fopen|include)|disable_functions|open_basedir)'`.
- Gotchas / source: never upload the `requirepass` value, only "set / not set". CLI `php -i` can differ from the FPM/web settings. Standard commands, not re-read today.

## 7. Containers (Docker hosts only)

### docker-bench-security
- What it finds: CIS Docker Benchmark checks for the daemon, host config and running containers.
- Free / maintained: Apache-2.0 (from memory). v1.6.1, 2023-12-20 (CIS v1.6.0); last commit 2026-06-04 = slow but alive.
- User or root / footprint / old OS: root (or docker group, which equals root). Shell script, under a minute. Needs Docker 1.13.0+.
- Command / output: `sh docker-bench-security.sh -l /tmp/dbs.log` writes `dbs.log.json` next to it. Per test: `id`, `desc`, `result` (PASS/WARN/INFO/NOTE), `details`, `items`.
- Gotchas / source: run the script directly, not its container image (the image needs many host mounts). https://github.com/docker/docker-bench-security
### Trivy: the scanners you do not use yet
- What it finds: secrets in files, misconfig in Dockerfile / compose / Kubernetes / Terraform files, licences, OS packages of a whole root file system.
- Free / maintained: Apache-2.0. v0.76.2, 2026-11-05.
- User or root / footprint / old OS: plain user for readable paths. Static Go binary (runs on old kernels - from memory). Size and RAM NOT CONFIRMED.
- Command / output: `trivy fs --scanners secret,misconfig --format json PATH` ; `trivy config --format json PATH` ; `trivy rootfs --pkg-types os --scanners vuln --format json /`. JSON: `Results[]` with `Target`, `Class`, then `Secrets[]` / `Misconfigurations[]` (`ID`, `Severity`, `Title`, `Message`).
- Gotchas / source: cheapest win in this file, the tool is already in the platform. Secret scanning of a large web root is slow; limit paths and skip `vendor`, `node_modules`, uploads. https://trivy.dev/latest/docs/
### Grype + Syft, Docker Scout
- What it finds: same job as Trivy (SBOM, then CVE match).
- Free / maintained: Apache-2.0. grype v0.122.1 (2026-11-18), syft v1.57.2 (2026-11-16). Docker Scout free limits NOT CONFIRMED; it is a cloud service.
- User or root / footprint / old OS: static Go binaries, plain user.
- Command / output: `syft dir:/path -o cyclonedx-json > sbom.json` then centrally `grype sbom:./sbom.json -o json`.
- Gotchas / source: only useful as a second opinion to Trivy. Docker Scout sends data to Docker's cloud. https://github.com/anchore/grype , https://github.com/anchore/syft
- Also dockle (AGPLv3, v0.4.15 2025-01-06, only dependency bumps since; needs docker.sock; CIS image checks) and hadolint (GPL-3, v2.15.1 2026-07-31; `hadolint -f json Dockerfile`): `trivy config` already lints Dockerfiles, so both are mostly duplication. https://github.com/goodwithtech/dockle , https://github.com/hadolint/hadolint

## 8. Secrets and code

### gitleaks (and Betterleaks, detect-secrets)
- What it finds: API keys, passwords and tokens in files or git history.
- Free / maintained: gitleaks MIT, v8.30.1, 2026-03-21. Its README says it is "feature complete", future releases are "security patches only", the author moved to Betterleaks (MIT, still v2.0.0-rc.11 on 2026-11-23). detect-secrets v1.5.0, 2024-05-06.
- User or root / footprint / old OS: plain user. Static Go binary.
- Command / output: `gitleaks dir PATH --report-format json --report-path out.json --redact --max-target-megabytes 2`. JSON list: `RuleID`, `Description`, `File`, `StartLine`, `Secret` (redacted), `Entropy`, `Fingerprint`. (`detect --no-git` is deprecated since v8.19.0.) detect-secrets: `detect-secrets scan --all-files PATH`.
- Gotchas / source: always use `--redact`, so Sentinel never stores a real secret. Overlaps `trivy fs --scanners secret`; use one, not both. https://github.com/gitleaks/gitleaks , https://github.com/betterleaks/betterleaks
### trufflehog
- What it finds: secrets, and it checks if they are still valid.
- Free / maintained: AGPL-3.0. v3.100.1, 2026-11-23.
- User or root / footprint / old OS: plain user, Go binary.
- Command / output: `trufflehog filesystem PATH --json --no-verification --no-update`. JSON lines: `DetectorName`, `Verified`, `Redacted`, `SourceMetadata` (file, line).
- Gotchas / source: **verification logs in to third-party services with the found key** (outbound calls from the customer server) - keep `--no-verification`. AGPL matters only if you ship a modified binary as a service. https://github.com/trufflesecurity/trufflehog
### Semgrep CE and Opengrep
- What it finds: code bugs: SQL injection, command injection, unsafe deserialisation, in PHP / Python / JS and more.
- Free / maintained: Semgrep engine LGPL-2.1, v1.186.0, 2026-11-18. Opengrep fork LGPL-2.1, v2.0.0, 2026-11-13.
- User or root / footprint / old OS: plain user, but CPU and RAM heavy on big code bases (numbers NOT CONFIRMED). Better run centrally on a checkout, not on customer servers.
- Command / output: `semgrep scan --config RULES_DIR --json --metrics=off PATH` ; `opengrep scan --config RULES_DIR --json PATH` (same flags, from memory). JSON: `results[]` with `check_id`, `path`, `start.line`, `extra.severity`, `extra.message`.
- Gotchas / source: **licence trap**: Semgrep's own rules are under the Semgrep Rules License v1.0: "You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service." An agency scanning customer code for a dashboard is at risk here. The licence of the opengrep-rules fork is NOT CONFIRMED. Semgrep CE only follows data inside one function/file. https://semgrep.dev/legal/rules-license/ , https://github.com/opengrep/opengrep
- Also Psalm taint mode / PHPStan (PHP) and Bandit (Python, Apache-2.0, 1.9.4, 2026-02-25, `bandit -r PATH -f json`): developer tools that need the project dependencies installed; they belong in each project CI, not in the probe. Psalm/PHPStan flags and dates NOT CONFIRMED. https://github.com/PyCQA/bandit

## 9. Telemetry agents

### osquery
- What it finds: SQL view of the host: processes, listening ports, users, crontab, kernel modules, packages, `file_events` (file integrity through inotify).
- Free / maintained: Apache-2.0 / GPLv2 (from memory). 5.24.1, 2026-10-29.
- User or root / footprint / old OS: `osqueryi` one-shot queries run as plain user with a reduced view; the daemon and `file_events` need root. Watchdog defaults: 200 MB memory, 10% CPU. Binary size and Ubuntu 16.04 support NOT CONFIRMED.
- Command / output: `osqueryi --json "SELECT pid,name,path,on_disk FROM processes WHERE on_disk=0;"` (process whose binary was deleted). file_events needs `--disable_events=false --enable_file_events=true` plus a `file_paths` config. JSON rows.
- Gotchas / source: the old incident-response / vuln-management packs are still in the repo; their upkeep is NOT CONFIRMED. As a daemon it is a second agent beside the probe; as a one-shot query tool it is fine. https://osquery.readthedocs.io/en/stable/installation/cli-flags/
### Wazuh agent, Velociraptor
- What it finds: Wazuh = log analysis, FIM, rootkit checks, SCA, vulnerability detection. Velociraptor = forensic hunting on demand.
- Free / maintained: Wazuh GPLv2 (from memory), v4.14.10, 2026-11-09. Velociraptor 0.77.4, 2026-11-24.
- User or root / footprint / old OS: both need root. Wazuh docs: agent "requires 35 MB of RAM on average", but it needs a Wazuh manager + indexer (several GB RAM centrally).
- Command / output: not a one-shot tool; data lives in the manager.
- Gotchas / source: Wazuh is a competing platform, not a data source for Sentinel. https://documentation.wazuh.com/current/ , https://github.com/Velocidex/velociraptor
- Also Vuls (v0.43.0, 2026-11-17): agent-less CVE scan; fast mode runs "without root privilege, no dependencies" and can post a package list to a central Vuls server. Same job Sentinel already does with Trivy. https://vuls.io/docs/en/architecture-fast-scan.html
### Falco, Tetragon, Sysmon for Linux
- What it finds: live syscall events (shell started by a web server, write under /etc, outbound connection from PHP).
- Free / maintained: Falco 0.45.2 (2026-10-29), Tetragon v1.8.0 (2026-10-30), Sysmon for Linux 1.6.0 (2026-11-06). All open source.
- User or root / footprint / old OS: root + eBPF. Falco's modern eBPF driver usually needs kernel 5.8+, so kernel 4.4 (Ubuntu 16.04) is out. CloudLinux kernels: NOT CONFIRMED.
- Command / output: daemons with JSON event streams.
- Gotchas / source: constant CPU cost and an event flood nobody at a small agency will read. https://falco.org/docs/ , https://github.com/cilium/tetragon , https://github.com/microsoft/SysmonForLinux
### auditd + laurel
- What it finds: who ran what and who changed which file (a few watch rules on /etc/passwd, sudoers, cron, authorized_keys).
- Free / maintained: auditd is part of the OS. laurel GPLv3, v0.8.2, 2026-07-17 (last commit 2026-11-19).
- User or root / footprint / old OS: root only. Low cost with a handful of rules. laurel on the old 16.04 auditd NOT CONFIRMED.
- Command / output: laurel is an auditd plugin that writes one JSON line per event to `/var/log/laurel/audit.log` (path from memory); or `ausearch -k KEY --format csv`.
- Gotchas / source: only worth it on root servers you fully control; Imunify/cPanel servers may already use audit rules. https://github.com/threathunters-io/laurel

## 10. cPanel / CloudLinux as a plain user

### cPanel UAPI (`uapi --output=json`)
- What it finds: security inventory of one cPanel account without root: certificates, PHP versions per domain, ModSecurity state, 2FA, API tokens, mail authentication, domains, git deployments.
- Free / maintained: part of cPanel (command line since cPanel 56).
- User or root / footprint / old OS: plain user, instant. Root can add `--user=NAME`. Inside CageFS the `uapi` binary should be present (NOT CONFIRMED).
- Command / output: `uapi --output=json SSL installed_hosts` ; `SSL get_autossl_problems` ; `ModSecurity has_modsecurity_installed` ; `ModSecurity list_domains` ; `LangPHP php_get_vhost_versions` ; `TwoFactorAuth get_user_configuration` ; `Tokens list` ; `EmailAuth validate_current_spfs` / `validate_current_dkims` / `validate_current_dmarcs` ; `Features list_features` ; `SSH get_port` ; `DirectoryPrivacy list_directories` ; `LastLogin get_last_or_current_logged_in_ip` ; `ResourceUsage get_usages` ; `VersionControl retrieve` ; `DomainInfo domains_data`. Shape: `{"result": {"status": 1, "data": ..., "errors": null, "warnings": null}}`.
- Gotchas / source: there is **no Cron module** (use `crontab -l`) and the SSH module has no key listing in the spec (read `~/.ssh/authorized_keys`). EmailAuth functions need domain parameters. https://api.docs.cpanel.net/cpanel/introduction/
### CloudLinux and Imunify at user level
- What it finds: LVE faults (CPU, memory, entry-process limit hits) = signs of abuse or a bot attack; PHP selector version per user.
- Free / maintained: part of CloudLinux (already licensed on those servers).
- User or root / footprint / old OS: `lveinfo`, `lve-read-snapshot`, `cloudlinux-statistics` live in /usr/sbin and are admin tools; plain-user use is **NOT CONFIRMED**. The safe user-level source is UAPI `ResourceUsage get_usages`. Imunify user-level CLI: NOT CONFIRMED (see section 1).
- Command / output: as root `lveinfo -j -u USER`, `lve-read-snapshot -j -u USER`; as user `cloudlinux-selector get --json --interpreter php` (flags from memory).
- Gotchas / source: the probe itself runs inside the user's LVE limits; a heavy scan can take the customer's site down. Keep every user-level job to one thread with `nice`. https://docs.cloudlinux.com/cloudlinuxos/command-line_tools/

## 11. Local web checks

### nuclei (restricted templates) versus a 30-line script
- What it finds: exposed `/.git/HEAD`, `/.env`, `phpinfo.php`, backup archives, directory listing, debug pages.
- Free / maintained: nuclei MIT, v3.11.1, 2026-08-08 (last commit 2026-11-23).
- User or root / footprint / old OS: plain user. Large Go binary plus thousands of templates (sizes NOT CONFIRMED).
- Command / output: `nuclei -u https://site.example -tags exposure,config -ni -jsonl -or -rl 5` (limit flag from memory; needs a resolver override so the name points to 127.0.0.1). JSONL: `template-id`, `info.severity`, `matched-at`, `host`.
- Gotchas / source: nuclei is a well-known attack tool: its binary and templates may be flagged by Imunify, and its requests match ModSecurity / Imunify WAF rules. Whether requests from 127.0.0.1 are exempt on a given server is NOT CONFIRMED - test on one server first. **Recommended: custom script**: for each vhost `curl -sk -o /dev/null -w '%{http_code} %{size_download}' --resolve site:443:127.0.0.1 https://site/.git/HEAD` for about 10 paths, 1 request per second, and check the body start (for example `ref:`) to avoid false hits on custom 404 pages. https://github.com/projectdiscovery/nuclei

## 12. Other notable free tools

### osv-scanner and `composer audit` (application dependencies)
- What it finds: known CVEs in composer / npm / pip / Go lock files of the deployed sites. `composer audit` also reports abandoned packages and packages flagged as malware.
- Free / maintained: osv-scanner Apache-2.0 (from memory), v2.7.1, 2026-11-09. Composer 2.11.3, 2026-11-24.
- User or root / footprint / old OS: plain user. Both call an online API (OSV.dev / Packagist) from the server = outbound lookups, not scanning. Composer needs a PHP version that old servers may lack.
- Command / output: `osv-scanner scan source -r DIR --format json` (format flag from memory) ; `composer audit --locked --format=json` (format flag from memory). Shape: package, version, advisory id / CVE, severity, fixed version.
- Gotchas / source: better design: the probe uploads only the lock files and Sentinel runs Trivy / osv-scanner centrally. https://github.com/google/osv-scanner , https://getcomposer.org/doc/03-cli.md#audit

## Verdict

| Group | Tool | Verdict | One reason |
|---|---|---|---|
| Plain user | cPanel UAPI inventory | use | free, instant, JSON, the only wide view on user-only servers |
| Plain user | Git status of deployed code | use | strongest cheap hack signal |
| Plain user | Trivy `secret,misconfig` + lock files | use | tool already in the platform |
| Plain user | YARA-X + YARA Forge (compiled rules) | use | webshell scan with a CPU limit and NDJSON |
| Plain user | Custom local web check (curl, 127.0.0.1) | use | 30 lines, no attack-tool binary |
| Plain user | Custom privesc / Redis / PHP checks | use | cheap, value is in the diff |
| Plain user | `pro status --format json` (16.04) | use | shows if the EOL server gets any patches |
| Plain user | WP-CLI checksums | use | exact answer for WordPress sites |
| Plain user | ssh-audit | use (not 16.04) | JSON, 2 seconds; needs Python 3.10+ |
| Plain user | Lynis `--pentest` | maybe | covers user-only servers, results are partial |
| Plain user | testssl.sh on 127.0.0.1 | maybe | good data, slow, may wake the local WAF |
| Plain user | gixy-ng / gixy-next (central, on uploaded config) | maybe | useful only where nginx is used |
| Plain user | kernel-hardening-checker, `systemd-analyze security` | maybe | findings you often cannot fix |
| Plain user | osv-scanner / `composer audit`, gitleaks | maybe | overlap with Trivy |
| Plain user | linux-exploit-suggester (central, on uname) | maybe | text only; file may be flagged |
| Plain user | LinPEAS, lse.sh, nuclei | skip | attack tools, likely flagged by Imunify |
| Plain user | trufflehog, Semgrep rules, Wordfence CLI, php-malware-finder | skip | outbound verification / licence trap / free tier ended / stale |
| Root only | Imunify CLI export (`--json`) | use | data already exists on cPanel servers |
| Root only | needrestart `-b`, `debsums -c` / `rpm -Va` | use | small, parseable, real signal |
| Root only | maldet 2.x | use on non-Imunify servers | native JSON, CPU/IO knobs |
| Root only | MySQLTuner (security part), docker-bench-security | maybe | JSON; mostly tuning / only Docker hosts |
| Root only | AIDE, OpenSCAP, auditd + laurel | maybe | useful but noisy; no SCAP content for 16.04 |
| Root only | chkrootkit, unhide | maybe | no JSON, false positives |
| Root only | rkhunter, dockle, hadolint, debsecan, Grype/Syft, Vuls | skip | dead or duplicates Trivy |
| Too heavy | ClamAV | skip | 3 GiB RAM recommended; no modern package for 16.04 |
| Too heavy | Wazuh, Falco, Tetragon, Sysmon, Velociraptor, osquery daemon | skip | second agent / needs new kernel / event flood |
| Too heavy | Semgrep / Opengrep, Psalm, Bandit on servers | skip | belongs in CI or central, not on customer servers |
| Unknown | THOR Lite, Monarx, Docker Scout | skip | licence or free tier NOT CONFIRMED |
