# Probe v2: results of the "cheap tests" (§10)

Date: 2026-11-24. Covers §10 of [2026-11-24-probe-v2.md](2026-11-24-probe-v2.md). Run by an agent while Alix was away;
the decisions taken without him are listed at the end.

Servers: **fernhill_staging** (`vps.shopfernhill.example`, plain cPanel user `stagingshopfern`, uid 1016) and
**redwood-staging** (Trivy 0.76.2 in Docker, DB from 2026-11-23). Probe under test: `probe/sentinel-probe.py` v1.0.0,
sha256 `1369391d…0588`.

## 0. The server is not what §2–§4 assumed

The doc describes fernhill_staging as "CloudLinux/CageFS + Imunify360". It is not:

- AlmaLinux 9.9, stock EL kernel `5.14.0-687.64.1.el9_8`. No `cloudlinux-release`, `cagefs`, `lve-utils` or
  `kmod-lve` package, no `/proc/lve`, no `/var/.cagefs`. The only CageFS file is `/etc/cagefs/conf.d/ai-bolit.cfg`,
  which ImunifyAV ships.
- Imunify is **ImunifyAV** (`imunify-antivirus-8.12.0`, `imunify-core-8.15.3`), the malware scanner only, without
  the Imunify360 firewall/WAF. The firewall is CSF (`/etc/csf`, root only).
- cPanel 11.138, EA4 Apache (`/etc/apache2/conf/httpd.conf`, mode 0600), no nginx, no Let's Encrypt dir.
- 53 packages come from CloudLinux (vendor field), probably the `alt-*` runtimes (`/opt/alt/python311`), not the OS.

So tests 2 and 5 could not answer the CageFS/LVE questions. That still has to be tested on a real CloudLinux server
(open question 1).

## 1. Today's probe, `collect --dry-run`, as the plain user

**What I ran.** I created a scratch dir `~/sentinel-probe-test/` with the probe, a dummy config and a test harness.
The config had `url https://127.0.0.1:9/`, a fake token, `project_roots ["/home/stagingshopfern"]` and
`docker: false`. I ran `nice -n 19 python3 -I sentinel-probe.py --config config.json collect --kind audit|inventory
--dry-run --out out` with `TMPDIR` set inside the scratch dir. The harness imports the module, swaps
`upload`/`_http`/`poll` for functions that raise, then calls each collector on its own and prints only timings, data
shapes and exceptions, never the values.

**Result.** No collector crashed. Both kinds exited 0 and wrote a bundle: audit 4.7 KB; inventory 277 KB
(`composer.lock` 1.36 MB plus `package-lock.json` 0.65 MB, compressed). The problem is the other way round: the
probe crashes nowhere, it fails **silently**. `run()` returns `None` and the bundle looks like a clean server. Every
collector:

| Collector | Plain user on cPanel/Alma | Why | Severity |
|---|---|---|---|
| `users` | OK: 60 accounts from `/etc/passwd` | world-readable | – |
| `ssh_keys` | **partial**: 3 keys, own `~/.ssh` only | other homes not readable; nothing says so | blind spot not reported |
| `sudoers` | `/etc/sudoers` "not readable" (reported); wheel group listed (57 members) | 0440 root | OK, already reported |
| `sshd_config` | **empty `{}`** | `/etc/ssh/sshd_config` is 0600 | looks like "no settings" |
| `ssh_ports` | **`[22]` made up** | same file unreadable → default | wrong if port changed |
| `logins` | **empty** (`journal_lines 0`) | the user's journal shows only own messages; `/var/log/secure` 0600 | looks like "no logins, no attacks" |
| `fail2ban` | `None` | not installed; CSF/lfd is used instead, root only | CSF not supported at all |
| `listeners` | OK: 69 sockets, but **`process` empty** | `ss -p` needs root | partial |
| `firewall` | **empty `{}`** | `iptables`/`nft` need root; CSF not known | looks like "no firewall" |
| `updates` | **empty, `security: 0`** | only `apt-get` exists in the code; no dnf/yum | looks like "fully patched" (wrong: see test 4) |
| `kernel_info` | **wrong**: `package linux-image-…`, `installed []`, `reboot_required false` | dpkg only | wrong: newer kernels 687.66.2 and 741.22.1 are installed and the running one is 687.64.1, so a reboot is pending |
| `certs` | **empty** | only `/etc/letsencrypt/live`, `/etc/nginx/ssl`, `/etc/apache2/ssl` | cPanel certs: `~/ssl/certs/*.crt` (6, readable), `/var/cpanel/ssl/apache_tls/*` (root) |
| `identity` | OK (os_release, uname, python 3.9.25) | – | – |
| `services` | php 8.3.37, MariaDB 10.6.28 (reported twice, as mysqld and mariadbd), redis 7.2.17; **opensearch = error text** `…/opensearch-env: line 113: cd: /etc/opensearch: Permission denied` stored as the version | rc 1 + first line accepted | bug; apache (`httpd`) missing because the key is `apache2` |
| `vhosts` | **empty** | only Debian `sites-enabled` paths; EA4 `httpd.conf` is 0600 | `/var/cpanel/userdata/<user>/*` is readable by the user (group) and lists own domains + docroots |
| `addresses` | OK (3) | `ip -o addr` | – |
| host `os-release` | OK | – | – |
| host `var/lib/dpkg/status` | **0-byte file shipped** | cPanel creates an empty dpkg status on EL | Sentinel may treat it as "Debian with 0 packages" |
| host rpm DB | **not collected** | inventory only knows dpkg | 2367 packages invisible |
| `docker_facts` | not run (docker:false, my decision) | see below | – |
| `walk_projects` | **23 "projects"**: every subdir of the home (`.cache`, `.ssh`, `mail`, `logs`, `perl5`, …); only `public_html` is a real project (Mage-OS 3.6.0, 2 lockfiles) | roots are treated as "one level of projects" | noise in the panel |
| `status` | OK | – | – |

Docker: `/usr/bin/docker` here is a 232-byte shim, `exec /usr/bin/podman "$@"`, and the user has rootless podman
storage (`~/.local/share/containers`, `/run/user/1016/docker.sock`). I did not run it: `podman ps` as this user would
write to the client's container storage. Also `run_out` sets `HOME=/root` (`CMD_ENV`), so rootless podman would
look in the wrong place anyway.

**Cost of a full run** (Python `resource` wrapper; `/usr/bin/time` is not installed): audit 1.18 s wall,
1.11 s user + 0.42 s sys, max RSS 47 MB; inventory 1.28 s wall, 1.14 + 0.44 s, 47 MB. Each collector takes
≤0.16 s, except `services` at 0.85 s wall (spawning the version commands).

**Conclusion for 1.1.** "Every collector survives permission denied" is already true. What is missing is that the
probe *says* it was denied. Today an unprivileged run reads as a quiet, patched, firewalled server. The capability
report (§8 1.1) is the main item, and every empty result above has to come with a reason. Next comes RHEL/cPanel
parity, needed before the probe is useful there at all: dnf/rpm updates, rpm kernel/reboot, the rpm package list,
cPanel certs and vhosts, httpd, CSF.

## 2. rpm database, limits, cost

- **rpm DB readable: yes.** `/var/lib/rpm/rpmdb.sqlite` is 0644 root, 138 MB. As the user, `rpm -qa | wc -l` gives
  2367 in 0.62 s real, and `rpm -qa --qf '%{NAME} %{EPOCH} %{VERSION} %{RELEASE} %{ARCH} %{SOURCERPM}\n'` takes
  0.56 s. Package mix by vendor: AlmaLinux 1112, none 896 (813 `cpanel-*` perl modules, jetbackup/jetphp, 16
  `gpg-pubkey`), cPanel 215, CloudLinux 53, Fedora/EPEL 36, Plesk 31, MariaDB 4, Remi 3. With CageFS this could
  differ (not testable here).
- **LVE: none** (no CloudLinux). cgroup v2 `0::/user.slice/user-1016.slice/session-*.scope`: `memory.max` max,
  `pids.max` 83809, no `cpu.max`. `ulimit`: open files 1024, max user processes 126984, the rest unlimited. 6 CPUs.
  No capabilities, no seccomp.
- **Mounts:** `/` (xfs, usrquota) has no `noexec`, so the home is executable. `/tmp` is a 3.9 G loop device mounted
  **`noexec,nosuid`**, and `/dev/shm` is `nosuid,nodev`. This matters for a launcher that unpacks into `$TMPDIR`.
- **One run:** about 1.5 s CPU, 47 MB RSS (test 1). That is tiny next to any plausible LVE (CloudLinux defaults
  are about 1 core and 1 GB).

**Conclusion.** The package-list path (§8 1.2, "rpm: package list") works as a plain user, and copying a 138 MB
sqlite DB is unnecessary. A `--qf` list of about 2.4k lines takes 0.6 s and stays under 200 KB uncompressed.
Budgets in 1.1 can be generous. The temp/unpack dir must not be `/tmp`; use the state dir under `$HOME`.

## 3. vermin: real minimum Python

`vermin` 1.9.2 in a throwaway venv in `/tmp` (removed): **minimum 3.9**, set by a single call,
`Path.is_relative_to` (line 1605). The rest needs at most 3.8: walrus ×5 (lines 310, 319, 385, 387, 391). 3.7
features: `from __future__ import annotations`, `subprocess.run(capture_output=, text=)` (lines 65, 115, 717),
`datetime.fromisoformat` (306, 2106), `add_subparsers(required=True)` (2378). About 70 lines use PEP 604/585
annotations (`list[dict]`, `X | None`), fine on 3.7+ thanks to the future import.

**Conclusion.** Going down to **3.7** takes about 6 trivial edits (one `is_relative_to`, five walruses). Going to
**3.6** also needs `capture_output/text` → `stdout=PIPE, universal_newlines`, `fromisoformat` → `strptime`, no
`required=True`, and the future import dropped, which means rewriting ~70 annotation lines. That is still
half a day, but it has to be tested on a real 3.6 (EL7/CloudLinux 7 `/usr/bin/python3` is 3.6). Doc question 4
can now be answered with numbers: 3.7 is nearly free; 3.6 costs about 100 lines of edits plus a CI job.

## 4. rpm list → CycloneDX → `trivy sbom`

**What I ran.** I wrote `rpm2cdx.py`, which turns an `rpm -qa --qf 'NAME\tEPOCHNUM\tVERSION\tRELEASE\tARCH\tSOURCERPM\tVENDOR'`
TSV into CycloneDX 1.5: one `operating-system` component, every package as a `library` with a purl, a dependency
from the OS to every package, `gpg-pubkey` skipped. On redwood-staging I pulled `almalinux:9` (9.9, created
2026-11-16), dumped its `rpm -qa` (158 packages + gpg-pubkey), and scanned under
`flock -w 3600 data/trivy-cache.lock` with the collector's flags (`--network none --cap-drop ALL
--security-opt no-new-privileges`, cache `:ro`, `--skip-db-update --skip-java-db-update --offline-scan
--cache-backend memory --scanners vuln`):
(a) `trivy image --input img.tar`, the reference, which reads the real rpm DB;
(b) `trivy sbom` on three SBOM variants of the image list and of the fernhill list.

| SBOM variant | almalinux:9 image (reference: 34 findings / 29 IDs) | fernhill (2351 pkgs) |
|---|---|---|
| A: purl `pkg:rpm/almalinux/…?distro=almalinux-9.9`, OS name `almalinux` (as the task said) | **0**: OS family "almalinux" is unknown to Trivy, silently | **0** |
| B: purl `pkg:rpm/alma/NAME@VER-REL?arch=…[&epoch=N]&distro=alma-9.9`, OS component `name: alma, version: 9.9` | **34 / 29, identical** set of (ID, pkg, installed, fixed, severity, status) | 832 / 102 |
| C: B + `aquasecurity:trivy:SrcName/SrcVersion/SrcRelease[/SrcEpoch]` from `SOURCERPM` | identical to B | identical to B |

Each `trivy sbom` took 0.5–0.8 s wall, including the container start.

Pitfalls:

- The namespace has to be **`alma`**, not `almalinux` (Trivy's own CycloneDX output uses `pkg:rpm/alma/…`,
  `distro=alma-9.9`, OS component `alma`). A wrong name produces no error and 0 findings. Sentinel has to check that
  Trivy reported `Metadata.OS.Family` as a known family and treat "unknown OS" as an error, not as clean.
- `metadata.component` must **not** have type `operating-system`. My first version did (`name: host`), and Trivy
  then sometimes took "host" as the OS and gave 0 results (on the image list, not on fernhill: the choice is
  order-dependent). Use `application`.
- The source-package properties do not change results for Alma (its advisories are keyed by binary name).
  Collect `SOURCERPM` anyway: it costs nothing and RHEL/CentOS-family scanning may need it.

**fernhill findings (variant B/C):** 832 = 102 CVE IDs × the 4 kernel packages (kernel, -core, -modules,
-modules-core). That is 592 HIGH and 240 MEDIUM, all `fixed`, all on installed kernels: running 687.64.1 (408),
687.66.2 (384), and the newest installed 741.22.1 (40). Nothing else: the other Alma packages are up to date, and
the 1239 non-Alma packages (cPanel EA4, CloudLinux alt-*, Plesk, EPEL, Remi, jet*) produced **0 findings, i.e. 0
coverage, no false positives**. Trivy's Alma source only lists fixed advisories (ALSA), so there are no "unfixed"
rows.

**Conclusion.** The "list → SBOM" path is validated: same results as scanning the DB, sub-second, no rpm DB copy
needed. Sentinel-side work for 1.2: build the SBOM server-side from the probe's TSV (the namespace map
`almalinux→alma`, `rocky→rocky`, `rhel→redhat`, `centos→centos`, `cloudlinux`?… comes from `ID` in
`/etc/os-release`), fail loudly on unknown OS family, and attach the running kernel (`uname -r`) so the panel can
separate "running kernel vulnerable" from "old kernel still installed" (here 4×102 rows are really one fact: reboot
into 741.22.1, which itself has 10 newer fixes). cPanel EA4/alt packages are a blind spot that needs another source
(open question 3).

## 5. Standalone Python in the home dir

**What I ran.** I took `cpython-3.12.16+20261123-x86_64-unknown-linux-gnu-install_only.tar.gz` (release 20261123,
68.2 MB) and checked its sha256 `386028a53cceb3be3c1ef8d8828f707d7d3aab67631049f9806e0fb3665a40c8` against both
`SHA256SUMS` and the GitHub asset digest. I downloaded it locally, scp'd it to the scratch dir, and unpacked it
with `nice -n 19 tar xzf`: 2.0 s, 223 MB, 3603 files.

**Result.** Execution from home is allowed.
`./python/bin/python3 -c 'import ssl,sqlite3,json; print(ssl.OPENSSL_VERSION)'` → `OpenSSL 3.5.9 29 Sep 2026`, rc 0.
sqlite 3.54.1. The default CA paths are `/etc/ssl/cert.pem` and `/etc/ssl/certs`, which exist on EL9, so 118 CAs
loaded and a verified TLS 1.3 handshake to pypi.org:443 worked (handshake only, nothing sent). The probe
(`collect --kind inventory --dry-run`) ran unchanged on 3.12.16: 1.48 s wall, 1.26 + 0.39 s CPU, 47 MB RSS, the
same bundle. ImunifyAV did not quarantine or block anything: the file count was the same before and after the
runs, apart from the `__pycache__` files Python wrote. ImunifyAV is a scheduled scanner without real-time
blocking, so a later scan could still flag the files; they were deleted at the end of the test. Not tested:
CageFS (absent) and Imunify360 real-time protection (absent).

**Conclusion for 2.0 (launcher).** The standalone Python works as a plain user on EL9/cPanel. Notes:

- Use `install_only_stripped` (34.7 MB) instead of 68 MB.
- Unpack under `$HOME` (state dir), never `/tmp` (noexec here).
- Pin by sha256 in the signed installer.
- On EL7/CentOS 7 the CA bundle sits at `/etc/pki/tls/certs/ca-bundle.crt`, not `/etc/ssl/cert.pem`, so the
  launcher should set `SSL_CERT_FILE` from a probe of known paths.

Python 3.9 is the system python3 on EL9, and cPanel EL9 also has `/opt/alt/python311`, so on hosts like this one
the standalone Python is not needed at all.

## Work list for probe 1.1 (from the tests)

1. **Capability report**: every collector returns `{status: ok|partial|denied|absent|error, reason}`; `run()` must
   not turn "permission denied" and "not installed" into the same `None`. In particular `sshd_config`, `logins`,
   `firewall`, `updates`, `certs`, `vhosts`, `ssh_keys` (others' homes), `listeners.process`, `kernel_info`.
2. **No invented values**: `ssh_ports` must not default to `[22]` when the file is unreadable; `updates.security 0`
   and `kernel.reboot_required false` must be `null` when unknown.
3. **`services`**: do not store error text as a version (opensearch, rc 1 + "Permission denied"); add `httpd`
   (EL name for Apache), dedupe mysqld/mariadbd.
4. **EL support** (otherwise the probe is useless on Alma/cPanel):
   - `updates` via `dnf -q --cacheonly updateinfo list --security` / `dnf check-update`. As non-root dnf writes a
     user cache under `/var/tmp`: test before using it, or leave it to Sentinel, since the SBOM path already gives
     the fixed advisories.
   - `kernel_info` via `rpm -q kernel` + `uname -r` (here: reboot pending).
   - Reboot detection via `needs-restarting -r` (present) or comparing kernels.
5. **Inventory: rpm package list** (`rpm -qa --qf` TSV with EPOCHNUM, SOURCERPM, VENDOR; 0.6 s, about 2.4k lines)
   as `host/rpm-qa.tsv`. Do not ship the 0-byte `/var/lib/dpkg/status` that cPanel creates; ship only non-empty
   package DBs. (Doc §8 puts this in 1.2; it is cheap enough for 1.1.)
6. **cPanel**: certs from `~/ssl/certs/*.crt` (user mode) and `/var/cpanel/ssl/apache_tls/*/combined` (root);
   vhosts from `/var/cpanel/userdata/<user>/<domain>` (readable by the user: domains, docroots) or EA4
   `/etc/apache2/conf/httpd.conf` (root). Firewall: recognise CSF (`/etc/csf/csf.conf`, `csf -l` as root) and
   report it as `denied` in user mode.
7. **Projects in user mode**: a home dir as a project root lists every dotdir and `mail`/`logs`/`etc` as a project
   (23 here, 1 real). Skip dot-dirs and dirs without a lockfile/compose file, or in user mode default the roots to
   the cPanel docroots from userdata.
8. **Docker/podman as a plain user**: `CMD_ENV` sets `HOME=/root`. In user mode keep the real `HOME`/
   `XDG_RUNTIME_DIR`, and prefer read-only socket calls (`/run/user/<uid>/podman/podman.sock` or
   `/run/user/<uid>/docker.sock`, `GET /containers/json`) over `podman ps`, which can create/migrate storage.
   `docker` may be a podman shim.
9. **Temp dir**: never exec or unpack in `/tmp` (noexec on cPanel); the state dir lives under `$HOME`.
10. **Budgets**: one run is about 1.5 s CPU and 47 MB, so budgets can be loose (for example 30 s CPU, 256 MB); the
   only notable item is `services` at 0.85 s.
11. **Python floor**: decide 3.7 (6 edits) vs 3.6 (~100 lines); either way add a CI job on that version.

## Open questions

1. **No CloudLinux/CageFS/LVE/Imunify360 server was tested**: fernhill_staging is plain AlmaLinux + cPanel +
   ImunifyAV. Is there a real CloudLinux client server where a plain user can run the same tests (rpm inside CageFS,
   LVE limits, Imunify360 real-time on a 223 MB unpacked Python)?
2. Sentinel-side OS family map for SBOMs: which families appear on clients (alma, rocky, cloudlinux, centos 7,
   rhel)? Trivy's CloudLinux support needs checking separately; a CloudLinux list may need `alma` as the family.
3. cPanel EA4 (`ea-php*`, `ea-apache24`, `ea-openssl`…) and CloudLinux `alt-*` packages: 0 coverage from Trivy.
   Is the `services` version text plus a manual EOL check enough, or does Sentinel want an EA4 advisory source?
4. Kernel rows: should the panel collapse "N CVEs × 4 kernel subpackages × installed kernels" into one "reboot into
   X / update kernel" item?
5. dnf as non-root writes a cache under `/var/tmp/dnf-<user>-*`. Acceptable on client servers, or leave updates to
   the SBOM path only?

## Decisions taken without Alix

- I ran the probe with `docker: false`, because rootless `podman ps` as the client user could write to that user's
  container storage. Podman was only inspected read-only (shim, socket presence).
- `project_roots` was the user's home (`/home/stagingshopfern`), the natural user-mode choice; result in item 7.
- CPU/RSS was measured with Python `resource` (`RUSAGE_CHILDREN`), because `/usr/bin/time` is absent.
- Test 4: besides the purl form given in the task (`almalinux`), I tested Trivy's own form (`alma`), because the
  first gave 0 findings. I took the variant with source-package properties as the recommended one, since it costs
  nothing.
- Test 5: I downloaded the standalone Python locally (sha256 verified twice) and copied it, rather than downloading
  on the client server. I used `install_only` as the task said and noted `install_only_stripped` for later.
- The `almalinux:9` image was pulled on redwood-staging only for this test and removed afterwards.

## Cleanup

- fernhill_staging: `~/sentinel-probe-test/` deleted; checked that it no longer exists. Nothing was written outside
  it. Python wrote `__pycache__` only inside the scratch dir, because the probe ran as a script with `-I`.
- redwood-staging: `/tmp/sp-sbom-test` deleted and the `almalinux:9` image removed. The Trivy cache was mounted
  read-only throughout.
- Local: `/tmp/sp-test` deleted.
